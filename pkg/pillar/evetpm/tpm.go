// Copyright (c) 2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package evetpm

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/sirupsen/logrus"
)

const (
	//TpmPasswdHdl is the well known TPM NVIndex for TPM Credentials
	TpmPasswdHdl tpmutil.Handle = 0x1600000

	//TpmEKHdl is the well known TPM permanent handle for Endorsement key
	TpmEKHdl tpmutil.Handle = 0x81000001

	//TpmSRKHdl is the well known TPM permanent handle for Storage key
	TpmSRKHdl tpmutil.Handle = 0x81000002

	//TpmAIKHdl is the well known TPM permanent handle for AIK key
	TpmAIKHdl tpmutil.Handle = 0x81000003

	//TpmQuoteKeyHdl is the well known TPM permanent handle for PCR Quote signing key
	TpmQuoteKeyHdl tpmutil.Handle = 0x81000004

	//TpmEcdhKeyHdl is the well known TPM permanent handle for ECDH key
	TpmEcdhKeyHdl tpmutil.Handle = 0x81000005

	//TpmDeviceKeyHdl is the well known TPM permanent handle for device key
	TpmDeviceKeyHdl tpmutil.Handle = 0x817FFFFF

	//TpmCredentialsFileName is the file that holds the dynamically created TPM credentials
	TpmCredentialsFileName = types.IdentityDirname + "/tpm_credential"

	//MaxPasswdLength is the max length allowed for a TPM password
	MaxPasswdLength = 7 //limit TPM password to this length

	//TpmDiskKeyHdl is the handle for constructing disk encryption key
	TpmDiskKeyHdl tpmutil.Handle = 0x1700000

	//TpmDeviceCertHdl is the well known TPM NVIndex for device cert
	TpmDeviceCertHdl tpmutil.Handle = 0x1500000

	//TpmSealedDiskPrivHdl is the handle for constructing disk encryption key
	TpmSealedDiskPrivHdl tpmutil.Handle = 0x1800000

	//TpmSealedDiskPubHdl is the handle for constructing disk encryption key
	TpmSealedDiskPubHdl tpmutil.Handle = 0x1900000

	// TPM_CC_PolicyPCR is the TPM command code for PolicyPCR
	TPM_CC_PolicyPCR tpmutil.Command = 0x0000017F //revive:disable-line:var-naming

	//EmptyPassword is an empty string
	EmptyPassword  = ""
	vaultKeyLength = 32 //Bytes

	// PCRIndexMaxCount is the maximum number of PCR indexes allowed for Policy PCR
	PCRIndexMaxCount = 15
	// PCRIndexMax is the maximum PCR index allowed for Policy PCR
	PCRIndexMax = 15
	// PCRIndexSRTM is the PCR index for Static Root of Trust for Measurement
	PCRIndexSRTM = 0
	// PCRIndexBootManagerCode is the PCR index for the boot manager/OS loader
	// binary (EVE's GRUB), measured by firmware per the TCG PC Client profile.
	PCRIndexBootManagerCode = 4
	// PCRIndexGPT is the PCR index for GPT partition table and boot manager configuration
	PCRIndexGPT = 5
	// PCRIndexOS is the PCR index for defined by the OS or user.
	PCRIndexOS = 15
)

// PCRBank256Status stores info about support for
// SHA256 PCR bank on this device
type PCRBank256Status uint32

// Different values for PCRBank256Status
const (
	PCRBank256StatusUnknown PCRBank256Status = iota + 0
	PCRBank256StatusSupported
	PCRBank256StatusNotSupported
)

// firmwarePCRsState caches whether firmware extended the critical firmware
// PCRs (criticalFirmwarePCRs) in the SHA-256 bank.
type firmwarePCRsState uint32

const (
	firmwarePCRsUnknown firmwarePCRsState = iota
	firmwarePCRsMeasuredState
	firmwarePCRsUnmeasuredState
)

// as defined in https://uefi.org/sites/default/files/resources/UEFI%20Spec%202_6.pdf
// 3.3 Globally Defined Variables. must be LOWERCASE
const efiGlobalVariableGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

var (
	//EcdhKeyFile is the location of the ecdh private key
	//on devices without a TPM. It is not a constant due to test usage
	EcdhKeyFile = types.CertificateDirname + "/ecdh.key.pem"

	tpmHwInfo = ""

	// pcrBank256Mu guards pcrBank256Status and pcrBank256Probe, the probe in
	// progress.
	pcrBank256Mu     sync.Mutex
	pcrBank256Status = PCRBank256StatusUnknown
	pcrBank256Probe  *pcrBankProbeCall

	// firmwarePCRsStatus caches firmwarePCRsMeasured: a PCR returns to its
	// reset value only when the TPM is reset, i.e. on reboot.
	firmwarePCRsStatus = firmwarePCRsUnknown

	//DefaultDiskKeySealingPCRs represents PCRs default selection for sealing disk encryption
	DefaultDiskKeySealingPCRs = func() tpm2.PCRSelection {
		var pcrs []int
		for i := PCRIndexSRTM; i <= PCRIndexMax; i++ {
			// Skip PCR 5 (GPT/boot manager) it is volatile and unsuitable for sealing
			if i == PCRIndexGPT {
				continue
			}
			// Skip PCR 15 (OS/user defined) we are not using it by default
			if i == PCRIndexOS {
				continue
			}
			pcrs = append(pcrs, i)
		}
		return tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: pcrs}
	}()

	// criticalFirmwarePCRs are the firmware-owned SHA-256 PCRs that must carry a
	// genuine measurement for the measured-boot chain to be anchored: PCR 0 (firmware
	// / S-CRTM version) and PCR 4 (the boot manager measurement of the launched
	// bootloader, EVE's GRUB). If either is left at its all-zero reset value, firmware
	// did no SHA-256 measured boot, so the value is forgeable by any code that runs
	// after ExitBootServices, defeating the seal.
	criticalFirmwarePCRs = []int{PCRIndexSRTM, PCRIndexBootManagerCode}

	// TpmDevicePath is the TPM device file path, it is not a constant due to
	// test usage.
	TpmDevicePath = "/dev/tpmrm0"

	// savedSealingPcrsFile is the file that holds a copy of PCR values at the
	// time of generating and sealing the disk key into the TPM. it is not a
	// constant due to test usage.
	savedSealingPcrsFile = types.PersistStatusDir + "/sealingpcrs"

	// measurementLogSealSuccess is files that holds a copy of event log at the
	// time of generating/sealing the disk key into the TPM. it is not a constant
	// due to test usage.
	measurementLogSealSuccess = types.PersistStatusDir + "/tpm_measurement_seal_success"

	// measurementLogUnsealFail is files that holds a copy of event log at the
	// time EVE fails to unseal the vault key from TPM. it is not a constant due
	// to test usage.
	measurementLogUnsealFail = types.PersistStatusDir + "/tpm_measurement_unseal_fail"

	// we do not make backup copies of following directories because we use them
	// only when we couldn't unseal the key from TPM and remote attestation fails
	// to get a backup key
	// directory to store the boot variables's values when the key is sealed
	bootVariablesSealSuccess = filepath.Join(types.PersistStatusDir, "boot_vars/success")
	// directory to store the boot variables's values when we failed to unseal the key
	bootVariablesUnsealFail = filepath.Join(types.PersistStatusDir, "boot_vars/fail")
	// sysfs directory with boot variables
	kernelEfiBootVarsPath = "/hostfs/sys/firmware/efi/efivars/"

	// PcrSelection is used as an entropy to generate keys and the selection
	// of PCRs do not matter as well as the contents but PCR[7] is not changed often
	// on our devices
	PcrSelection = tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{7}}
	// PcrListForQuote is PCR selection for Quote operation in attestation process.
	PcrListForQuote = tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}

	// DefaultKeyParams is the default Key Template for TPM
	DefaultKeyParams = tpm2.Public{
		Type:    tpm2.AlgECC,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagSign | tpm2.FlagNoDA | tpm2.FlagDecrypt |
			tpm2.FlagSensitiveDataOrigin |
			tpm2.FlagUserWithAuth,
		ECCParameters: &tpm2.ECCParams{
			CurveID: tpm2.CurveNISTP256,
		},
	}
	// DefaultEkTemplate is the default Ek Template as per
	// https://trustedcomputinggroup.org/wp-content/uploads/Credential_Profile_EK_V2.0_R14_published.pdf
	DefaultEkTemplate = tpm2.Public{
		Type:    tpm2.AlgRSA,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent | tpm2.FlagSensitiveDataOrigin |
			tpm2.FlagAdminWithPolicy | tpm2.FlagRestricted | tpm2.FlagDecrypt,
		AuthPolicy: []byte{
			0x83, 0x71, 0x97, 0x67, 0x44, 0x84,
			0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D,
			0x46, 0xA5, 0xD7, 0x24, 0xFD, 0x52,
			0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
			0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14,
			0x69, 0xAA,
		},
		RSAParameters: &tpm2.RSAParams{
			Symmetric: &tpm2.SymScheme{
				Alg:     tpm2.AlgAES,
				KeyBits: 128,
				Mode:    tpm2.AlgCFB,
			},
			KeyBits:    2048,
			ModulusRaw: make([]byte, 256),
		},
	}
	// DefaultSrkTemplate is for ActivateCredentials() usage (Decrypt key)
	DefaultSrkTemplate = tpm2.Public{
		Type:    tpm2.AlgRSA,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth |
			tpm2.FlagRestricted | tpm2.FlagDecrypt | tpm2.FlagNoDA,
		RSAParameters: &tpm2.RSAParams{
			Symmetric: &tpm2.SymScheme{
				Alg:     tpm2.AlgAES,
				KeyBits: 128,
				Mode:    tpm2.AlgCFB,
			},
			KeyBits:    2048,
			ModulusRaw: make([]byte, 256),
		},
	}
	// DefaultAikTemplate is a restricted signing key, for vTPM guest usage
	DefaultAikTemplate = tpm2.Public{
		Type:    tpm2.AlgRSA,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth |
			tpm2.FlagRestricted | tpm2.FlagSign | tpm2.FlagNoDA,
		RSAParameters: &tpm2.RSAParams{
			Sign: &tpm2.SigScheme{
				Alg:  tpm2.AlgRSASSA,
				Hash: tpm2.AlgSHA256,
			},
			KeyBits:    2048,
			ModulusRaw: make([]byte, 256),
		},
	}
	// DefaultQuoteKeyTemplate is a restricted signing key, for PCR Quote and other such uses
	DefaultQuoteKeyTemplate = tpm2.Public{
		Type:    tpm2.AlgECC,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth |
			tpm2.FlagRestricted | tpm2.FlagSign | tpm2.FlagNoDA,
		ECCParameters: &tpm2.ECCParams{
			Sign: &tpm2.SigScheme{
				Alg:  tpm2.AlgECDSA,
				Hash: tpm2.AlgSHA256,
			},
			CurveID: tpm2.CurveNISTP256,
		},
	}
	// DefaultEcdhKeyTemplate is used for deriving AES keys
	DefaultEcdhKeyTemplate = tpm2.Public{
		Type:    tpm2.AlgECC,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagSign | tpm2.FlagNoDA | tpm2.FlagDecrypt |
			tpm2.FlagSensitiveDataOrigin |
			tpm2.FlagUserWithAuth,
		ECCParameters: &tpm2.ECCParams{
			CurveID: tpm2.CurveNISTP256,
		},
	}
)

// getDiskKeyAuthDigest reads the public area of the sealed disk key and
// returns the auth policy digest.
func getDiskKeyAuthDigest(tpmPath string, handle tpmutil.Handle) ([]byte, error) {
	rwc, err := tpm2.OpenTPM(tpmPath)
	if err != nil {
		return nil, err
	}
	defer rwc.Close()

	nvData, err := tpm2.NVReadEx(rwc, handle, tpm2.HandleOwner, EmptyPassword, 0)
	if err != nil {
		return nil, err
	}

	pubData, err := tpm2.DecodePublic(nvData)
	if err != nil {
		return nil, err
	}

	return pubData.AuthPolicy, nil
}

// computePolicyPCRAuthDigest replicates the TPM's PolicyPCR digest calculation.
//
// The formula for the policy PCR digest is:
// newPolicyDigest = Hash( oldPolicyDigest || TPM_CC_PolicyPCR || pcrs || digestTPM )
//
// Formula parameters:
//   - oldPolicyDigest: The current policy digest.
//   - TPM_CC_PolicyPCR: The command code for PolicyPCR (0x0000017F).
//   - pcrs: The TPML_PCR_SELECTION structure indicating which PCRs are selected,
//     It contains [Count (uint32) | HashAlg (uint16) | SizeOfSelect (uint8) | PcrSelect (bitmap)]
//   - digestTPM: The hash of the values of the selected PCRs.
//
// Reference:
//   - TPM 2.0, David Wooten - Microsoft Corp, Section "Authorization",
//   - TCG Trusted Attestation Protocol (TAP) Information Model
//     for TPM Families 1.2 and 2.0 and DICE Family 1.0,
//     section 4.4 "Attestation of TPM 2.0 Signing Key used for Implicit Attestation"
func computePolicyPCRAuthDigest(pcrValues map[int][]byte, pcrIndices []int) ([]byte, error) {
	// Prepare "digestTPM", this is the hash of the concatenation of all selected PCR values.
	sortedIndices := make([]int, len(pcrIndices))
	copy(sortedIndices, pcrIndices)
	sort.Ints(sortedIndices)
	pcrValueHash := sha256.New()
	for _, idx := range sortedIndices {
		val, ok := pcrValues[idx]
		if !ok {
			return nil, fmt.Errorf("missing PCR value for index %d", idx)
		}
		pcrValueHash.Write(val)
	}
	pcrsDigest := pcrValueHash.Sum(nil)
	digestTPM := new(bytes.Buffer)
	digestTPM.Write(pcrsDigest)

	// Prepare "pcrs" (TPML_PCR_SELECTION), This structure describes the PCR selection.
	// We set the size of select bitmap to 3 bytes, which covers PCRs 0-23.
	sizeOfSelect := uint8(3)
	pcrs := new(bytes.Buffer)
	// TPML_PCR_SELECTION.Count: Number of selection structures (1 since we select only SHA256)
	binary.Write(pcrs, binary.BigEndian, uint32(1))
	// TPMS_PCR_SELECTION.HashAlg: The hash algorithm of the PCR bank
	binary.Write(pcrs, binary.BigEndian, uint16(tpm2.AlgSHA256))
	// TPMS_PCR_SELECTION.SizeOfSelect: Size of the bitmap in bytes
	binary.Write(pcrs, binary.BigEndian, sizeOfSelect)

	// The bitmap indicates which PCRs are active, e.g. for PCR 0, bit 0 of byte 0 is set.
	bitmap := make([]byte, sizeOfSelect)
	for _, pcr := range sortedIndices {
		bytePos := pcr / 8
		// This should never happen, just in case
		if int(bytePos) >= int(sizeOfSelect) {
			return nil, fmt.Errorf("PCR index %d out of range for selection size %d", pcr, sizeOfSelect)
		}
		bitPos := pcr % 8
		bitmap[bytePos] |= (1 << bitPos)
	}
	pcrs.Write(bitmap)

	// because in our case TPM2_PolicyPCR is the first (and only) policy
	// in the policy session, the old policy digest is set to zero.
	// xxx : we should adjust this when we have multiple policies.
	oldPolicyDigest := make([]byte, sha256.Size)

	// Final calculation : Hash( oldPolicyDigest || TPM_CC_PolicyPCR || pcrs || digestTPM )
	h := sha256.New()
	h.Write(oldPolicyDigest)
	binary.Write(h, binary.BigEndian, uint32(TPM_CC_PolicyPCR))
	h.Write(pcrs.Bytes())
	h.Write(digestTPM.Bytes())

	return h.Sum(nil), nil
}

// getRuntimePCRValues reads the current PCR values from TPM for the given PCR indexes.
func getRuntimePCRValues(tpmPath string, pcrIndices []int) (map[int][]byte, error) {
	rwc, err := tpm2.OpenTPM(tpmPath)
	if err != nil {
		return nil, err
	}
	defer rwc.Close()

	pcrValues := make(map[int][]byte)
	for _, pdx := range pcrIndices {
		val, err := tpm2.ReadPCR(rwc, pdx, tpm2.AlgSHA256)
		if err != nil {
			return nil, fmt.Errorf("failed to read PCR %d: %v", pdx, err)
		}
		pcrValues[pdx] = val
	}

	return pcrValues, nil
}

// recoverPolicyPCRIndexes tries to find the correct combination of PCR indexes used
// in the policy PCR by checking all possible subsets of the candidate PCRs,
// it should compute at max 2^14 = 16384 combinations, which should happen in the
// order of microseconds.
func recoverPolicyPCRIndexes(tpmPath string, targetDigest []byte, candidatePcrs []int) ([]int, error) {
	pcrValues, err := getRuntimePCRValues(tpmPath, candidatePcrs)
	if err != nil {
		return nil, fmt.Errorf("failed to get runtime PCR values: %v", err)
	}

	// There are 2^n subsets for n candidate PCRs
	n := len(candidatePcrs)
	limit := 1 << n
	for i := 0; i < limit; i++ {
		var subset []int
		for j := 0; j < n; j++ {
			// If the j-th bit of i is set (1), include candidates[j]
			if i&(1<<j) != 0 {
				subset = append(subset, candidatePcrs[j])
			}
		}
		digest, err := computePolicyPCRAuthDigest(pcrValues, subset)
		if err == nil && bytes.Equal(digest, targetDigest) {
			return subset, nil
		}
	}

	return nil, fmt.Errorf("no valid PCR index combination found")
}

// GetDiskKeyPolicyPcrOrDefault returns the PCR selection to use for sealing the disk key.
// It reads from the (controller given) saved sealing PCRs file if it exists,
// otherwise it return the default policy.
func GetDiskKeyPolicyPcrOrDefault(path string) tpm2.PCRSelection {
	if lockFile, err := fileutils.AcquireLock(path, false); err == nil {
		defer lockFile.Close()

		vaultPolicyPcr := types.VaultKeyPolicyPCR{}
		if f, err := os.Open(path); err == nil {
			defer f.Close()

			data, err := io.ReadAll(f)
			if err == nil && len(data) > 0 {
				if err := json.Unmarshal(data, &vaultPolicyPcr); err == nil {
					if err := ValidatePolicyPcr(vaultPolicyPcr); err == nil {
						return tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: vaultPolicyPcr.Indexes}
					}
				}
			}
		}
	}

	// If there is no saved policy, or saved policy was invalid, return the default policy.
	return tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: DefaultDiskKeySealingPCRs.PCRs}
}

// RecoverDiskKeyPolicyPcr tries to recover the PCR selection used for sealing
// the disk key by comparing the auth digest in the sealed key public area
// with the computed policy PCR digests from current PCR values. it first tries
// the default PCR selection, if that fails it tries to find the correct PCR
// indexes by checking all possible subsets of the default PCRs.
func RecoverDiskKeyPolicyPcr() (tpm2.PCRSelection, error) {
	authDigest, err := getDiskKeyAuthDigest(TpmDevicePath, TpmSealedDiskPubHdl)
	if err != nil {
		return tpm2.PCRSelection{}, err
	}

	// Use the Quote PCR values, which includes all possible PCRs used for sealing
	runtimePCRs := PcrListForQuote.PCRs
	pcrs, err := getRuntimePCRValues(TpmDevicePath, runtimePCRs)
	if err != nil {
		return tpm2.PCRSelection{}, err
	}

	// Give the default PCRs a chance before full recovery
	computedDigest, err := computePolicyPCRAuthDigest(pcrs, DefaultDiskKeySealingPCRs.PCRs)
	if err == nil && bytes.Equal(computedDigest, authDigest) {
		// Save the recovered PCR policy for future use, ignore errors
		_, _ = SaveDiskKeyPolicyPcr(types.VaultKeyPolicyPCR{Indexes: DefaultDiskKeySealingPCRs.PCRs, ID: types.PolicyPCRRecoveredDefault}, types.PolicyPcrFile)
		return DefaultDiskKeySealingPCRs, nil
	}

	// try to recover the PCR indexes used in the policy PCR
	pcrIndexes, err := recoverPolicyPCRIndexes(TpmDevicePath, authDigest, runtimePCRs)
	if err != nil {
		return tpm2.PCRSelection{}, err
	}

	// Save the recovered PCR policy for future use, ignore errors
	_, _ = SaveDiskKeyPolicyPcr(types.VaultKeyPolicyPCR{Indexes: pcrIndexes, ID: types.PolicyPCRRecovered}, types.PolicyPcrFile)
	return tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: pcrIndexes}, nil
}

// ValidatePolicyPcr validates the given VaultKeyPolicyPCR  to make sure it is
// correct and meets the minimum security requirements.
func ValidatePolicyPcr(sp types.VaultKeyPolicyPCR) error {
	// Check for maximum count (reasonable limit for PCR selection)
	if len(sp.Indexes) > PCRIndexMaxCount {
		return fmt.Errorf("too many PCRs in policy: maximum %d allowed, got %d", PCRIndexMaxCount, len(sp.Indexes))
	}

	hasPCR0 := false
	seenPCRs := make(map[int]bool)
	for _, pcr := range sp.Indexes {
		// No duplicate PCR indexes
		if seenPCRs[pcr] {
			return fmt.Errorf("duplicate PCR index %d in policy", pcr)
		}
		seenPCRs[pcr] = true
		// PCR indexes must be between 0 and 15 inclusive, PCR 16 is resettable debug PCR,
		// PCR 17-22 are used for DTRM, PCR 23 is resettable and also used for DTRM.
		if pcr < PCRIndexSRTM || pcr > PCRIndexMaxCount {
			return fmt.Errorf("invalid PCR index %d in policy: must be between 0 and 15", pcr)
		}
		// PCR 5 is used for GPT partition table and boot manager configuration is
		// volatile and unsuitable for sealing in many scenarios.
		if pcr == PCRIndexGPT {
			return fmt.Errorf("invalid policy, PCR 5 is volatile (GPT/boot manager) and should not be included")
		}
		// PCR 0, SRTM, must be included
		if pcr == PCRIndexSRTM {
			hasPCR0 = true
		}
	}
	if !hasPCR0 {
		return fmt.Errorf("PCR 0 must be in the list")
	}

	return nil
}

// SaveDiskKeyPolicyPcr saves the PCR policy indexes to a file,
// beware that this function will crash the service if it fails to write the file.
func SaveDiskKeyPolicyPcr(sp types.VaultKeyPolicyPCR, policyPath string) (bool, error) {
	// Sort the PCR indexes, so we always have a consistent order for comparison.
	sort.Ints(sp.Indexes)

	lockFile, err := fileutils.AcquireLock(policyPath, true)
	if err != nil {
		// xxx : should we fatal here?
		return false, fmt.Errorf("failed to acquire lock for writing policy PCR to %s: %w", policyPath, err)
	}
	defer lockFile.Close()

	if f, err := os.Open(policyPath); err == nil {
		defer f.Close()

		existingPolicy := types.VaultKeyPolicyPCR{}
		data, err := io.ReadAll(f)
		if err == nil && len(data) > 0 {
			if err := json.Unmarshal(data, &existingPolicy); err == nil {
				sort.Ints(existingPolicy.Indexes)
				if slices.Equal(existingPolicy.Indexes, sp.Indexes) && existingPolicy.ID == sp.ID {
					return false, nil
				}
			}
		}
	}

	// If there is a different existing policy, overwrite it with the new one.
	policyData, err := json.Marshal(sp)
	if err != nil {
		return false, fmt.Errorf("failed to marshal new policy PCR (id=%d, pcrs=%v): %w", sp.ID, sp.Indexes, err)
	}
	if err := fileutils.WriteRename(policyPath, policyData); err != nil {
		// Crash the service, this gives the system to try and recover at the next boot
		log.Fatalf("failed to write new policy PCR (id=%d, pcrs=%v) to %s: %v", sp.ID, sp.Indexes, policyPath, err)
	}

	return true, nil
}

// GetTpmLogFileNames returns paths to saved TPM logs
func GetTpmLogFileNames() (string, string) {
	return measurementLogSealSuccess, measurementLogUnsealFail
}

// GetTpmLogBackupFileNames returns paths to saved TPM logs for previous boot
func GetTpmLogBackupFileNames() (string, string) {
	sealSuccessBackupPath := fmt.Sprintf("%s-backup", measurementLogSealSuccess)
	unsealFailBackupPath := fmt.Sprintf("%s-backup", measurementLogUnsealFail)
	return sealSuccessBackupPath, unsealFailBackupPath
}

// GetBootVariablesDirNames returns paths to saved boot variables directories
func GetBootVariablesDirNames() (string, string) {
	return bootVariablesSealSuccess, bootVariablesUnsealFail
}

// SealedKeyType holds different types of sealed key
// defined below
type SealedKeyType uint32

// Different sealed key types, for logging purposes
const (
	SealedKeyTypeUnknown     SealedKeyType = iota + 0 //Invalid
	SealedKeyTypeReused                               //Sealed key is cloned from legacy key
	SealedKeyTypeNew                                  //Sealed key is not cloned from legacy key
	SealedKeyTypeUnprotected                          //Sealed key is not available, using legacy key
)

// String returns verbose string for SealedKeyType value
func (s SealedKeyType) String() string {
	switch s {
	case SealedKeyTypeUnknown:
		return "Unsealing failed"
	case SealedKeyTypeReused:
		return "Key is copied and protected using PCRs"
	case SealedKeyTypeNew:
		return "Key is new and protected using PCRs"
	case SealedKeyTypeUnprotected:
		return "Key is unprotected, because PCR-SHA256 bank is absent"
	default:
		return "Unknown type, this is an implementation error"
	}
}

// TpmPrivateKey is Custom implementation of crypto.PrivateKey interface
type TpmPrivateKey struct {
	PublicKey crypto.PublicKey
}

// Helper structure to pack ecdsa signature for ASN1 encoding
type ecdsaSignature struct {
	R, S *big.Int
}

var myDevicePublicKey crypto.PublicKey

// SetDevicePublicKey is needed for the self-signed bootstrap
func SetDevicePublicKey(pubkey crypto.PublicKey) {
	myDevicePublicKey = pubkey
}

// Public implements crypto.PrivateKey interface
func (s TpmPrivateKey) Public() crypto.PublicKey {
	if myDevicePublicKey != nil {
		ecdsaPublicKey := myDevicePublicKey.(*ecdsa.PublicKey)
		return ecdsaPublicKey
	}
	clientCertBytes, err := os.ReadFile(types.DeviceCertName)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(clientCertBytes)
	var cert *x509.Certificate
	cert, _ = x509.ParseCertificate(block.Bytes)
	ecdsaPublicKey := cert.PublicKey.(*ecdsa.PublicKey)
	return ecdsaPublicKey
}

// Sign implements crypto.PrivateKey interface
func (s TpmPrivateKey) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	R, S, err := TpmSign(digest)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ecdsaSignature{R, S})
}

// CreateKey helps creating various keys, according to the supplied template, and hierarchy,
// we pass TPM path here because in some places we pass socket rather than char device.
func CreateKey(log *base.LogObject, TpmPath string, keyHandle, ownerHandle tpmutil.Handle, template tpm2.Public, overwrite bool) error {
	rw, err := tpm2.OpenTPM(TpmPath)
	if err != nil {
		log.Errorln(err)
		return err
	}
	defer rw.Close()

	if !overwrite {
		//don't overwrite if key already exists, and if the attributes match up
		pub, _, _, err := tpm2.ReadPublic(rw, keyHandle)
		if err == nil && pub.Attributes == template.Attributes {
			log.Noticef("Attributes match up, not re-creating 0x%X", keyHandle)
			return nil
		} else if err == nil {
			//key is present, but attributes not matching
			log.Noticef("Attribute mismatch, re-creating 0x%X", keyHandle)
		} else {
			//key is not present
			log.Noticef("key is not present, re-creating 0x%X", keyHandle)
		}
	}
	handle, _, err := tpm2.CreatePrimary(rw,
		tpm2.HandleOwner,
		PcrSelection,
		EmptyPassword,
		EmptyPassword,
		template)
	if err != nil {
		return fmt.Errorf("create 0x%x failed: %s, do BIOS reset of TPM", keyHandle, err)
	}
	// This call tries to remove the old index if it exists,
	// so no harm if it fails.
	if err := tpm2.EvictControl(rw, EmptyPassword, tpm2.HandleOwner, keyHandle, keyHandle); err != nil {
		log.Warnf("EvictControl failed: %v", err)
	}
	if err := tpm2.EvictControl(rw, EmptyPassword, tpm2.HandleOwner, handle, keyHandle); err != nil {
		return fmt.Errorf("EvictControl failed: %v, do BIOS reset of TPM", err)
	}

	return nil
}

// ReadOwnerCrdl returns credential specific to this device
func ReadOwnerCrdl() (string, error) {
	tpmOwnerPasswdBytes, err := os.ReadFile(TpmCredentialsFileName)
	if err != nil {
		return "", err
	}
	tpmOwnerPasswd := string(tpmOwnerPasswdBytes)
	if len(tpmOwnerPasswd) > MaxPasswdLength {
		tpmOwnerPasswd = tpmOwnerPasswd[0:MaxPasswdLength]
	}
	return tpmOwnerPasswd, nil
}

// TpmSign is used by external packages to get a digest signed by
// device key in TPM
func TpmSign(digest []byte) (*big.Int, *big.Int, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, nil, err
	}
	defer rw.Close()

	tpmOwnerPasswd, err := ReadOwnerCrdl()
	if err != nil {
		return nil, nil, fmt.Errorf("fetching TPM credentials failed: %w", err)
	}

	//XXX This "32" should really come from Hash algo used.
	if len(digest) > 32 {
		digest = digest[:32]
	}

	scheme := &tpm2.SigScheme{
		Alg:  tpm2.AlgECDSA,
		Hash: tpm2.AlgSHA256,
	}
	sig, err := tpm2.Sign(rw, TpmDeviceKeyHdl,
		tpmOwnerPasswd, digest, nil, scheme)
	if err != nil {
		return nil, nil, fmt.Errorf("signing data using TPM failed: %w", err)
	}
	return sig.ECC.R, sig.ECC.S, nil
}

// IsTpmEnabled checks if TPM is being used by software for creating device cert
// Note that this must not be called before the device certificate has been generated
func IsTpmEnabled() bool {
	return fileutils.FileExists(nil, types.DeviceCertName) &&
		!fileutils.FileExists(nil, types.DeviceKeyName)
}

// GetRandom returns a random []byte of requested length
func GetRandom(numBytes uint16) ([]byte, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, err
	}
	defer rw.Close()
	return tpm2.GetRandom(rw, numBytes)
}

// GetModelName combines vendor1 and vendor2 values into a string
func GetModelName(vendorValue1 uint32, vendorValue2 uint32) string {
	uintToByteArr := func(value uint32) []byte {
		get8 := func(val uint32, offset uint32) uint8 {
			return (uint8)((val >> ((3 - offset) * 8)) & 0xff)
		}
		var i uint32
		var bytes []byte
		for i = 0; i < uint32(unsafe.Sizeof(value)); i++ {
			c := get8(value, i)
			bytes = append(bytes, c)
		}
		return bytes
	}
	var model []byte
	model = append(model, uintToByteArr(vendorValue1)...)
	model = append(model, uintToByteArr(vendorValue2)...)
	return string(model)
}

// GetFirmwareVersion converts v1, v2 values from TPM properties to string
func GetFirmwareVersion(v1 uint32, v2 uint32) string {
	get16 := func(val uint32, offset uint32) uint16 {
		return uint16((val >> ((1 - offset) * 16)) & 0xFFFF)
	}
	return fmt.Sprintf("%d.%d.%d.%d", get16(v1, 0), get16(v1, 1),
		get16(v2, 0), get16(v2, 1))
}

// GetTpmProperty fetches a given property id, and returns it as uint32
func GetTpmProperty(propID tpm2.TPMProp) (uint32, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return 0, err
	}
	defer rw.Close()

	v, _, err := tpm2.GetCapability(rw, tpm2.CapabilityTPMProperties,
		1, uint32(propID))
	if err != nil {
		return 0, err
	}
	prop, ok := v[0].(tpm2.TaggedProperty)
	if !ok {
		return 0, fmt.Errorf("fetching TPM property %X failed", propID)
	}
	return prop.Value, nil
}

// FetchTpmSwStatus returns states reflecting SW usage of TPM
func FetchTpmSwStatus() info.HwSecurityModuleStatus {
	if _, err := os.Stat(TpmDevicePath); err != nil {
		//No TPM found on this system
		return info.HwSecurityModuleStatus_NOTFOUND
	}
	if IsTpmEnabled() {
		//TPM is found and is used by software
		return info.HwSecurityModuleStatus_ENABLED
	}

	//TPM is found but not being used by software
	return info.HwSecurityModuleStatus_DISABLED
}

// Refer to https://trustedcomputinggroup.org/wp-content/uploads/TCG-TPM-Vendor-ID-Registry-Version-1.01-Revision-1.00.pdf
// These byte sequences in uint32 format is actually ASCII representation of TPM
// vendor ID. Since they are abbreviated names, we are having a map here to show
// a more verbose form of vendor name
var vendorRegistry = map[uint32]string{
	0x414D4400: "AMD",
	0x41544D4C: "Atmel",
	0x4252434D: "Broadcom",
	0x48504500: "HPE",
	0x49424d00: "IBM",
	0x49465800: "Infineon",
	0x494E5443: "Intel",
	0x4C454E00: "Lenovo",
	0x4D534654: "Microsoft",
	0x4E534D20: "National SC",
	0x4E545A00: "Nationz",
	0x4E544300: "Nuvoton",
	0x51434F4D: "Qualcomm",
	0x534D5343: "SMSC",
	0x53544D20: "ST Microelectronics",
	0x534D534E: "Samsung",
	0x534E5300: "Sinosun",
	0x54584E00: "Texas Instruments",
	0x57454300: "Winbond",
	0x524F4343: "Fuzhou Rockchip",
	0x474F4F47: "Google",
}

// ErrNoTPM is returned if no TPM is found
var ErrNoTPM = errors.New("No TPM")

// FetchTpmHwInfo returns TPM Hardware properties
func FetchTpmHwInfo() (string, error) {
	//If we had done this earlier, return the last result
	if tpmHwInfo != "" {
		return tpmHwInfo, nil
	}

	//Take care of non-TPM platforms
	if _, err := os.Stat(TpmDevicePath); err != nil {
		return "", ErrNoTPM
	}
	//First time. Fetch it from TPM and cache it.
	v1, err := GetTpmProperty(tpm2.Manufacturer)
	if err != nil {
		return "", err
	}
	v2, err := GetTpmProperty(tpm2.VendorString1)
	if err != nil {
		return "", err
	}
	v3, err := GetTpmProperty(tpm2.VendorString2)
	if err != nil {
		return "", err
	}
	v4, err := GetTpmProperty(tpm2.FirmwareVersion1)
	if err != nil {
		return "", err
	}
	v5, err := GetTpmProperty(tpm2.FirmwareVersion2)
	if err != nil {
		return "", err
	}
	tpmHwInfo = fmt.Sprintf("%s-%s, FW Version %s", vendorRegistry[v1],
		GetModelName(v2, v3),
		GetFirmwareVersion(v4, v5))

	return tpmHwInfo, nil
}

// FetchTpmHwInfoDescription returns TPM Hardware properties in a string
func FetchTpmHwInfoDescription() (string, error) {
	tpmHwInfo, err := FetchTpmHwInfo()
	if errors.Is(err, ErrNoTPM) {

		return tpmHwInfo, nil
	}
	return tpmHwInfo, err
}

// GetSpecVersion returns TPM specification version string
func GetSpecVersion() (string, error) {
	value, err := GetTpmProperty(tpm2.FamilyIndicator)
	if err != nil {
		return "", err
	}
	hx, err := hex.DecodeString(fmt.Sprintf("%08x", value))
	if err != nil {
		return "", err
	}
	specVersion := bytes.Trim(hx, "\x00")
	return string(specVersion), nil
}

// FetchVaultKey retrieves TPM part of the vault key
func FetchVaultKey(log *base.LogObject) ([]byte, error) {
	present, err := diskKeyPresent(log, TpmDiskKeyHdl, "legacy")
	if err != nil {
		return nil, err
	}
	var key []byte
	if present {
		if key, err = readDiskKey(); err != nil {
			return nil, fmt.Errorf("reading the legacy disk key: %w", err)
		}
		log.Noticef("successfully read the legacy disk key from TPM")
	} else {
		log.Noticef("no legacy disk key in the TPM, generating a new one")
		//
		//Note on why we are using GetRandom here:
		//We are using raw_key option to protect the encryption/decryption protector:
		//https://github.com/google/fscrypt#using-a-raw-key-protector
		//
		//fscrypt wants a random 32-byte binary value as the raw key value. It uses
		//it as a seed to further derive an AES key which will then protect the actual
		//key used in encryption and decryption of the data on disk.
		//
		//To satisfy randomness, we are using TPM's native RNG component (preferred
		//over /dev/urandom):
		//https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part1_Architecture_pub.pdf
		//
		//The name "key" may be confusing here, as in it is not a key per se. It is a seed value AFAIK.
		//But that is what fscrypt uses, so I borrowed the same term for uniformity.
		//
		key, err = GetRandom(vaultKeyLength)
		if err != nil {
			return nil, fmt.Errorf("GetRandom failed: %w", err)
		}
		err = writeDiskKey(key)
		if err != nil {
			return nil, fmt.Errorf("writing legacy Key to TPM failed: %w", err)
		}
	}
	return key, nil
}

func writeDiskKey(key []byte) error {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return err
	}
	defer rw.Close()

	//not an error if it fails
	tpm2.NVUndefineSpace(rw, EmptyPassword,
		tpm2.HandleOwner, TpmDiskKeyHdl)

	// Define space in NV storage and clean up afterwards or subsequent runs will fail.
	if err := tpm2.NVDefineSpace(rw,
		tpm2.HandleOwner,
		TpmDiskKeyHdl,
		EmptyPassword,
		EmptyPassword,
		nil,
		tpm2.AttrOwnerWrite|tpm2.AttrOwnerRead,
		uint16(len(key)),
	); err != nil {
		return fmt.Errorf("NVDefineSpace failed: %w", err)
	}

	// Write the data
	if err := tpm2.NVWrite(rw, tpm2.HandleOwner, TpmDiskKeyHdl,
		EmptyPassword, key, 0); err != nil {
		return fmt.Errorf("NVWrite failed: %w", err)
	}
	return nil
}

// FetchLegacyVaultKey returns the legacy, unsealed vault key for a TPM without
// a SHA-256 PCR bank, as FetchVaultKey does. It returns an error when the TPM
// holds a sealed disk key: such a TPM has the bank, so the answer that led here
// is wrong, and the legacy key does not open a vault sealed with that key.
func FetchLegacyVaultKey(log *base.LogObject) ([]byte, error) {
	sealed, err := diskKeyPresent(log, TpmSealedDiskPrivHdl, "sealed")
	if err != nil {
		return nil, err
	}
	if sealed {
		return nil, errors.New("refusing the legacy disk key: the TPM reports no SHA-256 PCR bank but holds a sealed disk key")
	}
	return FetchVaultKey(log)
}

func readDiskKey() ([]byte, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	// Read all of the data with NVReadEx
	keyBytes, err := tpm2.NVReadEx(rw, TpmDiskKeyHdl,
		tpm2.HandleOwner, EmptyPassword, 0)
	if err != nil {
		return nil, fmt.Errorf("NVReadEx failed: %w", err)
	}
	return keyBytes, nil
}

// FetchSealedVaultKey fetches Vault key sealed into TPM2.0,
// and unseals it. If the key is not present, it generates
// a new key and seals it into TPM2.0.
func FetchSealedVaultKey(log *base.LogObject) ([]byte, error) {
	sha256Bank, err := PCRBankSHA256Supported(log)
	if err != nil {
		return nil, err
	}
	if !sha256Bank {
		//On platforms without PCR Bank SHA256, we can't
		//generate a sealed key. On those platforms,
		//FetchSealedVaultKey becomes FetchLegacyVaultKey.
		//Ideally we should not reach here if we are
		//creating vault for the first time, this is to
		//handle upgrade scenario, where vault is already
		//present with legacy key, and we are trying to
		//move it to a sealed one.
		return FetchLegacyVaultKey(log)
	}

	sealedKeyPresent, err := diskKeyPresent(log, TpmSealedDiskPrivHdl, "sealed")
	if err != nil {
		return nil, err
	}
	// A key already sealed (e.g. by an EVE that did not check the firmware
	// PCRs) is still unsealed below; only a new seal needs them measured.
	if !sealedKeyPresent {
		measured, err := firmwarePCRsMeasured(log)
		if err != nil {
			return nil, err
		}
		if !measured {
			log.Warnf("firmware left PCR(s) %v unextended in the SHA-256 bank, so a sealed disk key "+
				"would not be tamper-protected; using the unsealed legacy disk key instead",
				criticalFirmwarePCRs)
			return FetchLegacyVaultKey(log)
		}
	}
	legacyKeyPresent := false
	if !sealedKeyPresent {
		if legacyKeyPresent, err = diskKeyPresent(log, TpmDiskKeyHdl, "legacy"); err != nil {
			return nil, err
		}
	}

	// Determine the PCR selection to use
	pcrSelection := GetDiskKeyPolicyPcrOrDefault(types.PolicyPcrFile)

	if !sealedKeyPresent && !legacyKeyPresent {
		log.Noticef("neither legacy nor sealed disk key present, generating a fresh key")
		//Fresh install, generate a new key
		//
		//Note on why we are using GetRandom here:
		//We are using raw_key option to protect the encryption/decryption protector:
		//https://github.com/google/fscrypt#using-a-raw-key-protector
		//
		//fscrypt wants a random 32-byte binary value as the raw key value. It uses
		//it as a seed to further derive an AES key which will then protect the actual
		//key used in encryption and decryption of the data on disk.
		//
		//To satisfy randomness, we are using TPM's native RNG component (preferred
		//over /dev/urandom):
		//https://trustedcomputinggroup.org/wp-content/uploads/TCG_TPM2_r1p59_Part1_Architecture_pub.pdf
		//
		//The name "key" may be confusing here, as in it is not a key per se. It is a seed value AFAIK.
		//But that is what fscrypt uses, so I borrowed the same term for uniformity.
		//
		key, err := GetRandom(vaultKeyLength)
		if err != nil {
			return nil, fmt.Errorf("GetRandom failed: %w", err)
		}
		err = SealDiskKey(log, key, pcrSelection)
		if err != nil {
			return nil, fmt.Errorf("sealing the fresh disk key failed: %w", err)
		}

		log.Noticef("successfully sealed the fresh disk key into TPM")
	}

	if !sealedKeyPresent && legacyKeyPresent {
		log.Noticef("only legacy disk key present, using it")
		//XXX: we need a migration path for existing installations.
		//hence re-using the current key here. i.e. if we end up creating
		//a new random key here, and we fail the upgrade, the fallback
		//image will not be able to unlock the vault, and we will not be
		//able to do any upgrade either (since the base image is downloaded
		//to vault as well).
		//Hence, we do it in two-steps:
		//First clone the existing key(not sealed), and make it a sealed key.
		//In a subsequent release, rotate the sealed key to a new one.
		//Upgrade path will be to first upgrade to a) first release and then b)
		key, err := readDiskKey()
		if err != nil {
			return nil, fmt.Errorf("retrieving the legacy disk key from TPM failed: %w", err)
		}

		log.Noticef("try to convert the legacy key into a sealed key")

		err = SealDiskKey(log, key, pcrSelection)
		if err != nil {
			return nil, fmt.Errorf("sealing the legacy disk key into TPM failed: %w", err)
		}
	}
	//sealedKeyPresent && !legacyKeyPresent : unseal
	//sealedKeyPresent && legacyKeyPresent  : unseal
	if sealedKeyPresent {
		log.Noticef("sealed disk key present int TPM, about to unseal it")
	}
	//at this point, we have a key sealed into TPM
	key, err := UnsealDiskKeyWithRecovery(log, pcrSelection)
	if err == nil {
		// be more verbose, lets celebrate
		log.Noticef("successfully unsealed the disk key from TPM")
	}

	return key, err
}

// sealDiskKeyLegacy seals key into TPM using the legacy go-tpm API without
// parameter encryption. Used as fallback when the TPM does not support AES-128-CFB.
func sealDiskKeyLegacy(log *base.LogObject, key []byte, pcrSel tpm2.PCRSelection) error {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return err
	}
	defer rw.Close()

	tpm2.NVUndefineSpace(rw, EmptyPassword,
		tpm2.HandleOwner, TpmSealedDiskPubHdl)

	tpm2.NVUndefineSpace(rw, EmptyPassword,
		tpm2.HandleOwner, TpmSealedDiskPrivHdl)

	//Note on any abrupt power failure at this point, and the result of it
	//We should be ok, since the key supplied here can be
	//a)
	//  FetchSealedDiskKey(), which will again supply either same value
	//  (if cloning it from non-sealed copy) or generate a new random value(fresh install)
	//  both are ok, since we are yet to setup the vault in both the cases
	//
	//or b)
	//  key received from Controller post attestation, in which case, we will
	//  again get the same key back post-reboot as well

	session, policy, err := PolicyPCRSession(rw, pcrSel)
	if err != nil {
		return fmt.Errorf("PolicyPCRSession failed: %w", err)
	}

	//Don't need the handle, we need only the policy for sealing
	if err := tpm2.FlushContext(rw, session); err != nil {
		return fmt.Errorf("flushing session handle %v failed: %w", session, err)
	}

	priv, public, err := tpm2.Seal(rw, TpmSRKHdl, EmptyPassword, EmptyPassword, policy, key)
	if err != nil {
		return fmt.Errorf("sealing the disk key into TPM failed: %w", err)
	}

	// Define space in NV storage and clean up afterwards or subsequent runs will fail.
	if err := tpm2.NVDefineSpace(rw,
		tpm2.HandleOwner,
		TpmSealedDiskPrivHdl,
		EmptyPassword,
		EmptyPassword,
		nil,
		tpm2.AttrOwnerWrite|tpm2.AttrOwnerRead,
		uint16(len(priv)),
	); err != nil {
		return fmt.Errorf("NVDefineSpace %v failed: %w", TpmSealedDiskPrivHdl, err)
	}

	// Write the private data
	if err := tpm2.NVWrite(rw, tpm2.HandleOwner, TpmSealedDiskPrivHdl,
		EmptyPassword, priv, 0); err != nil {
		return fmt.Errorf("NVWrite %v failed: %w", TpmSealedDiskPrivHdl, err)
	}

	// Define space in NV storage
	if err := tpm2.NVDefineSpace(rw,
		tpm2.HandleOwner,
		TpmSealedDiskPubHdl,
		EmptyPassword,
		EmptyPassword,
		nil,
		tpm2.AttrOwnerWrite|tpm2.AttrOwnerRead,
		uint16(len(public)),
	); err != nil {
		return fmt.Errorf("NVDefineSpace %v failed: %w", TpmSealedDiskPubHdl, err)
	}
	// Write the public data
	if err := tpm2.NVWrite(rw, tpm2.HandleOwner, TpmSealedDiskPubHdl,
		EmptyPassword, public, 0); err != nil {
		return fmt.Errorf("NVWrite %v failed: %w", TpmSealedDiskPubHdl, err)
	}

	return nil
}

// tpmProbeAttempts and tpmProbeRetryDelay bound the retries of a TPM read
// whose answer EVE must not guess: whether a disk key exists, or what the TPM
// supports. The TPM can answer a command with a transient warning such as
// NV_UNAVAILABLE, and opening the device or talking to it can fail.
const (
	tpmProbeAttempts   = 3
	tpmProbeRetryDelay = time.Second
)

// retryTPMProbe runs probe until it returns no error, at most tpmProbeAttempts
// times, logging each failure as an error. A probe error wrapped in
// tpmNotSupported is the answer false, taken without a retry and logged as a
// warning. what names the question for the log. A nil log logs through the
// standard logger.
func retryTPMProbe(log *base.LogObject, what string, probe func() (bool, error)) (bool, error) {
	for attempt := 1; ; attempt++ {
		answer, err := probe()
		if err == nil {
			return answer, nil
		}
		var notSupported tpmNotSupported
		if errors.As(err, &notSupported) {
			probeLogf(log, logrus.WarnLevel, "%s: the TPM answered %v; taking it as not supported",
				what, notSupported.rc)
			return false, nil
		}
		probeLogf(log, logrus.ErrorLevel, "%s (attempt %d/%d): %v", what, attempt, tpmProbeAttempts, err)
		if attempt == tpmProbeAttempts {
			return false, fmt.Errorf("%s: %w", what, err)
		}
		time.Sleep(tpmProbeRetryDelay)
	}
}

// tpmNotSupported carries the TPM response code that answers a probe "not
// supported": a format-1 code, about the command's parameters, handles or
// sessions, which a retry would repeat. A format-0 code such as RC_FAILURE or
// RC_INITIALIZE describes the TPM's state, not the feature, and is an error.
type tpmNotSupported struct{ rc error }

func (e tpmNotSupported) Error() string { return e.rc.Error() }
func (e tpmNotSupported) Unwrap() error { return e.rc }

// probeLogf logs at level through log, or through the standard logger when log
// is nil.
func probeLogf(log *base.LogObject, level logrus.Level, format string, args ...interface{}) {
	switch {
	case log == nil:
		logrus.StandardLogger().Logf(level, format, args...)
	case level == logrus.ErrorLevel:
		log.Errorf(format, args...)
	case level == logrus.WarnLevel:
		log.Warnf(format, args...)
	default:
		log.Noticef(format, args...)
	}
}

// diskKeyPresent reports whether the disk key NV index at handle holds a key,
// retrying a TPM error. It returns an error when the TPM keeps failing, which
// the caller must not read as an absent key: that would replace the key the
// vault is encrypted with.
func diskKeyPresent(log *base.LogObject, handle tpmutil.Handle, kind string) (bool, error) {
	return retryTPMProbe(log, fmt.Sprintf("checking for the %s disk key", kind),
		func() (bool, error) { return checkDiskKeyPresence(handle) })
}

// nvIndexWritten reports whether the NV index at handle is defined and has
// been written. Only the TPM reporting the index undefined, or defined and
// never written (a seal cut between define and write), yields false; every
// other failure is returned.
func nvIndexWritten(handle tpmutil.Handle) (bool, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return false, fmt.Errorf("OpenTPM failed: %w", err)
	}
	defer rw.Close()

	pub, err := tpm2.NVReadPublic(rw, handle)
	var handleErr tpm2.HandleError
	if errors.As(err, &handleErr) && handleErr.Code == tpm2.RCHandle {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("NVReadPublic(%#x) failed: %w", handle, err)
	}
	return pub.Attributes&tpm2.AttrWritten != 0, nil
}

// unsealDiskKeyLegacy unseals key from TPM using the legacy go-tpm API without
// parameter encryption. Used as fallback when the TPM does not support AES-128-CFB.
func unsealDiskKeyLegacy(pcrSel tpm2.PCRSelection) ([]byte, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	// Read all of the data with NVReadEx
	priv, err := tpm2.NVReadEx(rw, TpmSealedDiskPrivHdl,
		tpm2.HandleOwner, EmptyPassword, 0)
	if err != nil {
		return nil, fmt.Errorf("NVReadEx %v failed: %w", TpmSealedDiskPrivHdl, err)
	}
	// Read all of the data with NVReadEx
	pub, err := tpm2.NVReadEx(rw, TpmSealedDiskPubHdl,
		tpm2.HandleOwner, EmptyPassword, 0)
	if err != nil {
		return nil, fmt.Errorf("NVReadEx %v failed: %w", TpmSealedDiskPubHdl, err)
	}

	sealedObjHandle, _, err := tpm2.Load(rw, TpmSRKHdl, "", pub, priv)
	if err != nil {
		return nil, fmt.Errorf("loading the disk key into TPM failed: %w", err)
	}
	defer tpm2.FlushContext(rw, sealedObjHandle)

	session, _, err := PolicyPCRSession(rw, pcrSel)
	if err != nil {
		return nil, fmt.Errorf("PolicyPCRSession failed: %w", err)
	}
	defer tpm2.FlushContext(rw, session)

	key, err := tpm2.UnsealWithSession(rw, session, sealedObjHandle, EmptyPassword)
	if err != nil {
		return nil, fmt.Errorf("UnsealWithSession failed: %w", err)
	}
	return key, nil
}

// SealDiskKey seals key into TPM, with provided PCRs. If the TPM supports
// AES-128-CFB, it uses salted HMAC sessions with parameter encryption to
// protect the key on the CPU-TPM bus. Otherwise, it falls back to the
// legacy unencrypted seal path.
func SealDiskKey(log *base.LogObject, key []byte, pcrSel tpm2.PCRSelection) error {
	// Never seal to firmware anchor PCRs that were left at their all-zero
	// reset value. An all-zero PCR 0 or 4 means firmware did not extend the
	// SHA-256 bank, so the value is forgeable by any code running after
	// ExitBootServices (EVE's GRUB is unsigned) and the seal would provide
	// no tamper protection.
	if zeroed, err := unextendedCriticalPCRs(); err != nil {
		return fmt.Errorf("checking firmware PCRs before sealing: %w", err)
	} else if len(zeroed) > 0 {
		return fmt.Errorf("refusing to seal disk key: firmware anchor PCR(s) %v are all-zero in the SHA-256 bank, measured-boot chain is not anchored (TPM Carte Blanche attack)", zeroed)
	}

	aesCFB, err := tpmSupportsAES128CFB(log)
	if err != nil {
		return err
	}
	if aesCFB {
		log.Noticef("TPM supports AES-128-CFB, sealing with parameter encryption")
		if err := sealDiskKeyEncrypted(log, key, pcrSel); err != nil {
			return err
		}
	} else {
		log.Warnf("TPM does not support AES-128-CFB, sealing without parameter encryption")
		if err := sealDiskKeyLegacy(log, key, pcrSel); err != nil {
			return err
		}
	}

	// save a snapshot of current PCR values
	if err := saveDiskKeySealingPCRs(); err != nil {
		log.Warnf("saving snapshot of sealing PCRs failed: %s", err)
	}

	// In order to not lose the ability to diff and diagnose the issue,
	// first backup the previous pair of logs (if any). This is needed because
	// once the failing devices get connected to the controller to fetch the
	// backup key, we end up here again and it'll override the MeasurementLogSealSuccess
	// file content with current tpm measurement logs (which is same as the
	// content of MeasurementLogSealFail).
	if err := backupCopiedMeasurementLogs(); err != nil {
		log.Warnf("copying previous snapshot of TPM event log failed: %s", err)
	}

	// fresh start, remove old copies of measurement logs.
	removeCopiedMeasurementLogs()

	// save a copy of the current measurement log, this is also called
	// if unseal fails to have copy when we fail to unlock the vault.
	if err := copyMeasurementLog(measurementLogSealSuccess); err != nil {
		log.Warnf("copying current TPM measurement log failed: %s", err)
	}

	// save a copy of the current boot variables, this is also called
	// if unseal fails to have copy when we fail to unlock the vault.
	if err := saveBootVariables(bootVariablesSealSuccess); err != nil {
		log.Warnf("copying current boot variables failed: %s", err)
	}

	return nil
}

// UnsealDiskKey unseals key from TPM2.0. If the TPM supports AES-128-CFB,
// it uses salted HMAC sessions with parameter encryption to protect the
// key on the CPU-TPM bus. Otherwise, it falls back to the legacy
// unencrypted unseal path.
func UnsealDiskKey(log *base.LogObject, pcrSel tpm2.PCRSelection) ([]byte, error) {
	aesCFB, err := tpmSupportsAES128CFB(log)
	if err != nil {
		return nil, err
	}
	var key []byte
	if aesCFB {
		key, err = unsealDiskKeyEncrypted(pcrSel)
	} else {
		key, err = unsealDiskKeyLegacy(pcrSel)
	}

	if err != nil {
		// We get here mostly because of RCPolicyFail error, so first try to save
		// a copy of TPM measurement log, it comes handy for diagnosing the issue.
		evtLogStat := "copied (failed unseal) TPM measurement log"
		if errEvtLog := copyMeasurementLog(measurementLogUnsealFail); errEvtLog != nil {
			// just report the failure, still give FindMismatchingPCRs a chance so
			// we can at least have some partial information about why unseal failed.
			evtLogStat = fmt.Sprintf("copying (failed unseal) TPM measurement log failed: %v", errEvtLog)
		}

		// save a copy of the current boot variables
		if errSaveVars := saveBootVariables(bootVariablesUnsealFail); errSaveVars != nil {
			// just report the failure, still give FindMismatchingPCRs a chance so
			// we can at least have some partial information about why unseal failed.
			evtLogStat += fmt.Sprintf(" ,copying (failed unseal) boot variables failed: %v", errSaveVars)
		}

		// try to find out the mismatching PCR index
		mismatch, errPcrMiss := FindMismatchingPCRs()
		if errPcrMiss != nil {
			return nil, fmt.Errorf("unseal failed: %w, %s, finding mismatching PCR failed: %v", err, evtLogStat, errPcrMiss)
		}

		return nil, fmt.Errorf("unseal failed: %w, %s, possibly mismatching PCR indexes: %v", err, evtLogStat, mismatch)
	}

	return key, nil
}

// UnsealDiskKeyWithRecovery unseals key from TPM2.0, with recovery option
// to try recovering PCR indexes if saved ones don't work.
func UnsealDiskKeyWithRecovery(log *base.LogObject, pcrSel tpm2.PCRSelection) ([]byte, error) {
	log.Noticef("Trying to unseal disk key with PCRs %v", pcrSel.PCRs)

	key, unsealErr := UnsealDiskKey(log, pcrSel)
	if unsealErr == nil {
		return key, nil
	}

	log.Warnf("UnsealDiskKey failed with PCRs %v: %v, trying to recover PCR indexes", pcrSel.PCRs, unsealErr)

	// Try recovering Policy PCR indexes and try again
	pcrSelection, err := RecoverDiskKeyPolicyPcr()
	if err != nil {
		return nil, err
	}

	log.Noticef("Trying to unseal disk key with recovered PCRs %v", pcrSelection.PCRs)

	return UnsealDiskKey(log, pcrSelection)
}

// PolicyPCRSession prepares TPM2 Auth Policy session, with PCR as the policy
func PolicyPCRSession(rw io.ReadWriteCloser, pcrSel tpm2.PCRSelection) (tpmutil.Handle, []byte, error) {
	session, _, err := tpm2.StartAuthSession(
		rw,
		/*tpmkey=*/ tpm2.HandleNull,
		/*bindkey=*/ tpm2.HandleNull,
		/*nonceCaller=*/ make([]byte, 16),
		/*encryptedSalt=*/ nil,
		/*sessionType=*/ tpm2.SessionPolicy,
		/*symmetric=*/ tpm2.AlgNull,
		/*authHash=*/ tpm2.AlgSHA256)
	if err != nil {
		return tpm2.HandleNull, nil, fmt.Errorf("StartAuthSession failed: %w", err)
	}
	defer func() {
		if session != tpm2.HandleNull && err != nil {
			tpm2.FlushContext(rw, session)
		}
	}()

	if err = tpm2.PolicyPCR(rw, session, nil, pcrSel); err != nil {
		return session, nil, fmt.Errorf("PolicyPCR failed: %w", err)
	}

	policy, err := tpm2.PolicyGetDigest(rw, session)
	if err != nil {
		return session, nil, fmt.Errorf("PolicyGetDigest failed: %w", err)
	}
	return session, policy, nil
}

// CompareLegacyandSealedKey compares legacy and sealed keys
// to record if we are using a new key for sealed vault
func CompareLegacyandSealedKey(log *base.LogObject) SealedKeyType {
	present, err := nvIndexWritten(TpmSealedDiskPrivHdl)
	if err != nil {
		log.Warnf("CompareLegacyandSealedKey: %v", err)
	}
	if !present {
		return SealedKeyTypeUnprotected
	}
	legacyKey, err := readDiskKey()
	if err != nil {
		//no cloning case, return SealedKeyTypeNew
		return SealedKeyTypeNew
	}

	pcrSelection := GetDiskKeyPolicyPcrOrDefault(types.PolicyPcrFile)
	unsealedKey, err := UnsealDiskKeyWithRecovery(log, pcrSelection)
	if err != nil {
		//key is present but can't unseal it
		//but legacy key is present
		//at this point, vault is probably locked up
		return SealedKeyTypeUnknown
	}
	if bytes.Equal(legacyKey, unsealedKey) {
		//Same, return SealedKeyTypeReused
		return SealedKeyTypeReused
	}
	return SealedKeyTypeNew
}

// WipeOutStaleSealedKeyIfAny checks and deletes
// sealed vault key
func WipeOutStaleSealedKeyIfAny() error {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return err
	}
	defer rw.Close()

	tpm2.NVUndefineSpace(rw, EmptyPassword,
		tpm2.HandleOwner, TpmSealedDiskPubHdl)

	tpm2.NVUndefineSpace(rw, EmptyPassword,
		tpm2.HandleOwner, TpmSealedDiskPrivHdl)

	return nil
}

// PCRBankSHA256Enabled reports whether the TPM has a SHA-256 PCR bank. It
// returns false when the TPM cannot be read; a caller that must not take that
// for an absent bank uses PCRBankSHA256Supported.
func PCRBankSHA256Enabled() bool {
	supported, _ := PCRBankSHA256Supported(nil)
	return supported
}

// PCRBankSHA256Supported reports whether the TPM has a SHA-256 PCR bank,
// retrying a failed read. It returns an error when the TPM cannot be read. A
// definite answer is cached for the life of the process; an error is not, but
// callers that arrive while a probe is running wait for it and share its
// answer, error included. It is safe for concurrent use.
func PCRBankSHA256Supported(log *base.LogObject) (bool, error) {
	pcrBank256Mu.Lock()
	switch pcrBank256Status {
	case PCRBank256StatusSupported:
		pcrBank256Mu.Unlock()
		return true, nil
	case PCRBank256StatusNotSupported:
		pcrBank256Mu.Unlock()
		return false, nil
	}
	if call := pcrBank256Probe; call != nil {
		call.waiters++
		pcrBank256Mu.Unlock()
		<-call.done
		return call.supported, call.err
	}
	call := &pcrBankProbeCall{done: make(chan struct{})}
	pcrBank256Probe = call
	pcrBank256Mu.Unlock()

	call.supported, call.err = pcrBankSHA256Probe(log)

	pcrBank256Mu.Lock()
	pcrBank256Probe = nil
	switch {
	case call.err != nil:
		if call.waiters > 0 {
			probeLogf(log, logrus.WarnLevel, "SHA-256 PCR bank probe failed; sharing the error with %d waiting callers",
				call.waiters)
		}
	case call.supported:
		pcrBank256Status = PCRBank256StatusSupported
	default:
		pcrBank256Status = PCRBank256StatusNotSupported
	}
	pcrBank256Mu.Unlock()
	close(call.done)
	return call.supported, call.err
}

// pcrBankProbeCall is a probe in progress, shared by the callers waiting on it.
type pcrBankProbeCall struct {
	done      chan struct{}
	supported bool
	err       error
	waiters   int
}

// pcrBankSHA256Probe answers the bank question for PCRBankSHA256Supported;
// tests replace it.
var pcrBankSHA256Probe = func(log *base.LogObject) (bool, error) {
	tpmEnabled := IsTpmEnabled()
	supported := false
	if tpmEnabled {
		var err error
		supported, err = retryTPMProbe(log, "checking for the SHA-256 PCR bank",
			probePCRBankSHA256)
		if err != nil {
			return false, err
		}
	}
	probeLogf(log, logrus.InfoLevel, "SHA-256 PCR bank supported: %t (TPM enabled: %t)",
		supported, tpmEnabled)
	return supported, nil
}

// DiskKeySealingSupported reports whether a new disk key can be sealed into
// the TPM: the TPM is in use, has a SHA-256 PCR bank, and firmware extended
// the critical firmware PCRs (criticalFirmwarePCRs) in it. Firmware that does
// no measured boot leaves those PCRs at their all-zero reset value, which any
// later code can reproduce, so a seal against them gives no tamper protection
// and SealDiskKey refuses it. It returns an error when the TPM cannot be read.
func DiskKeySealingSupported(log *base.LogObject) (bool, error) {
	sha256Bank, err := PCRBankSHA256Supported(log)
	if err != nil || !sha256Bank {
		return false, err
	}
	return firmwarePCRsMeasured(log)
}

// firmwarePCRsMeasured reports whether firmware extended every critical
// firmware PCR in the SHA-256 bank, which the caller must have checked is
// allocated. It retries a failed read and returns an error when the TPM cannot
// be read; a definite answer is cached for the life of the process.
func firmwarePCRsMeasured(log *base.LogObject) (bool, error) {
	switch firmwarePCRsStatus {
	case firmwarePCRsMeasuredState:
		return true, nil
	case firmwarePCRsUnmeasuredState:
		return false, nil
	}
	measured, err := retryTPMProbe(log, "checking for firmware measurements in the SHA-256 PCR bank",
		func() (bool, error) {
			zeroed, err := unextendedCriticalPCRs()
			return len(zeroed) == 0, err
		})
	if err != nil {
		return false, err
	}
	probeLogf(log, logrus.InfoLevel, "firmware measured PCR(s) %v in the SHA-256 bank: %t",
		criticalFirmwarePCRs, measured)
	if measured {
		firmwarePCRsStatus = firmwarePCRsMeasuredState
	} else {
		firmwarePCRsStatus = firmwarePCRsUnmeasuredState
	}
	return measured, nil
}

// probePCRBankSHA256 reads PCR 0 from the SHA-256 bank. The TPM leaves an
// unallocated bank out of a successful response, and a format-1 TPM error is
// the same answer to every retry; both mean the bank is absent. Any other
// failure is returned as an error.
func probePCRBankSHA256() (bool, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return false, err
	}
	defer rw.Close()

	pcrs, err := tpm2.ReadPCRs(rw, tpm2.PCRSelection{Hash: tpm2.AlgSHA256, PCRs: []int{0}})
	if err != nil {
		if isLegacyFmt1TPMError(err) {
			return false, tpmNotSupported{rc: err}
		}
		return false, fmt.Errorf("PCR_Read: %w", err)
	}
	_, ok := pcrs[0]
	return ok, nil
}

// isLegacyFmt1TPMError reports whether err, from the legacy go-tpm API, is a
// format-1 TPM response code: a parameter, handle or session error.
func isLegacyFmt1TPMError(err error) bool {
	var (
		param   tpm2.ParameterError
		handle  tpm2.HandleError
		session tpm2.SessionError
	)
	return errors.As(err, &param) || errors.As(err, &handle) || errors.As(err, &session)
}

// unextendedCriticalPCRs reads the critical firmware PCRs (criticalFirmwarePCRs)
// from the SHA-256 bank and returns those still at their all-zero reset value.
// An all-zero firmware PCR means firmware never extended the SHA-256 bank for it,
// so the value can be reproduced (forged) by any code that runs after
// ExitBootServices. Sealing to such a PCR provides no tamper protection
// (TPM Carte Blanche attack).
func unextendedCriticalPCRs() ([]int, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	zero := make([]byte, sha256.Size)
	zeroed := make([]int, 0, len(criticalFirmwarePCRs))
	for _, idx := range criticalFirmwarePCRs {
		val, err := tpm2.ReadPCR(rw, idx, tpm2.AlgSHA256)
		if err != nil {
			return nil, fmt.Errorf("reading PCR %d from SHA-256 bank: %w", idx, err)
		}
		if bytes.Equal(val, zero) {
			zeroed = append(zeroed, idx)
		}
	}
	return zeroed, nil
}

func backupCopiedMeasurementLogs() error {
	sealSuccessBackupPath, unsealFailBackupPath := GetTpmLogBackupFileNames()

	if fileutils.FileExists(nil, measurementLogSealSuccess) {
		if err := os.Rename(measurementLogSealSuccess, sealSuccessBackupPath); err != nil {
			return fmt.Errorf("failed to backup tpm \"seal success event\" previously copied measurement log: %w", err)
		}
	}

	if fileutils.FileExists(nil, measurementLogUnsealFail) {
		if err := os.Rename(measurementLogUnsealFail, unsealFailBackupPath); err != nil {
			_ = os.Rename(sealSuccessBackupPath, measurementLogSealSuccess)
			return fmt.Errorf("failed to backup tpm \"unseal fail event\" previously copied measurement log: %w", err)
		}
	}

	return nil
}

func removeCopiedMeasurementLogs() {
	os.Remove(measurementLogSealSuccess)
	os.Remove(measurementLogUnsealFail)
}

func copyMeasurementLog(dstPath string) error {
	var appendErr error
	tpmEventLog, err := os.ReadFile(types.TpmMeasurementLogFile)
	if err != nil {
		return fmt.Errorf("failed to read TPM measurements log file: %w", err)
	}

	measurefsEventLog, err := os.ReadFile(types.TpmMeasurefsEventLog)
	if err == nil {
		// append the measurefs event log to the tpm event log
		tpmEventLog = append(tpmEventLog, measurefsEventLog...)
	} else {
		// don't fail yet, we might still be able to copy tpm event logs
		appendErr = fmt.Errorf("failed to read measure-config measurements log file: %w", err)
	}

	err = fileutils.WriteRename(dstPath, tpmEventLog)
	if err != nil {
		if appendErr != nil {
			return fmt.Errorf("failed to copy tpm and measurefs event logs: %w, %v", err, appendErr)
		}

		return fmt.Errorf("failed to copy tpm measurement log data: %w", err)
	}

	return nil
}

func saveBootVariables(destPath string) error {
	if err := os.RemoveAll(destPath); err != nil {
		return fmt.Errorf("failed to clean directory %s: %w", destPath, err)
	}

	if err := os.MkdirAll(destPath, 0755); err != nil {
		return fmt.Errorf("failed to create directory %s: %w", destPath, err)
	}

	files, err := os.ReadDir(kernelEfiBootVarsPath)
	if err != nil {
		return fmt.Errorf("failed to read directory %s: %w", kernelEfiBootVarsPath, err)
	}

	variableSuffix := fmt.Sprintf("-%s", efiGlobalVariableGUID)
	bootOrderFileName := fmt.Sprintf(`BootOrder%s`, variableSuffix)
	regexpStr := fmt.Sprintf(`^Boot[0-9a-fA-F]{4}%s$`, variableSuffix)

	// regexp to match BootXXXX where XXXX is a 4 digit hex number
	bootVarRegexp := regexp.MustCompile(regexpStr)

	for _, file := range files {
		variableFileName := file.Name()

		if variableFileName == bootOrderFileName || bootVarRegexp.MatchString(variableFileName) {
			src := filepath.Join(kernelEfiBootVarsPath, variableFileName)

			//remove suffix for destination file
			dst := filepath.Join(destPath, variableFileName)
			dst = strings.TrimSuffix(dst, variableSuffix)

			// copy the file
			if err := fileutils.CopyFile(src, dst); err != nil {
				return fmt.Errorf("failed to copy file %s to %s: %w", src, dst, err)
			}
		}
	}

	return nil
}

func saveDiskKeySealingPCRs() error {
	trw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return err
	}
	defer trw.Close()

	readPCRs, err := readDiskKeySealingPCRs()
	if err != nil {
		return err
	}

	buff := new(bytes.Buffer)
	e := gob.NewEncoder(buff)
	err = e.Encode(readPCRs)
	if err != nil {
		return err
	}

	return fileutils.WriteRename(savedSealingPcrsFile, buff.Bytes())
}

// FindMismatchingPCRs compares saved PCR values with current PCR values and returns a
// list of PCR indices that have different values. Returns an error if PCR values cannot
// be retrieved.
func FindMismatchingPCRs() ([]int, error) {
	frw, err := os.Open(savedSealingPcrsFile)
	if err != nil {
		return nil, err
	}
	defer frw.Close()

	var savedPCRs map[int][]byte
	d := gob.NewDecoder(frw)
	err = d.Decode(&savedPCRs)
	if err != nil {
		return nil, err
	}

	readPCRs, err := readDiskKeySealingPCRs()
	if err != nil {
		return nil, err
	}

	mismatch := make([]int, 0)
	for i, savedPCR := range savedPCRs {
		readPCR, ok := readPCRs[i]
		// this should never happen, except when we update EVE and adding new
		// indexes to the DiskKeySealingPCRs, anyways, better safe than sorry!
		if !ok {
			pcrSelection := GetDiskKeyPolicyPcrOrDefault(types.PolicyPcrFile)
			return nil, fmt.Errorf("saved PCR index %d doesn't exist at run-time PCRs list %v", i, pcrSelection.PCRs)
		}

		if !bytes.Equal(readPCR, savedPCR) {
			mismatch = append(mismatch, i)
		}
	}

	sort.Ints(mismatch)
	return mismatch, nil
}

func readDiskKeySealingPCRs() (map[int][]byte, error) {
	rw, err := tpm2.OpenTPM(TpmDevicePath)
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	// get the PCR selection used for sealing
	pcrSelection := GetDiskKeyPolicyPcrOrDefault(types.PolicyPcrFile)

	// tpm2.ReadPCRs returns at most 8 PCRs, so loop over and read one by one
	readPCRs := make(map[int][]byte)
	for _, v := range pcrSelection.PCRs {
		p, err := tpm2.ReadPCR(rw, v, pcrSelection.Hash)
		if err != nil {
			return nil, err
		}

		readPCRs[v] = p
	}

	return readPCRs, nil
}

// GetCertHash computes sha256 hash of the given certificate
func GetCertHash(cert []byte, hashAlgo types.CertHashType) ([]byte, error) {
	certHash := sha256.Sum256(cert)
	switch hashAlgo {
	case types.CertHashTypeSha256First16:
		return certHash[:16], nil
	default:
		return []byte{}, fmt.Errorf("Unsupported cert hash type: %d\n", hashAlgo)
	}
}
