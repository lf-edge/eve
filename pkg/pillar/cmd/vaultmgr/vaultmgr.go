// Copyright (c) 2018-2019 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//Please note:
//As part of remote attestation, encryption key for the volume vault
//i.e. types.DefaultVaultName is sent to the Controller. This is done
//so that after an EVE upgrade, the device will fail to unseal the key
//from TPM (because PCRs have changed), and after proving that the device
//software is trustworthy (via PCR quote etc), Controller will send back
//the copy of the key to the device.

//However, in the above mechanism, it is desired that, the key is not sent
//in clear text, but instead be encrypted using a TPM based key, so that,
//the key is protected from being exposed in the Controller. To that requirement,
//in this PR, we add support to encrypt (aka key wrapping), the vault key
//using a TPM based key (we reuse ECDH key here) the device public key. Basically
//we are reusing a simplified ECDH exchange here, with both the parties being
//the same device. To decrypt the key, one has to be on the same device with
//access to the same TPM, where the private part of the ECDH key resides.
//publishVaultKey and handleVaultKeyFromControllerModify are the relevant
//methods that handle this functionality.

package vaultmgr

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"sync"
	"time"

	"github.com/lf-edge/eve-api/go/attest"
	"github.com/lf-edge/eve/pkg/pillar/agentbase"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/base"
	uc "github.com/lf-edge/eve/pkg/pillar/cmd/upgradeconverter"
	etpm "github.com/lf-edge/eve/pkg/pillar/evetpm"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"github.com/lf-edge/eve/pkg/pillar/utils/wait"
	"github.com/lf-edge/eve/pkg/pillar/vault"
	"github.com/lf-edge/eve/pkg/pillar/zboot"
	"github.com/sirupsen/logrus"
	"google.golang.org/protobuf/proto"
)

// encryptVaultKey is replaced by tests
var encryptVaultKey = etpm.EncryptDecryptUsingTpm

// vaultKeyRetryMin and vaultKeyRetryMax bound the backoff between attempts to
// encrypt and publish the vault key
const (
	vaultKeyRetryMin = 5 * time.Second
	vaultKeyRetryMax = 5 * time.Minute
)

type vaultMgrContext struct {
	agentbase.AgentBase
	pubVaultStatus            pubsub.Publication
	pubVaultKeyFromDevice     pubsub.Publication
	pubVaultConfig            pubsub.Publication
	subGlobalConfig           pubsub.Subscription
	subVaultKeyFromController pubsub.Subscription
	GCInitialized             bool // GlobalConfig initialized
	// Whether this device derives the vault key from a TPM at all; there is no
	// key mode to record or report without one.
	tpmEnabled           bool
	defaultVaultUnlocked bool
	vaultUCDone          bool
	// How the default vault was unlocked this boot, surfaced on VaultStatus.
	unlockMethod types.VaultUnlockMethod
	// How the default vault's key is derived, surfaced on VaultStatus. Stays
	// types.VaultKeyDerivationNone where no vault key is derived at all.
	keyDerivation types.VaultKeyDerivation
	// PCRs that did not match on a failed local unseal; retained so it is still
	// reported after the controller-key recovery re-seals.
	lastMismatchingPCRs []int
	// The vault key whose encryption failed, kept until it is published so
	// that it does not have to be unsealed again. vaultKeyRetry fires when the
	// next attempt is due, and is nil when none is.
	pendingVaultKey    []byte
	vaultKeyRetry      <-chan time.Time
	vaultKeyRetryDelay time.Duration
	ps                 *pubsub.PubSub
	ucChan             chan struct{}
	globalConfig       *types.ConfigItemValueMap
	// trimMu guards trimStatus and the cached trim schedule config
	// (trimCron/trimMaxSecs), all of which are read/written across the main
	// goroutine and the trim goroutines.
	trimMu              sync.Mutex
	trimStatus          types.VaultTrimStatus
	trimCron            string
	trimMaxSecs         int
	trimScheduleStarted bool

	// cli options
	args []string
}

// refreshTrimConfig caches the current trim schedule settings from
// globalConfig under trimMu. Called from the main goroutine on every
// global config update so the trim goroutine picks up changes at runtime.
func (ctx *vaultMgrContext) refreshTrimConfig() {
	ctx.trimMu.Lock()
	ctx.trimCron = ctx.globalConfig.GlobalValueString(types.VaultTrimCron)
	ctx.trimMaxSecs = int(ctx.globalConfig.GlobalValueInt(types.VaultTrimMaxSecs))
	ctx.trimMu.Unlock()
}

// getTrimConfig returns the cached cron spec and per-run timeout under trimMu.
func (ctx *vaultMgrContext) getTrimConfig() (string, time.Duration) {
	ctx.trimMu.Lock()
	defer ctx.trimMu.Unlock()
	return ctx.trimCron, time.Duration(ctx.trimMaxSecs) * time.Second
}

// setTrimStatus stores the latest vault trim status under trimMu.
func (ctx *vaultMgrContext) setTrimStatus(s types.VaultTrimStatus) {
	ctx.trimMu.Lock()
	ctx.trimStatus = s
	ctx.trimMu.Unlock()
}

// getTrimStatus returns a copy of the latest vault trim status under trimMu.
func (ctx *vaultMgrContext) getTrimStatus() types.VaultTrimStatus {
	ctx.trimMu.Lock()
	defer ctx.trimMu.Unlock()
	return ctx.trimStatus
}

// ProcessAgentSpecificCLIFlags process received CLI options
func (ctxPtr *vaultMgrContext) ProcessAgentSpecificCLIFlags(flagSet *flag.FlagSet) {
	ctxPtr.args = flagSet.Args()
}

const (
	agentName = "vaultmgr"
	// Time limits for event loop handlers
	errorTime   = 3 * time.Minute
	warningTime = 40 * time.Second
)

var (
	logger            *logrus.Logger
	log               *base.LogObject
	vaultConfig       types.VaultConfig
	vaultConfigInited bool
	handler           vault.Handler
)

// publishVaultConfig: publishes vault config and also updates in memory vaultConfig
func publishVaultConfig(ctx *vaultMgrContext, tpmKeyOnly bool) {
	config := types.VaultConfig{}
	config.TpmKeyOnly = tpmKeyOnly

	key := config.Key()
	log.Notice("Publishing Vault Config with tpmKeyOnly ", tpmKeyOnly)
	pub := ctx.pubVaultConfig
	pub.Publish(key, config)
	vaultConfig = config
}

func initializeSelfPublishHandles(ps *pubsub.PubSub, ctx *vaultMgrContext) {
	//to publish vault status to other agents
	pubVaultStatus, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.VaultStatus{},
		})
	if err != nil {
		log.Fatal(err)
	}
	pubVaultStatus.ClearRestarted()
	ctx.pubVaultStatus = pubVaultStatus

	//to publish encrypted vault key to controller
	pubVaultKeyFromDevice, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: types.EncryptedVaultKeyFromDevice{},
		})
	if err != nil {
		log.Fatal(err)
	}
	pubVaultKeyFromDevice.ClearRestarted()
	ctx.pubVaultKeyFromDevice = pubVaultKeyFromDevice

	//to publish vault config to myself
	pubVaultConfig, err := ps.NewPublication(
		pubsub.PublicationOptions{
			AgentName:  agentName,
			TopicType:  types.VaultConfig{},
			Persistent: true,
		})
	if err != nil {
		log.Fatal(err)
	}
	item, err := pubVaultConfig.Get("global")
	if err != nil {
		vaultConfigInited = false
		log.Notice("Could not find vault config")
	} else {
		vaultConfig = item.(types.VaultConfig)
		vaultConfigInited = true
		log.Notice("Vault config inited with tpmkeyonly ", vaultConfig.TpmKeyOnly)
	}
	ctx.pubVaultConfig = pubVaultConfig
}

// vaultKeyMode reports the TpmKeyOnly value to try deriving the vault key
// with: the recorded mode when there is one, otherwise TPM-key-only, which is
// how a vault created today is keyed.
//
// Neither answer is treated as a fact. A merged-key vault whose recorded mode
// is gone gets the wrong value here, and so does one whose mode was recorded
// by a boot that guessed. Unlocking falls back to the other derivation either
// way, and the caller persists whichever opened the vault.
func vaultKeyMode() bool {
	if vaultConfigInited {
		return vaultConfig.TpmKeyOnly
	}
	log.Notice("No persisted vault config; trying tpmKeyOnly first")
	return true
}

// vaultSupported reports whether the persist filesystem is one that sets up a
// vault at all. On any other filesystem no vault key is derived, so a key
// derivation reported for it would describe nothing.
func vaultSupported() bool {
	persistFsType := persist.ReadPersistType()
	switch persistFsType {
	case types.PersistExt4, types.PersistZFS:
		return true
	}
	log.Noticef("unsupported %s filesystem, ignoring vault config setup",
		persistFsType)
	return false
}

// keyDerivationOf names a TpmKeyOnly value for VaultStatus.
func keyDerivationOf(tpmKeyOnly bool) types.VaultKeyDerivation {
	if tpmKeyOnly {
		return types.VaultKeyDerivationTPMOnly
	}
	return types.VaultKeyDerivationTPMAndConstant
}

// recordVaultKeyMode persists the key-derivation mode the vault is actually
// keyed with, so the next boot starts from it, and reports it on VaultStatus.
// Called after an unlock or a create has succeeded. Persisting is skipped
// while what is recorded already agrees -- what is left covers both a mode no
// boot has recorded yet and one a recreate has since invalidated.
func recordVaultKeyMode(ctx *vaultMgrContext) {
	if !ctx.tpmEnabled {
		return
	}
	tpmKeyOnly := handler.GetHandlerOptions().TpmKeyOnlyMode
	if vaultSupported() {
		ctx.keyDerivation = keyDerivationOf(tpmKeyOnly)
	}
	if vaultConfigInited && vaultConfig.TpmKeyOnly == tpmKeyOnly {
		return
	}
	publishVaultConfig(ctx, tpmKeyOnly)
	vaultConfigInited = true
}

// runVaultOp runs a vault setup, unlock or removal on a separate goroutine and
// waits for it, refreshing the watchdog touch file while it runs. On EVE-k a
// vault carried over from EVE-kvm is copied into a new zvol, so these
// operations block for a time that scales with the vault contents, and the
// libzfs and mount calls they make can neither be interrupted nor report
// progress.
func runVaultOp(ps *pubsub.PubSub, op func() error) error {
	done := make(chan error, 1)
	go func() { done <- op() }()

	stillRunning := time.NewTicker(25 * time.Second)
	defer stillRunning.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-stillRunning.C:
			ps.StillRunning(agentName, warningTime, errorTime)
		}
	}
}

// Run is the entrypoint for running vaultmgr as a standalone program
func Run(ps *pubsub.PubSub, loggerArg *logrus.Logger, logArg *base.LogObject, arguments []string, baseDir string) int {
	logger = loggerArg
	log = logArg

	// Context to pass around
	ctx := vaultMgrContext{
		ps:           ps,
		ucChan:       make(chan struct{}),
		globalConfig: types.DefaultConfigItemValueMap(),
	}

	// do we run a single command, or long-running service?
	// if any args defined, will run that single command and exit.
	// otherwise, will run the agent
	var (
		command string
		args    []string
	)
	if len(arguments) > 0 {
		command = arguments[0]
	}
	if len(arguments) > 1 {
		args = arguments[1:]
	}

	handler = vault.GetHandler(log)

	// if an explicit command was given, run that command and return, else run the agent
	if command != "" {
		return runCommand(ps, command, args)
	}

	agentArgs := []agentbase.AgentOpt{agentbase.WithBaseDir(baseDir), agentbase.WithArguments(arguments), agentbase.WithPidFile()}
	agentbase.Init(&ctx, logger, log, agentName, agentArgs...)

	log.Functionf("Starting %s\n", agentName)

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(15 * time.Second)
	ps.StillRunning(agentName, warningTime, errorTime)

	// Wait until we have been onboarded aka know our own UUID, but we don't use the UUID
	_, err := wait.WaitForOnboarded(ps, log, agentName, warningTime, errorTime)
	if err != nil {
		log.Fatal(err)
	}
	log.Functionf("processed onboarded")

	// Look for global config such as log levels
	subGlobalConfig, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.ConfigItemValueMap{},
		Persistent:    false,
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleGlobalConfigCreate,
		ModifyHandler: handleGlobalConfigModify,
		DeleteHandler: handleGlobalConfigDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subGlobalConfig = subGlobalConfig
	subGlobalConfig.Activate()

	// Look for encrypted vault key coming from Controller
	subVaultKeyFromController, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedagent",
		MyAgentName:   agentName,
		TopicImpl:     types.EncryptedVaultKeyFromController{},
		Activate:      false,
		Ctx:           &ctx,
		CreateHandler: handleVaultKeyFromControllerCreate,
		ModifyHandler: handleVaultKeyFromControllerModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}

	ctx.subVaultKeyFromController = subVaultKeyFromController
	subVaultKeyFromController.Activate()

	// Pick up debug aka log level before we start real work
	for !ctx.GCInitialized {
		log.Functionf("waiting for GCInitialized")
		select {
		case change := <-subGlobalConfig.MsgChan():
			subGlobalConfig.ProcessChange(change)
		case <-stillRunning.C:
		}
		ps.StillRunning(agentName, warningTime, errorTime)
	}
	log.Functionf("processed GlobalConfig")

	// initialize publishing handles
	initializeSelfPublishHandles(ps, &ctx)
	tpmEnabled := etpm.IsTpmEnabled()
	ctx.tpmEnabled = tpmEnabled
	options := vault.HandlerOptions{
		// Reading it once at startup is enough: a partition that is already
		// committed cannot become uncommitted, and one committed later is
		// picked up on the next boot, which is when leftovers matter again.
		CurrentPartitionCommitted: zboot.IsCurrentPartitionStateActive(),
	}
	if tpmEnabled {
		options.TpmKeyOnlyMode = vaultKeyMode()
		// The derivation reported until an unlock resolves it. A vault that
		// never opens keeps this value, which names what was tried.
		if vaultSupported() {
			ctx.keyDerivation = keyDerivationOf(options.TpmKeyOnlyMode)
		}
	}
	handler.SetHandlerOptions(options)

	if tpmEnabled {
		log.Noticef("about to setup the vault and fetch the disk key from TPM")
	} else {
		log.Noticef("about to setup the vault without TPM")
	}
	// if TPM available, this sets up the fscrypt and eventually calls FetchSealedVaultKey
	if err := runVaultOp(ps, handler.SetupDefaultVault); err != nil {
		log.Errorf("SetupDefaultVault failed, err: %v", err)
		// Local unseal failed. On a TPM device this is usually a PCR policy
		// mismatch; record which PCRs differ so it is visible on VaultStatus and
		// in one clear log line, instead of being inferable only from the unseal
		// error. The vault will be unlocked later via the controller key.
		if tpmEnabled {
			if mism, perr := etpm.FindMismatchingPCRs(); perr == nil {
				ctx.lastMismatchingPCRs = mism
				log.Noticef("vault %s local TPM unseal FAILED; mismatching PCRs=%v; awaiting controller key",
					types.DefaultVaultName, mism)
			} else {
				log.Warnf("vault %s local TPM unseal FAILED; could not determine mismatching PCRs: %v",
					types.DefaultVaultName, perr)
			}
		}
		getAndPublishAllVaultStatuses(&ctx)
	} else {
		log.Noticef("vault is setup and unlocked successfully")
		recordVaultKeyMode(&ctx)
		ctx.defaultVaultUnlocked = true
		if tpmEnabled {
			ctx.unlockMethod = types.VaultUnlockTPMLocalSealed
		} else {
			ctx.unlockMethod = types.VaultUnlockNoTPM
		}
		log.Noticef("vault %s unlocked: method=%s",
			types.DefaultVaultName, ctx.unlockMethod)
	}
	if ctx.defaultVaultUnlocked || !tpmEnabled {
		// Now that vault is unlocked, run upgrade converter and schedule
		// periodic vault trim. In case of non-TPM platforms, we do this
		// irrespective of defaultVaultUnlocked.
		startPostVaultReconcile(&ctx)
		startVaultTrimSchedule(&ctx)
	}

	// publish vault key to Controller, if required
	if err := publishVaultKey(&ctx, types.DefaultVaultName); err != nil {
		log.Errorf("Failed to publish Vault Key, %v", err)
	}

	for {
		select {
		case change := <-subGlobalConfig.MsgChan():
			// Keep the cached trim schedule (and log level) current so the
			// trim goroutine picks up config changes without a reboot.
			subGlobalConfig.ProcessChange(change)
		case change := <-subVaultKeyFromController.MsgChan():
			subVaultKeyFromController.ProcessChange(change)
		case <-stillRunning.C:
			ps.StillRunning(agentName, warningTime, errorTime)
		case <-ctx.vaultKeyRetry:
			if err := publishEncryptedVaultKey(&ctx, types.DefaultVaultName,
				ctx.pendingVaultKey); err != nil {
				log.Errorf("Failed to publish Vault Key, %v", err)
			}
		case <-ctx.ucChan:
			log.Notice("upgradeconverter(post-vault) Completed")
			ctx.vaultUCDone = true
			// Publish current status of vault
			getAndPublishAllVaultStatuses(&ctx)
		}
	}
}

func runCommand(ps *pubsub.PubSub, command string, _ []string) int {
	switch command {
	case "setupDeprecatedVaults":
		if err := handler.SetupDeprecatedVaults(); err != nil {
			log.Error(err)
			return 1
		}
	case "waitUnsealed":
		if err := wait.WaitForVault(ps, log, agentName, warningTime, errorTime); err != nil {
			log.Fatal(err)
			return 1
		}
	default:
		log.Errorf("Unknown command %s", command)
		return 1
	}
	return 0
}

func handleGlobalConfigCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleGlobalConfigImpl(ctxArg, key, statusArg)
}

func handleGlobalConfigModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleGlobalConfigImpl(ctxArg, key, statusArg)
}

func handleGlobalConfigImpl(ctxArg interface{}, key string,
	statusArg interface{}) {

	ctx := ctxArg.(*vaultMgrContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigImpl: ignoring %s\n", key)
		return
	}
	log.Functionf("handleGlobalConfigImpl for %s\n", key)
	gcp := agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	if gcp != nil {
		ctx.GCInitialized = true
		ctx.globalConfig = gcp
		ctx.refreshTrimConfig()
	}
	log.Functionf("handleGlobalConfigImpl done for %s\n", key)
}

func handleGlobalConfigDelete(ctxArg interface{}, key string,
	statusArg interface{}) {

	ctx := ctxArg.(*vaultMgrContext)
	if key != "global" {
		log.Functionf("handleGlobalConfigDelete: ignoring %s\n", key)
		return
	}
	log.Functionf("handleGlobalConfigDelete for %s\n", key)
	agentlog.HandleGlobalConfig(log, ctx.subGlobalConfig, agentName,
		ctx.CLIParams().DebugOverride, logger)
	ctx.globalConfig = types.DefaultConfigItemValueMap()
	ctx.refreshTrimConfig()
	log.Functionf("handleGlobalConfigDelete done for %s\n", key)
}

func handleVaultKeyFromControllerCreate(ctxArg interface{}, key string,
	keyArg interface{}) {
	handleVaultKeyFromControllerImpl(ctxArg, key, keyArg)
}

func handleVaultKeyFromControllerModify(ctxArg interface{}, key string,
	keyArg interface{}, oldStatusArg interface{}) {
	handleVaultKeyFromControllerImpl(ctxArg, key, keyArg)
}

func handleVaultKeyFromControllerImpl(ctxArg interface{}, key string,
	keyArg interface{}) {

	ctx := ctxArg.(*vaultMgrContext)
	if !etpm.IsTpmEnabled() {
		log.Notice("Receiving Vault key on device without active TPM usage. Ignoring")
		return
	}

	keyFromController, ok := keyArg.(types.EncryptedVaultKeyFromController)
	if !ok {
		log.Fatalf("[VAULT] Unexpected pub type %T", keyArg)
	}
	if keyFromController.Name != types.DefaultVaultName {
		log.Warnf("Ignoring unknown vault %s", keyFromController.Name)
		return
	}
	log.Tracef("Processing EncryptedVaultKeyFromController %s\n", key)
	if len(keyFromController.EncryptedVaultKey) > 0 {
		keyData := &attest.AttestVolumeKeyData{}
		if err := proto.Unmarshal(keyFromController.EncryptedVaultKey, keyData); err != nil {
			log.Errorf("Failed to unmarshal keyData %v", err)
			return
		}
		decryptedKey, err := etpm.EncryptDecryptUsingTpm(keyData.EncryptedKey, false)
		if err != nil {
			log.Errorf("Failed to decrypt Controller provided key data: %v", err)
			return
		}

		hash := sha256.New()
		hash.Write(decryptedKey)
		digest256 := hash.Sum(nil)
		if !bytes.Equal(digest256, keyData.DigestSha256) {
			log.Errorf("Computed SHA is not matching provided SHA")
			return
		}
		log.Functionf("Computed and provided SHA are matching")

		policyChanged := false
		if keyFromController.PolicyPcr.PolicyPresent {
			if err := etpm.ValidatePolicyPcr(keyFromController.PolicyPcr); err != nil {
				log.Warnf("Controller provided Policy PCR [ID:%d] is is not valid, ignoring it : %v",
					keyFromController.PolicyPcr.ID, err)
			} else {
				policyChanged, err = etpm.SaveDiskKeyPolicyPcr(keyFromController.PolicyPcr, types.PolicyPcrFile)
				if err != nil {
					// This should never happen, just in case (SaveDiskKeyPolicyPcr calls Fatal on disk xerror)
					log.Errorf("Failed to save controller provided Policy PCR: %v", err)
				} else {
					log.Noticef("Saved controller provided Policy PCR with id: %d", keyFromController.PolicyPcr.ID)
				}
			}
		}

		// if policy has changed, or we have not yet unlocked the vault,
		// re-seal the disk key we got from controller.
		if policyChanged || !ctx.defaultVaultUnlocked {
			sealable, err := etpm.DiskKeySealingSupported(log)
			if err != nil {
				log.Errorf("Cannot tell whether the disk key can be sealed: %v", err)
				return
			}
			if !sealable {
				log.Warnf("Not re-sealing the disk key (Vault Unlocked: %v, Policy Changed: %v): "+
					"no SHA-256 PCR bank, or firmware did not measure the boot",
					ctx.defaultVaultUnlocked, policyChanged)
				return
			}
			log.Noticef("Re-sealing disk key, Vault Unlocked: %v, Policy Changed: %v", ctx.defaultVaultUnlocked, policyChanged)

			pcrSelection := etpm.GetDiskKeyPolicyPcrOrDefault(types.PolicyPcrFile)
			err = etpm.SealDiskKey(log, decryptedKey, pcrSelection)
			if err != nil {
				log.Errorf("Failed to re-seal disk key in TPM %v", err)
				return
			}
		}

		// If we have already unlocked the vault, nothing to do
		if ctx.defaultVaultUnlocked {
			return
		}

		log.Noticef("Sealed key in TPM, unlocking %s", types.DefaultVaultName)
		err = runVaultOp(ctx.ps, handler.UnlockDefaultVault)
		if err != nil {
			log.Errorf("Failed to unlock vault after receiving Controller key, %v",
				err)
			return
		}

		recordVaultKeyMode(ctx)

		// The local unseal had failed (that is why we are here); record that the
		// unlock came from the controller key, so the distinction is visible on
		// VaultStatus rather than only inferable from the log sequence.
		ctx.unlockMethod = types.VaultUnlockControllerKey
		log.Noticef("vault %s unlocked: method=controller-key mismatchingPCRs=%v",
			types.DefaultVaultName, ctx.lastMismatchingPCRs)

		//Log the type of key used for unlocking default vault
		log.Noticef("%s unlocked using key type %s", types.DefaultVaultName,
			etpm.CompareLegacyandSealedKey(log).String())
	} else {
		// We are here if we receive no keys from controller
		if ctx.defaultVaultUnlocked {
			// if already unlocked, do nothing
			return
		}
		if !vault.IsVaultCleanupAllowed() {
			log.Warnf("Vault cleanup is not allowed")
			return
		}
		log.Warnf("Processing empty EncryptedVaultKeyFromController %s", key)
		// If we had no luck in unlock with sealed key, and receive empty EncryptedVaultKey from zedagent,
		// which indicates that we receive no keys from the controller,
		// than we cannot unlock the vault.
		// Try to remove and re-create default vault now
		if err := runVaultOp(ctx.ps, handler.RemoveDefaultVault); err != nil {
			log.Errorf("Failed to remove vault after receiving dummy Controller key: %v", err)
			return
		}
		log.Warnln("default vault removed")
		// The replacement vault is brand new, so it is never one of the
		// pre-7.10.0 merged-key vaults. Create it TPM-key-only rather than
		// with the mode carried over from the vault just removed, which may
		// itself have been wrong -- that is why this path was reached.
		options := handler.GetHandlerOptions()
		options.TpmKeyOnlyMode = true
		handler.SetHandlerOptions(options)
		if err := runVaultOp(ctx.ps, handler.SetupDefaultVault); err != nil {
			log.Errorf("SetupDefaultVault failed, err: %v", err)
			getAndPublishAllVaultStatuses(ctx)
			return
		}
		recordVaultKeyMode(ctx)
		ctx.defaultVaultUnlocked = true
		ctx.unlockMethod = types.VaultUnlockRecreated
		log.Noticef("%s re-created", types.DefaultVaultName)
	}

	// Mark the default vault as unlocked
	ctx.defaultVaultUnlocked = true

	// publish vault key to Controller
	if err := publishVaultKey(ctx, types.DefaultVaultName); err != nil {
		log.Errorf("Failed to publish Vault Key, %v", err)
	}

	// Publish current status of vault
	getAndPublishAllVaultStatuses(ctx)

	// Now that vault is unlocked, run upgrade converter and schedule periodic
	// vault trim. The main select loop, waiting on ucChan, will publish the
	// latest vault status once the reconcile is complete.
	startPostVaultReconcile(ctx)
	startVaultTrimSchedule(ctx)
}

func publishVaultKey(ctx *vaultMgrContext, vaultName string) error {
	//we try to fill EncryptedVaultKey only in case of tpm enabled
	//otherwise we leave it empty
	if !etpm.IsTpmEnabled() {
		publishVaultKeyFromDevice(ctx, vaultName, nil, false)
		return nil
	}
	if !ctx.defaultVaultUnlocked {
		log.Errorf("Vault is not yet unlocked, waiting for Controller key")
		return nil
	}
	keyBytes, err := etpm.FetchSealedVaultKey(log)
	if err != nil {
		return fmt.Errorf("failed to retrieve key from TPM %w", err)
	}
	return publishEncryptedVaultKey(ctx, vaultName, keyBytes)
}

// publishEncryptedVaultKey encrypts the vault key with the device key and
// publishes it. If the TPM fails the encryption, it returns the error and arms
// ctx.vaultKeyRetry, on which the caller's loop calls it again.
func publishEncryptedVaultKey(ctx *vaultMgrContext, vaultName string, keyBytes []byte) error {
	// if this fails, tpm manager signals the controller something is wrong with TPM
	encryptedKey, err := encryptVaultKey(keyBytes, true)
	if err != nil {
		ctx.vaultKeyRetryDelay = min(max(2*ctx.vaultKeyRetryDelay, vaultKeyRetryMin),
			vaultKeyRetryMax)
		ctx.pendingVaultKey = keyBytes
		ctx.vaultKeyRetry = time.After(ctx.vaultKeyRetryDelay)
		return fmt.Errorf("failed to encrypt vault key, retrying in %v: %w",
			ctx.vaultKeyRetryDelay, err)
	}

	hash := sha256.New()
	hash.Write(keyBytes)
	digest256 := hash.Sum(nil)

	keyData := &attest.AttestVolumeKeyData{
		EncryptedKey: encryptedKey,
		DigestSha256: digest256,
	}
	encryptedVaultKey, err := proto.Marshal(keyData)
	if err != nil {
		return fmt.Errorf("failed to Marshal keyData %w", err)
	}
	if ctx.pendingVaultKey != nil {
		log.Noticef("Publishing Vault Key after an earlier failure")
	}
	ctx.pendingVaultKey = nil
	ctx.vaultKeyRetry = nil
	ctx.vaultKeyRetryDelay = 0
	publishVaultKeyFromDevice(ctx, vaultName, encryptedVaultKey, true)
	return nil
}

func publishVaultKeyFromDevice(ctx *vaultMgrContext, vaultName string,
	encryptedVaultKey []byte, isTpmEnabled bool) {
	keyFromDevice := types.EncryptedVaultKeyFromDevice{}
	keyFromDevice.Name = vaultName
	keyFromDevice.EncryptedVaultKey = encryptedVaultKey
	keyFromDevice.IsTpmEnabled = isTpmEnabled
	key := keyFromDevice.Key()
	log.Tracef("Publishing EncryptedVaultKeyFromDevice %s\n", key)
	pub := ctx.pubVaultKeyFromDevice
	pub.Publish(key, keyFromDevice)
}

// startPostVaultReconcile runs post-unlock vault reconciliation off the main
// goroutine and signals ctx.ucChan when complete. That signal gates
// VaultStatus.ConversionComplete, which vaultmgr's waitUnsealed command — and
// therefore k3s startup in cluster-init.sh — blocks on.
//
// The vault fstrim runs first so that reclaiming a large backlog of stale
// blocks does not contend with k3s application I/O once the vault is reported
// ready. TrimVault is a no-op on non-EVE-k/non-ZFS handlers. Note that with
// VaultTrimMaxSecs set to 0 (unlimited) the trim runs to completion before
// RunPostVaultHandlers, so it can delay ConversionComplete — and therefore
// k3s startup — for as long as the trim takes; leave the timeout non-zero to
// bound this.
func startPostVaultReconcile(ctx *vaultMgrContext) {
	_, trimTimeout := ctx.getTrimConfig()
	log.Notice("Starting post-vault reconcile (vault trim + upgradeconverter)")
	go func() {
		ts := types.VaultTrimStatus{LastStartTime: time.Now()}
		ctx.setTrimStatus(ts)
		getAndPublishAllVaultStatuses(ctx)
		if err := handler.TrimVault(trimTimeout); err != nil {
			log.Errorf("TrimVault failed: %v", err)
			ts.LastError = err.Error()
		}
		ts.LastEndTime = time.Now()
		ctx.setTrimStatus(ts)
		getAndPublishAllVaultStatuses(ctx)
		uc.RunPostVaultHandlers(agentName, ctx.ps, logger, log,
			ctx.CLIParams().DebugOverride, ctx.ucChan)
	}()
}

// startVaultTrimSchedule runs fstrim on a cron schedule for ongoing ghost
// block maintenance after the boot-time trim in startPostVaultReconcile.
// Runs fully async and does not gate ConversionComplete or k3s startup.
// TrimVault is a no-op on non-EVE-k/non-ZFS handlers.
//
// The cron spec and timeout are re-read from the cached global config on every
// tick, so a controller can retune or disable (empty spec) the schedule at
// runtime. The trimScheduleStarted guard ensures at most one ticker goroutine
// even if the unlock path runs more than once.
func startVaultTrimSchedule(ctx *vaultMgrContext) {
	ctx.trimMu.Lock()
	if ctx.trimScheduleStarted {
		ctx.trimMu.Unlock()
		return
	}
	ctx.trimScheduleStarted = true
	ctx.trimMu.Unlock()

	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		var lastFired time.Time
		for t := range ticker.C {
			cronSpec, timeout := ctx.getTrimConfig()
			if cronSpec == "" {
				continue
			}
			if types.CronShouldFire(cronSpec, t, &lastFired) {
				log.Noticef("startVaultTrimSchedule: scheduled trim starting")
				ts := types.VaultTrimStatus{LastStartTime: time.Now()}
				ctx.setTrimStatus(ts)
				getAndPublishAllVaultStatuses(ctx)
				if err := handler.TrimVault(timeout); err != nil {
					log.Errorf("startVaultTrimSchedule: scheduled trim: %v", err)
					ts.LastError = err.Error()
				}
				ts.LastEndTime = time.Now()
				ctx.setTrimStatus(ts)
				getAndPublishAllVaultStatuses(ctx)
			}
		}
	}()
}

func getAndPublishAllVaultStatuses(ctx *vaultMgrContext) {
	statuses := handler.GetVaultStatuses()
	trimStatus := ctx.getTrimStatus()
	for _, status := range statuses {
		status.ConversionComplete = ctx.vaultUCDone
		// The unlock method and retained mismatching PCRs are tracked only for
		// the default vault; the deprecated vaults returned here have no unlock
		// method of their own, so leave their fields untouched.
		if status.Name == types.DefaultVaultName {
			// surface how the vault was unlocked this boot
			status.UnlockMethod = ctx.unlockMethod
			status.KeyDerivation = ctx.keyDerivation
			// If a local unseal failed, keep reporting the mismatching PCRs even
			// after the controller-key recovery unlocked (and re-sealed) the vault,
			// so the diagnostic is not lost the moment recovery succeeds.
			if len(status.MismatchingPCRs) == 0 && len(ctx.lastMismatchingPCRs) > 0 {
				status.MismatchingPCRs = ctx.lastMismatchingPCRs
			}
		}
		status.TrimStatus = trimStatus
		publishVaultStatus(ctx, *status)
	}
}

func publishVaultStatus(ctx *vaultMgrContext, status types.VaultStatus) {
	key := status.Key()
	log.Tracef("Publishing VaultStatus %s\n", key)
	pub := ctx.pubVaultStatus
	pub.Publish(key, status)
}
