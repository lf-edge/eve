// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/fscrypt/metadata"
	"google.golang.org/protobuf/proto"
)

// the critical files a real EVE /persist would hold (verified paths/names).
// The PEM certs carry a "-----END" marker so they pass the restore validity
// check; the DPCL is valid JSON.
var persistFixture = map[string]string{
	"checkpoint/lastconfig":                              "edgedevconfig-with-ssh-keys",
	"checkpoint/lastconfig.bak":                          "edgedevconfig-backup",
	"checkpoint/controllercerts":                         "controller-signing-certs",
	"checkpoint/controllercerts.bak":                     "controller-signing-certs-backup",
	"certs/ecdh.key.pem":                                 "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n",
	"certs/ecdh.cert.pem":                                "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
	"certs/attest.key.pem":                               "-----BEGIN EC PRIVATE KEY-----\nEEEE\n-----END EC PRIVATE KEY-----\n",
	"certs/attest.cert.pem":                              "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n",
	"certs/ek.cert.pem":                                  "-----BEGIN CERTIFICATE-----\nDDDD\n-----END CERTIFICATE-----\n",
	"status/nim/DevicePortConfigList/global.json":        `{"dpc":"cellular-fallback"}`,
	"status/vaultmgr/VaultConfig/global.json":            `{"TpmKeyOnly":true}`,
	".fscrypt/policies/0123456789abcdef0123456789abcdef": fixturePolicy,
	".fscrypt/protectors/fedcba9876543210":               fixtureProtector,
	// a file that must NOT be backed up (not in the patterns)
	"vault/volumes/app1.qcow2": "big-app-volume",
	"newlog/keep/log.gz":       "logs",
}

// fixturePolicy and fixtureProtector are fscrypt metadata of the shape EVE's
// vault has: one raw-key protector wrapping a v2 policy's key.
var (
	fixturePolicy = mustMarshal(&metadata.PolicyData{
		KeyDescriptor: "0123456789abcdef0123456789abcdef",
		Options: &metadata.EncryptionOptions{
			Padding:       32,
			Contents:      metadata.EncryptionOptions_AES_256_XTS,
			Filenames:     metadata.EncryptionOptions_AES_256_CTS,
			PolicyVersion: 2,
		},
		WrappedPolicyKeys: []*metadata.WrappedPolicyKey{{
			ProtectorDescriptor: "fedcba9876543210",
			WrappedKey:          fixtureWrappedKey(metadata.PolicyKeyLen),
		}},
	})
	fixtureProtector = mustMarshal(&metadata.ProtectorData{
		ProtectorDescriptor: "fedcba9876543210",
		Source:              metadata.SourceType_raw_key,
		Name:                "vault",
		WrappedKey:          fixtureWrappedKey(metadata.InternalKeyLen),
	})
)

func fixtureWrappedKey(keyLen int) *metadata.WrappedKeyData {
	return &metadata.WrappedKeyData{
		IV:           bytes.Repeat([]byte{1}, metadata.IVLen),
		EncryptedKey: bytes.Repeat([]byte{2}, keyLen),
		Hmac:         bytes.Repeat([]byte{3}, metadata.HMACLen),
	}
}

func mustMarshal(m proto.Message) string {
	b, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}

func writePersist(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		mustWrite(t, filepath.Join(root, rel), content)
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func mustRemove(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove %s: %v", path, err)
	}
}

// backedUpRels is the set of fixture paths the patterns should select.
var backedUpRels = []string{
	"checkpoint/lastconfig", "checkpoint/lastconfig.bak", "checkpoint/controllercerts",
	"checkpoint/controllercerts.bak",
	"certs/ecdh.key.pem", "certs/ecdh.cert.pem", "certs/attest.key.pem",
	"certs/attest.cert.pem", "certs/ek.cert.pem",
	"status/nim/DevicePortConfigList/global.json",
	"status/vaultmgr/VaultConfig/global.json",
	".fscrypt/policies/0123456789abcdef0123456789abcdef",
	".fscrypt/protectors/fedcba9876543210",
}

func TestBackupSelectsTheRightFiles(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)

	n, err := backupPersistFiles(persist, backup, defaultBackupPatterns)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if n != len(backedUpRels) {
		t.Errorf("backed up %d files, want %d", n, len(backedUpRels))
	}
	for _, rel := range backedUpRels {
		if _, err := os.Stat(filepath.Join(backup, rel)); err != nil {
			t.Errorf("missing from backup: %s (%v)", rel, err)
		}
	}
	// the non-pattern files must NOT be backed up
	for _, rel := range []string{"vault/volumes/app1.qcow2", "newlog/keep/log.gz"} {
		if _, err := os.Stat(filepath.Join(backup, rel)); err == nil {
			t.Errorf("%s should not have been backed up", rel)
		}
	}
}

// A pubsub writer's tmpNNN file sits next to <key>.json while it is written, then
// is renamed away. The backup takes <key>.json and <key>.json.bak only, so a temp
// file is never copied, and one that vanishes mid-backup (a dangling symlink
// stands in for it) cannot fail the backup and leave the shrink unarmed.
func TestBackupTakesPubsubFilesNotTempFiles(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	dirs := []string{
		"status/nim/DevicePortConfigList",
		"status/zedclient/OnboardingStatus",
		"status/vaultmgr/VaultConfig",
	}
	extra := map[string]string{"status/zedclient/OnboardingStatus/global.json": `{"DeviceUUID":"x"}`}
	var temps, baks []string
	for _, d := range dirs {
		extra[d+"/global.json.bak"] = `{"bak":true}`
		extra[d+"/tmp1234567890"] = `{"half-writ`
		baks = append(baks, d+"/global.json.bak")
		temps = append(temps, d+"/tmp1234567890", d+"/tmp2754452382")
	}
	writePersist(t, persist, extra)
	for _, d := range dirs {
		if err := os.Symlink(filepath.Join(persist, "no-such-file"),
			filepath.Join(persist, d, "tmp2754452382")); err != nil {
			t.Fatal(err)
		}
	}

	n, err := backupPersistFiles(persist, backup, defaultBackupPatterns)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if want := len(backedUpRels) + 1 + len(baks); n != want {
		t.Errorf("backed up %d files, want %d", n, want)
	}
	for _, rel := range baks {
		if _, err := os.Stat(filepath.Join(backup, rel)); err != nil {
			t.Errorf("missing from backup: %s (%v)", rel, err)
		}
	}
	for _, rel := range temps {
		if _, err := os.Lstat(filepath.Join(backup, rel)); err == nil {
			t.Errorf("%s should not be in the backup", rel)
		}
	}
}

// A file under a backed-up directory going missing mid-copy is a real loss: the
// backup must fail rather than arm a shrink with an incomplete copy.
func TestBackupFailsWhenFileVanishes(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if err := os.Symlink(filepath.Join(persist, "no-such-file"),
		filepath.Join(persist, ".fscrypt/policies/fedcba9876543210fedcba9876543210")); err != nil {
		t.Fatal(err)
	}

	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err == nil {
		t.Fatal("expected the backup to fail when a listed file cannot be read")
	}
}

func TestRestoreIntoWipedPersist(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}

	// simulate fsck failure: /persist recreated empty
	wiped := t.TempDir()

	restored, err := restorePersistFiles(backup, wiped)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored != len(backedUpRels) {
		t.Errorf("restored %d, want %d", restored, len(backedUpRels))
	}
	for _, rel := range backedUpRels {
		got, err := os.ReadFile(filepath.Join(wiped, rel))
		if err != nil {
			t.Errorf("not restored: %s (%v)", rel, err)
			continue
		}
		if string(got) != persistFixture[rel] {
			t.Errorf("%s content = %q, want %q", rel, got, persistFixture[rel])
		}
	}
}

// Mutable files (lastconfig, controllercerts) are kept when present and
// non-empty — they may be a legitimately newer version the stale backup must not
// clobber — and restored only when missing or empty.
func TestRestoreKeepsNewerMutableFiles(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}

	// lastconfig was updated after the backup: a non-empty, legitimately newer file.
	newer := "edgedevconfig-NEWER-than-backup"
	mustWrite(t, filepath.Join(persist, "checkpoint/lastconfig"), newer)
	// controllercerts went missing entirely.
	mustRemove(t, filepath.Join(persist, "checkpoint/controllercerts"))

	restored, err := restorePersistFiles(backup, persist)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored != 1 {
		t.Errorf("restored %d, want 1 (only the missing controllercerts)", restored)
	}
	if got, _ := os.ReadFile(filepath.Join(persist, "checkpoint/lastconfig")); string(got) != newer {
		t.Errorf("newer lastconfig was clobbered by the stale backup: got %q", got)
	}
	if got, _ := os.ReadFile(filepath.Join(persist, "checkpoint/controllercerts")); string(got) != persistFixture["checkpoint/controllercerts"] {
		t.Errorf("missing controllercerts not restored")
	}
}

// Files with a format validator are restored when the live copy is non-empty but
// malformed (truncation the size check alone would miss): a cert without its
// "-----END" marker, or a DPCL that is not valid JSON.
func TestRestoreRepairsTruncatedValidatedFiles(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}

	// ecdh key truncated: non-empty but missing the END marker -> restore.
	mustWrite(t, filepath.Join(persist, "certs/ecdh.key.pem"), "-----BEGIN EC PRIVATE KEY-----\nAAA")
	// DPCL truncated: non-empty but invalid JSON -> restore.
	mustWrite(t, filepath.Join(persist, "status/nim/DevicePortConfigList/global.json"), `{"dpc":`)
	// attest cert went missing -> restore.
	mustRemove(t, filepath.Join(persist, "certs/attest.cert.pem"))
	// ek.cert.pem and ecdh.cert.pem are intact (have END) -> kept.

	restored, err := restorePersistFiles(backup, persist)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored != 3 {
		t.Errorf("restored %d, want 3 (truncated key + invalid JSON + missing cert)", restored)
	}
	for _, rel := range []string{"certs/ecdh.key.pem", "status/nim/DevicePortConfigList/global.json", "certs/attest.cert.pem"} {
		if got, _ := os.ReadFile(filepath.Join(persist, rel)); string(got) != persistFixture[rel] {
			t.Errorf("%s not restored to the backup copy", rel)
		}
	}
}

// The vault key-derivation mode is the one backed-up file whose loss cannot be
// recovered from anywhere else: with it absent, vaultmgr infers the mode from the
// presence of /persist/vault and derives the wrong key for a TPM-key-only vault,
// which locks the vault permanently. Cover both the shapes an interrupted
// relocation leaves behind — gone, and present but truncated to invalid JSON.
func TestRestoreRecoversVaultKeyDerivationMode(t *testing.T) {
	const rel = "status/vaultmgr/VaultConfig/global.json"
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, persist string)
	}{
		{"cleared by fsck", func(t *testing.T, persist string) {
			mustRemove(t, filepath.Join(persist, rel))
		}},
		{"truncated to invalid JSON", func(t *testing.T, persist string) {
			mustWrite(t, filepath.Join(persist, rel), `{"TpmKeyOnly"`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persist := t.TempDir()
			backup := filepath.Join(t.TempDir(), "backup-persist")
			writePersist(t, persist, persistFixture)
			if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
				t.Fatalf("backup: %v", err)
			}

			tc.prepare(t, persist)

			restored, err := restorePersistFiles(backup, persist)
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			if restored != 1 {
				t.Errorf("restored %d, want 1 (the vault config)", restored)
			}
			if got, _ := os.ReadFile(filepath.Join(persist, rel)); string(got) != persistFixture[rel] {
				t.Errorf("vault config = %q, want %q", got, persistFixture[rel])
			}
		})
	}
}

// An fsck that orphans .fscrypt leaves the vault cryptographically unopenable, so
// the backup must cover both directories, and a torn copy left in place is as
// fatal as a missing one.
func TestRestoreRecoversFscryptMetadata(t *testing.T) {
	policy := ".fscrypt/policies/0123456789abcdef0123456789abcdef"
	protector := ".fscrypt/protectors/fedcba9876543210"

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, persist string)
	}{
		{"orphaned into lost+found by fsck", func(t *testing.T, persist string) {
			mustRemove(t, filepath.Join(persist, policy))
			mustRemove(t, filepath.Join(persist, protector))
		}},
		{"truncated to zero length", func(t *testing.T, persist string) {
			mustWrite(t, filepath.Join(persist, policy), "")
			mustWrite(t, filepath.Join(persist, protector), "")
		}},
		{"truncated to half length", func(t *testing.T, persist string) {
			mustWrite(t, filepath.Join(persist, policy), fixturePolicy[:len(fixturePolicy)/2])
			mustWrite(t, filepath.Join(persist, protector), fixtureProtector[:len(fixtureProtector)/2])
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			persist := t.TempDir()
			backup := filepath.Join(t.TempDir(), "backup-persist")
			writePersist(t, persist, persistFixture)
			if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
				t.Fatalf("backup: %v", err)
			}

			tc.prepare(t, persist)

			restored, err := restorePersistFiles(backup, persist)
			if err != nil {
				t.Fatalf("restore: %v", err)
			}
			if restored != 2 {
				t.Errorf("restored %d, want 2 (the policy and the protector)", restored)
			}
			for _, rel := range []string{policy, protector} {
				if got, _ := os.ReadFile(filepath.Join(persist, rel)); string(got) != persistFixture[rel] {
					t.Errorf("%s = %q, want %q", rel, got, persistFixture[rel])
				}
			}
		})
	}

	t.Run("intact and valid is kept", func(t *testing.T) {
		persist := t.TempDir()
		backup := filepath.Join(t.TempDir(), "backup-persist")
		writePersist(t, persist, persistFixture)
		if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
			t.Fatalf("backup: %v", err)
		}
		restored, err := restorePersistFiles(backup, persist)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		if restored != 0 {
			t.Errorf("restored %d, want 0", restored)
		}
	})

}

// A torn write can stop anywhere, including on a field boundary where the
// protobuf still decodes. Every proper prefix of EVE's policy and protector must
// be judged invalid, and the whole file valid.
func TestFscryptValidatorRejectsEveryTornPrefix(t *testing.T) {
	for rel, data := range map[string]string{
		".fscrypt/policies/0123456789abcdef0123456789abcdef": fixturePolicy,
		".fscrypt/protectors/fedcba9876543210":               fixtureProtector,
	} {
		if !validFscryptMetadata(rel, []byte(data)) {
			t.Errorf("%s: intact file judged invalid", rel)
		}
		for n := 0; n < len(data); n++ {
			if validFscryptMetadata(rel, []byte(data[:n])) {
				t.Errorf("%s: %d-byte prefix of %d judged valid", rel, n, len(data))
			}
		}
	}
}

func TestRestoreNoBackupDirIsNoop(t *testing.T) {
	persist := t.TempDir()
	n, err := restorePersistFiles(filepath.Join(t.TempDir(), "absent"), persist)
	if err != nil || n != 0 {
		t.Errorf("restore with no backup dir: n=%d err=%v, want 0/nil", n, err)
	}
}

func TestBackupManifestCoversEveryBackedUpFile(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}

	n, err := writeBackupManifest(backup)
	if err != nil {
		t.Fatalf("writeBackupManifest: %v", err)
	}
	if n != len(backedUpRels) {
		t.Errorf("manifest has %d entries, want %d", n, len(backedUpRels))
	}
	sums, err := readBackupManifest(backup)
	if err != nil {
		t.Fatalf("readBackupManifest: %v", err)
	}
	for _, rel := range backedUpRels {
		want, err := sha256File(filepath.Join(persist, rel))
		if err != nil {
			t.Fatalf("hash fixture %s: %v", rel, err)
		}
		if sums[rel] != want {
			t.Errorf("%s digest = %q, want %q", rel, sums[rel], want)
		}
	}
	if _, ok := sums[manifestName]; ok {
		t.Error("the manifest must not list itself")
	}
	// Re-arming over an existing backup must not fold the old manifest in.
	if n2, err := writeBackupManifest(backup); err != nil || n2 != n {
		t.Errorf("re-run: n=%d err=%v, want %d/nil", n2, err, n)
	}
}

// The case the per-type validators cannot see: an interrupted relocation leaves a
// cert at its original size and still structurally valid (its "-----END" marker
// intact), so the per-type validator alone keeps it — only the digest reveals
// the changed bytes. The repair itself is covered by TestRestoreRepairsDigestMismatch.
func TestDigestCatchesSilentCorruptionValidatorsMiss(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := writeBackupManifest(backup); err != nil {
		t.Fatalf("writeBackupManifest: %v", err)
	}

	const rel = "certs/ecdh.cert.pem"
	orig := persistFixture[rel]
	torn := strings.Replace(orig, "BBBB", "XXXX", 1) // same length, still ends with -----END
	if len(torn) != len(orig) {
		t.Fatalf("fixture setup: corruption changed the size (%d vs %d)", len(torn), len(orig))
	}
	mustWrite(t, filepath.Join(persist, rel), torn)

	// establish that the existing validator is blind to this
	need, err := needsRestore(rel, filepath.Join(persist, rel), "")
	if err != nil {
		t.Fatalf("needsRestore: %v", err)
	}
	if need {
		t.Fatal("fixture setup: needsRestore already catches this, so it proves nothing")
	}

	rep, err := verifyPersistAgainstManifest(backup, persist)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(rep.mismatch) != 1 || rep.mismatch[0] != rel {
		t.Errorf("mismatch = %v, want [%s]", rep.mismatch, rel)
	}
	if rep.checked != len(backedUpRels) || rep.matched != len(backedUpRels)-1 {
		t.Errorf("checked=%d matched=%d, want %d/%d", rep.checked, rep.matched,
			len(backedUpRels), len(backedUpRels)-1)
	}
	if len(rep.changed) != 0 || len(rep.missing) != 0 {
		t.Errorf("changed=%v missing=%v, want both empty", rep.changed, rep.missing)
	}
}

// The digest check only reports; the repair decision lives in needsRestore,
// reached through restorePersistFiles. A non-volatile file whose bytes changed
// but whose shape stayed valid (same size, END marker intact) is restored from
// the backup. A volatile file with the same damage is kept — a newer version is
// the ordinary reason its digest moved — and with no manifest at all a
// pre-manifest backup restores exactly as it did before.
func TestRestoreRepairsDigestMismatch(t *testing.T) {
	const rel = "certs/ecdh.cert.pem"
	torn := func(t *testing.T, persist string) {
		t.Helper()
		orig := persistFixture[rel]
		bad := strings.Replace(orig, "BBBB", "XXXX", 1) // same length, still ends with -----END
		if len(bad) != len(orig) {
			t.Fatalf("fixture setup: corruption changed the size (%d vs %d)", len(bad), len(orig))
		}
		mustWrite(t, filepath.Join(persist, rel), bad)
	}

	t.Run("non-volatile mismatch is repaired from the backup", func(t *testing.T) {
		persist := t.TempDir()
		backup := filepath.Join(t.TempDir(), "backup-persist")
		writePersist(t, persist, persistFixture)
		if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
			t.Fatalf("backup: %v", err)
		}
		if _, err := writeBackupManifest(backup); err != nil {
			t.Fatalf("writeBackupManifest: %v", err)
		}
		torn(t, persist)

		restored, err := restorePersistFiles(backup, persist)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		if restored != 1 {
			t.Errorf("restored %d, want 1 (the mismatching cert)", restored)
		}
		if got, _ := os.ReadFile(filepath.Join(persist, rel)); string(got) != persistFixture[rel] {
			t.Errorf("%s = %q, want the pre-shrink copy", rel, got)
		}
	})

	t.Run("volatile mismatch stays report-only", func(t *testing.T) {
		persist := t.TempDir()
		backup := filepath.Join(t.TempDir(), "backup-persist")
		writePersist(t, persist, persistFixture)
		if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
			t.Fatalf("backup: %v", err)
		}
		if _, err := writeBackupManifest(backup); err != nil {
			t.Fatalf("writeBackupManifest: %v", err)
		}
		newer := "edgedevconfig-NEWER-than-backup"
		mustWrite(t, filepath.Join(persist, "checkpoint/lastconfig"), newer)

		restored, err := restorePersistFiles(backup, persist)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		if restored != 0 {
			t.Errorf("restored %d, want 0 (a newer lastconfig must not be clobbered)", restored)
		}
		if got, _ := os.ReadFile(filepath.Join(persist, "checkpoint/lastconfig")); string(got) != newer {
			t.Errorf("lastconfig = %q, want the newer version kept", got)
		}
	})

	t.Run("no manifest restores as before", func(t *testing.T) {
		persist := t.TempDir()
		backup := filepath.Join(t.TempDir(), "backup-persist")
		writePersist(t, persist, persistFixture)
		if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
			t.Fatalf("backup: %v", err)
		}
		torn(t, persist)

		restored, err := restorePersistFiles(backup, persist)
		if err != nil {
			t.Fatalf("restore: %v", err)
		}
		if restored != 0 {
			t.Errorf("restored %d, want 0 (no manifest: the validators alone keep the file)", restored)
		}
		got, _ := os.ReadFile(filepath.Join(persist, rel))
		orig := persistFixture[rel]
		if string(got) == orig {
			t.Errorf("%s was repaired without a manifest, want the corrupt copy kept", rel)
		}
	})
}

// EVE keeps running between backup and the reboot, so a rewritten lastconfig or
// DPCL is expected and must not be reported as a mismatch.
func TestDigestTreatsEveRewritesAsExpected(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := writeBackupManifest(backup); err != nil {
		t.Fatalf("writeBackupManifest: %v", err)
	}

	mustWrite(t, filepath.Join(persist, "checkpoint/lastconfig"), "edgedevconfig-with-a-new-ssh-key")
	mustWrite(t, filepath.Join(persist, "status/nim/DevicePortConfigList/global.json"), `{"dpc":"newer"}`)

	rep, err := verifyPersistAgainstManifest(backup, persist)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(rep.mismatch) != 0 {
		t.Errorf("mismatch = %v, want empty (both files are volatile)", rep.mismatch)
	}
	if len(rep.changed) != 2 {
		t.Errorf("changed = %v, want 2 entries", rep.changed)
	}
}

// A wiped /persist is reported as missing rather than mismatched — the restore
// that follows is what repairs it.
func TestDigestReportsWipedPersistAsMissing(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := writeBackupManifest(backup); err != nil {
		t.Fatalf("writeBackupManifest: %v", err)
	}

	rep, err := verifyPersistAgainstManifest(backup, t.TempDir())
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if len(rep.missing) != len(backedUpRels) || len(rep.mismatch) != 0 || rep.matched != 0 {
		t.Errorf("missing=%d mismatch=%d matched=%d, want %d/0/0",
			len(rep.missing), len(rep.mismatch), rep.matched, len(backedUpRels))
	}
}

// A backup written by a resizer that predates the manifest must verify as skipped,
// not as a wall of mismatches.
func TestDigestSkippedWithoutManifest(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}

	rep, err := verifyPersistAgainstManifest(backup, persist)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !rep.skipped || rep.checked != 0 {
		t.Errorf("skipped=%v checked=%d, want true/0", rep.skipped, rep.checked)
	}
}

// The manifest lives in the backup dir, so restore must skip it rather than
// dropping it into /persist.
func TestRestoreDoesNotRestoreTheManifest(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	writePersist(t, persist, persistFixture)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := writeBackupManifest(backup); err != nil {
		t.Fatalf("writeBackupManifest: %v", err)
	}

	wiped := t.TempDir()
	restored, err := restorePersistFiles(backup, wiped)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	if restored != len(backedUpRels) {
		t.Errorf("restored %d, want %d (the manifest must not be counted)", restored, len(backedUpRels))
	}
	if _, err := os.Stat(filepath.Join(wiped, manifestName)); !os.IsNotExist(err) {
		t.Error("the manifest must not be restored into persist")
	}
}

// The summary line is what the soak harness greps out of the console, so its
// shape is part of the contract.
func TestDigestReportSummaryLine(t *testing.T) {
	var b strings.Builder
	digestReport{
		checked: 10, matched: 7,
		mismatch: []string{"certs/ek.cert.pem"},
		changed:  []string{"checkpoint/lastconfig"},
		missing:  []string{"certs/ecdh.cert.pem"},
	}.report(&b)
	out := b.String()
	for _, want := range []string{
		"digest MISMATCH: certs/ek.cert.pem",
		"digest missing: certs/ecdh.cert.pem",
		"digest check: checked=10 match=7 mismatch=1 changed-volatile=1 missing=1",
		"changed=checkpoint/lastconfig",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q; got:\n%s", want, out)
		}
	}

	b.Reset()
	digestReport{skipped: true}.report(&b)
	if !strings.Contains(b.String(), "digest check: skipped") {
		t.Errorf("skipped report = %q", b.String())
	}
}

// End-to-end through the subcommands: backup arms the manifest, restore verifies
// it and then cleans up, leaving nothing on /config to perturb the PCR.
func TestCmdBackupThenRestoreVerifiesAndCleansUp(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")
	writePersist(t, persist, persistFixture)

	if rc := cmdBackup([]string{"--persist", persist, "--backup-dir", backup,
		"--flag-file", flagFile, "--target", "40G"}); rc != 0 {
		t.Fatalf("cmdBackup rc=%d", rc)
	}
	if _, err := os.Stat(filepath.Join(backup, manifestName)); err != nil {
		t.Fatalf("backup must write the manifest: %v", err)
	}

	if rc := cmdRestore([]string{"--persist", persist, "--backup-dir", backup,
		"--flag-file", flagFile, "--cleanup"}); rc != 0 {
		t.Fatalf("cmdRestore rc=%d", rc)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("--cleanup must remove the backup dir, manifest included")
	}
	if _, err := os.Stat(flagFile); !os.IsNotExist(err) {
		t.Error("--cleanup must remove the flag file")
	}
}

// A retry in the same boot must not carry over copies from an earlier attempt:
// a file deleted from /persist since then would otherwise be restored.
func TestCmdBackupDropsEarlierAttempt(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")
	writePersist(t, persist, persistFixture)
	stale := "status/nim/DevicePortConfigList/old.json"
	mustWrite(t, filepath.Join(backup, stale), "{}")

	if rc := cmdBackup([]string{"--persist", persist, "--backup-dir", backup,
		"--flag-file", flagFile, "--target", "40G"}); rc != 0 {
		t.Fatalf("cmdBackup rc=%d", rc)
	}
	if _, err := os.Stat(filepath.Join(backup, stale)); !os.IsNotExist(err) {
		t.Errorf("%s from an earlier attempt must not be in the backup", stale)
	}
}

// A failed retry must leave the shrink disarmed, even when an earlier attempt
// in the same boot had armed it.
func TestCmdBackupFailedRetryDisarms(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")
	writePersist(t, persist, persistFixture)
	args := []string{"--persist", persist, "--backup-dir", backup,
		"--flag-file", flagFile, "--target", "40G"}
	if rc := cmdBackup(args); rc != 0 {
		t.Fatalf("first cmdBackup rc=%d", rc)
	}
	if err := os.Symlink(filepath.Join(persist, "no-such-file"),
		filepath.Join(persist, ".fscrypt/policies/fedcba9876543210fedcba9876543210")); err != nil {
		t.Fatal(err)
	}

	if rc := cmdBackup(args); rc == 0 {
		t.Fatal("expected the retry to fail on an unreadable file")
	}
	if _, err := os.Stat(flagFile); !os.IsNotExist(err) {
		t.Error("a failed retry must leave no flag file")
	}
}

func TestCmdBackupGrowOnlyArmsFlagNoBackup(t *testing.T) {
	persist := t.TempDir()
	// a file that WOULD be backed up on the shrink path, to prove grow-only skips it
	if err := os.MkdirAll(filepath.Join(persist, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(persist, "certs/ek.cert.pem"), []byte("EK"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(t.TempDir(), "backup-persist")
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")

	if rc := cmdBackup([]string{"--persist", persist, "--backup-dir", backup, "--flag-file", flagFile, "--grow-only"}); rc != 0 {
		t.Fatalf("cmdBackup --grow-only rc=%d", rc)
	}
	got, err := os.ReadFile(flagFile)
	if err != nil {
		t.Fatalf("grow-only must write the flag file: %v", err)
	}
	if strings.TrimSpace(string(got)) != repartitionGrowOnly {
		t.Errorf("flag value = %q, want %q", strings.TrimSpace(string(got)), repartitionGrowOnly)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("grow-only must NOT create a backup dir")
	}
}

func TestCmdRestoreGCWhenFlagAbsent(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	if err := os.MkdirAll(filepath.Join(backup, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "certs/ek.cert.pem"), []byte("EK"), 0o600); err != nil {
		t.Fatal(err)
	}
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress") // absent

	if rc := cmdRestore([]string{"--persist", persist, "--backup-dir", backup, "--flag-file", flagFile}); rc != 0 {
		t.Fatalf("cmdRestore rc=%d", rc)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("flag absent: leftover backup dir must be GC'd")
	}
	if _, err := os.Stat(filepath.Join(persist, "certs/ek.cert.pem")); err == nil {
		t.Error("flag absent: must NOT restore into /persist")
	}
}

func TestCmdCleanupRemovesBackupWhenFlagGone(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "backup-persist")
	if err := os.MkdirAll(filepath.Join(backup, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "certs/ek.cert.pem"), []byte("EK"), 0o600); err != nil {
		t.Fatal(err)
	}
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress") // absent

	if rc := cmdCleanup([]string{"--backup-dir", backup, "--flag-file", flagFile}); rc != 0 {
		t.Fatalf("cmdCleanup rc=%d", rc)
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("cleanup must remove the leftover backup dir when the flag file is gone")
	}
}

func TestCmdCleanupIsIdempotent(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "absent")    // never created
	flagFile := filepath.Join(t.TempDir(), "no-flag") // absent

	if rc := cmdCleanup([]string{"--backup-dir", backup, "--flag-file", flagFile}); rc != 0 {
		t.Fatalf("cmdCleanup on absent dir rc=%d, want 0 (no-op)", rc)
	}
}

func TestCmdCleanupRefusesWhileFlagPresent(t *testing.T) {
	backup := filepath.Join(t.TempDir(), "backup-persist")
	if err := os.MkdirAll(backup, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "marker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")
	if err := os.WriteFile(flagFile, []byte("78G\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rc := cmdCleanup([]string{"--backup-dir", backup, "--flag-file", flagFile}); rc == 0 {
		t.Fatal("cmdCleanup must refuse while the flag file is still present")
	}
	if _, err := os.Stat(backup); err != nil {
		t.Error("cleanup must NOT remove the backup dir while the flag file is present")
	}
}

func TestCmdRestoreCleanupRemovesFlagFirstThenBackup(t *testing.T) {
	persist := t.TempDir() // simulate wiped /persist
	backup := filepath.Join(t.TempDir(), "backup-persist")
	if err := os.MkdirAll(filepath.Join(backup, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backup, "certs/ek.cert.pem"), []byte("EK"), 0o600); err != nil {
		t.Fatal(err)
	}
	flagFile := filepath.Join(t.TempDir(), "repartition-inprogress")
	if err := os.WriteFile(flagFile, []byte("78G\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if rc := cmdRestore([]string{"--persist", persist, "--backup-dir", backup, "--flag-file", flagFile, "--cleanup"}); rc != 0 {
		t.Fatalf("cmdRestore rc=%d", rc)
	}
	if got, _ := os.ReadFile(filepath.Join(persist, "certs/ek.cert.pem")); string(got) != "EK" {
		t.Error("flag present: must restore the backed-up file")
	}
	if _, err := os.Stat(flagFile); !os.IsNotExist(err) {
		t.Error("cleanup must remove the flag")
	}
	if _, err := os.Stat(backup); !os.IsNotExist(err) {
		t.Error("cleanup must remove the backup dir")
	}
}

func TestBackupLeavesOutUnparsablePubsubBak(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	bak := "status/vaultmgr/VaultConfig/global.json.bak"
	writePersist(t, persist, persistFixture)
	mustWrite(t, filepath.Join(persist, bak), `{"TpmKey`)

	n, err := backupPersistFiles(persist, backup, defaultBackupPatterns)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if n != len(backedUpRels) {
		t.Errorf("backed up %d files, want %d", n, len(backedUpRels))
	}
	if _, err := os.Stat(filepath.Join(backup, bak)); !os.IsNotExist(err) {
		t.Errorf("partial %s should not be in the backup (%v)", bak, err)
	}
}

func TestBackupKeepsPubsubBakWhichParsesOnRetry(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	bak := "status/vaultmgr/VaultConfig/global.json.bak"
	writePersist(t, persist, persistFixture)
	mustWrite(t, filepath.Join(persist, bak), `{"TpmKey`)

	wait := bakRetryWait
	t.Cleanup(func() { bakRetryWait = wait })
	waits := 0
	bakRetryWait = func() {
		waits++
		mustWrite(t, filepath.Join(persist, bak), `{"TpmKeyOnly":true}`)
	}

	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	if waits != 1 {
		t.Errorf("waited %d times, want 1", waits)
	}
	if got, _ := os.ReadFile(filepath.Join(backup, bak)); string(got) != `{"TpmKeyOnly":true}` {
		t.Errorf("%s in the backup is %q", bak, got)
	}
}

func TestRestoreRepairsTruncatedPubsubBak(t *testing.T) {
	persist := t.TempDir()
	backup := filepath.Join(t.TempDir(), "backup-persist")
	bak := "status/nim/DevicePortConfigList/global.json.bak"
	writePersist(t, persist, persistFixture)
	mustWrite(t, filepath.Join(persist, bak), `{"dpc":[]}`)
	if _, err := backupPersistFiles(persist, backup, defaultBackupPatterns); err != nil {
		t.Fatalf("backup: %v", err)
	}
	mustWrite(t, filepath.Join(persist, bak), `{"dpc":`)

	if _, err := restorePersistFiles(backup, persist); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(persist, bak)); string(got) != `{"dpc":[]}` {
		t.Errorf("%s not restored, got %q", bak, got)
	}
}
