// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

// /config backup + restore for the persist shrink (design-doc requirements 3 & 4):
// if the shrink ever recreates /persist empty (fsck failure), the device must
// still come up on cellular, keep its ssh access, and retain its device-identity
// certs/keys in /persist/certs/ (attestation + credential decryption) so it can
// re-attest and recover its vault key from the controller. Those keys cannot be
// re-derived once the filesystem is wiped, so the critical files are copied to a
// small directory on the CONFIG partition before the destructive work, and
// restored into /persist afterwards if missing or changed.
//
// IMPORTANT: the --backup-dir/--flag-file paths must point at the CONFIG
// partition mounted READ-WRITE (find PARTLABEL=CONFIG, mount it rw, sync,
// unmount). At runtime EVE's /config is a read-only tmpfs RAM copy of that
// partition, so writes to the runtime /config land in RAM and are lost on the
// very reboot the shrink depends on. The caller owns that mount (see
// pkg/pillar/docs/diskconvert.md); these subcommands just read/write the paths
// they are given.
//
// Timing is also owned by the caller, because the files can only be read/written
// when /persist is mounted:
//   - `backup`  runs ONLINE (baseosmgr), /persist mounted, before the reboot.
//              It removes any flag file and backup dir an earlier attempt
//              left, writes the backups, and writes the repartition-inprogress
//              flag file last. With --grow-only it writes only the flag (the grow is
//              non-destructive, so no /persist backup is needed).
//   - `shrink`  runs with /persist UNMOUNTED (storage-init), does the shrink.
//   - `restore` runs after /persist is mounted again. If the flag file is gone
//              it garbage-collects any leftover backup dir (so stray /config
//              files don't perturb the measure-config PCR). If the flag file is
//              present it first reports the live copies against the pre-shrink
//              digest manifest, then restores the files the shrink lost — those
//              missing, empty, invalid for their type, or no longer matching
//              that digest (see needsRestore; a volatile file stays report-only)
//              — then (with --cleanup) removes the flag file FIRST and the
//              backup dir second, so a crash mid-cleanup is safe.
//   - `cleanup` is the idempotent end-of-conversion sweep the caller runs after
//              ANY backup, independent of whether a restore ran. A crash during
//              restore's --cleanup can clear the flag file but leave the backup
//              dir behind; once the device reaches the steady `proceed` state
//              nothing re-runs restore to GC it, so the leftover dir would linger
//              and keep perturbing the measure-config PCR. cleanup removes the
//              backup dir, but only once the flag file is gone (while it is
//              present a shrink is still pending and the dir is the only copy of
//              the device-identity files).

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// defaultBackupPatterns are globs relative to the persist root. They cover the
// state needed to reach the controller over cellular, keep ssh access, and
// preserve the device-identity certs/keys (attestation + credential decryption)
// even if /persist is recreated empty. The saved device UUID (OnboardingStatus)
// is included so cmd/client can take its already-onboarded shortcut and re-apply
// the checkpointed config with no controller reachable; without it the device
// would sit at onboarding offline after a recreate.
//
// The last three are needed to open the vault rather than to reach the
// controller. VaultConfig records whether the vault key is the TPM key alone or
// merged with a build-time constant; with it gone vaultmgr infers the mode from
// whether /persist/vault exists, which on an existing vault always picks merged,
// so a TPM-key-only device then derives a key fscrypt refuses on every boot. The
// .fscrypt directories hold the only copy of the wrapped key material, so losing
// those destroys /persist/vault rather than locking it -- a replacement policy is
// necessarily a new, empty one.
//
// The status/ entries are persistent pubsub topics. Each key is <key>.json plus
// the <key>.json.bak pubsub keeps for recovery; the writer's tmpNNN files in the
// same directory are renamed away mid-write and are never part of the state.
var defaultBackupPatterns = []string{
	"checkpoint/lastconfig*",                 // saved EdgeDevConfig: ConfigItemValueMap (ssh keys) + network
	"checkpoint/controllercerts*",            // controller signing certs
	"certs/ecdh.*.pem",                       // ecdh key+cert: decrypt credentials
	"certs/attest.*.pem",                     // attestation key+cert
	"certs/ek.*.pem",                         // endorsement cert
	"status/nim/DevicePortConfigList/*.json", // persisted DPC list: lastresort/cellular fallback
	"status/nim/DevicePortConfigList/*.json.bak",
	"status/zedclient/OnboardingStatus/*.json", // saved device UUID: cmd/client offline shortcut
	"status/zedclient/OnboardingStatus/*.json.bak",
	"status/vaultmgr/VaultConfig/*.json", // vault key-derivation mode: TPM-only vs merged
	"status/vaultmgr/VaultConfig/*.json.bak",
	".fscrypt/policies*",   // wrapped vault master key
	".fscrypt/protectors*", // wrapped protector key
}

// repartitionGrowOnly is the sentinel written to the repartition-inprogress flag
// file for the grow-only (no-shrink) path: storage-init skips the shrink and runs
// only the grow. Any other non-empty value is a shrink target size.
const repartitionGrowOnly = "grow-only"

// manifestName is the digest manifest `backup` writes and `restore` checks, in
// sha256sum(1) format so it can also be verified by hand on-device
// (`cd <backup-dir> && sha256sum -c <name>`). It lives INSIDE the backup dir so
// the existing cleanup paths remove it with the copies — a stray /config file
// would perturb the measure-config PCR — and restore skips it rather than
// restoring it into /persist.
const manifestName = ".sha256sums"

// A .json.bak that does not parse is read this many times, this far apart, before
// `backup` leaves it out.
const bakReadAttempts = 3

var bakRetryDelay = 100 * time.Millisecond

// bakRetryWait is a variable so that a test can rewrite the file between reads.
var bakRetryWait = func() { time.Sleep(bakRetryDelay) }

// volatileBackupPatterns are the backed-up files EVE itself rewrites, matched
// against the path relative to the persist root. The device keeps running
// between `backup` and the reboot into the offline resize, so a digest change
// here is an ordinary newer version rather than evidence of shrink damage. The
// rest of the set is written once (the identity certs, the onboarding UUID) or
// only when the controller rotates it (controllercerts), so a change there has
// no benign explanation and is reported as a mismatch.
var volatileBackupPatterns = []string{
	"checkpoint/lastconfig*",
	"status/nim/DevicePortConfigList/*",
}

func cmdBackup(args []string) int {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	persist := fs.String("persist", "/persist", "mounted persist root to back up from")
	backupDir := fs.String("backup-dir", "/config/backup-persist", "destination on /config")
	flagFile := fs.String("flag-file", "/config/repartition-inprogress", "repartition flag file to write last")
	target := fs.String("target", "", "shrink target size recorded in the flag file (e.g. 78G) (required unless --grow-only)")
	growOnly := fs.Bool("grow-only", false, "arm a grow-only repartition: write the grow-only sentinel and copy no backup (the grow is non-destructive)")
	_ = fs.Parse(args)

	// Grow-only: nothing destructive runs offline, so there is no /persist to back
	// up. Arm the flag with the sentinel; storage-init skips the shrink and runs
	// only the grow.
	if *growOnly {
		if err := writeFileAtomic(*flagFile, []byte(repartitionGrowOnly+"\n")); err != nil {
			fmt.Fprintln(os.Stderr, "backup: write flag file:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "armed grow-only repartition; wrote %s=%s\n", *flagFile, repartitionGrowOnly)
		return 0
	}

	if *target == "" {
		fmt.Fprintln(os.Stderr, "backup: --target is required (or pass --grow-only)")
		return 2
	}
	if _, err := parseSize(*target); err != nil {
		fmt.Fprintln(os.Stderr, "backup: bad --target:", err)
		return 2
	}

	// Start from an empty backup dir so nothing from an earlier attempt in this
	// boot is restored. Disarm first: a flag armed by an earlier successful
	// attempt must not cover the dir while it is being rebuilt.
	if err := os.Remove(*flagFile); err != nil && !os.IsNotExist(err) {
		fmt.Fprintln(os.Stderr, "backup: remove flag file:", err)
		return 1
	}
	if err := os.RemoveAll(*backupDir); err != nil {
		fmt.Fprintln(os.Stderr, "backup: clear backup dir:", err)
		return 1
	}
	n, err := backupPersistFiles(*persist, *backupDir, defaultBackupPatterns)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup failed:", err)
		return 1
	}
	// Record the pre-shrink digests. This is the reference `restore` compares the
	// post-shrink /persist against, and it is taken here because `backup` runs
	// exactly once per conversion while /persist is still intact — the offline
	// shrink re-runs on every reboot, so it could only ever hash damage as its own
	// baseline. Diagnostic, so a failure must not abort a conversion whose backup
	// already succeeded.
	digests, err := writeBackupManifest(*backupDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "backup: digest manifest (continuing):", err)
	}
	// Write the flag file LAST: the read side treats an absent/empty flag file as
	// "not started" and ignores a partial backup dir.
	if err := writeFileAtomic(*flagFile, []byte(*target+"\n")); err != nil {
		fmt.Fprintln(os.Stderr, "backup: write flag file:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "backed up %d file(s) (%d digest(s)) to %s; wrote %s=%s\n",
		n, digests, *backupDir, *flagFile, *target)
	return 0
}

func cmdRestore(args []string) int {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	persist := fs.String("persist", "/persist", "mounted persist root to restore into")
	backupDir := fs.String("backup-dir", "/config/backup-persist", "backup source on /config")
	flagFile := fs.String("flag-file", "/config/repartition-inprogress", "repartition flag file (gates restore; removed first on --cleanup)")
	cleanup := fs.Bool("cleanup", false, "after restoring, remove the flag file (first) and the backup dir")
	failureMarker := fs.String("failure-marker", "", "resize-failed.json to stamp with persist_recreated (optional)")
	persistRecreated := fs.Bool("persist-recreated", false, "record into --failure-marker that /persist was recreated from scratch")
	_ = fs.Parse(args)

	// The flag file gates the backup dir. If it is absent (conversion finished,
	// never started, or a crash cleared it), garbage-collect any leftover backup dir
	// WITHOUT restoring: stray files left in /config would otherwise be measured
	// into PCR 14 by measure-config and break the vault unseal on the next boot.
	if _, present := readFlagFile(*flagFile); !present {
		if err := os.RemoveAll(*backupDir); err != nil {
			fmt.Fprintln(os.Stderr, "restore: GC leftover backup dir:", err)
			return 1
		}
		return 0
	}

	// Compare against the pre-shrink digests BEFORE restoring, so the report
	// describes what the shrink left behind rather than what restore just
	// rewrote. This runs from storage-init, before pillar starts, so nothing has
	// yet rewritten the live copies on this boot.
	if rep, err := verifyPersistAgainstManifest(*backupDir, *persist); err != nil {
		// Report the error alone: the partial counts would read as a clean result.
		fmt.Fprintln(os.Stderr, "restore: digest check failed:", err)
	} else {
		rep.report(os.Stderr)
	}

	restored, err := restorePersistFiles(*backupDir, *persist)
	if err != nil {
		fmt.Fprintln(os.Stderr, "restore failed:", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "restored %d file(s) into %s\n", restored, *persist)

	// If /persist was recreated from scratch (the shrink corrupted it and the
	// P3-mount fsck reformatted it), record that in the failure marker so
	// baseosmgr can report the severity (workloads lost; only identity restored).
	// The marker is diagnostic, so a stamping failure must not fail the restore.
	if *persistRecreated && *failureMarker != "" {
		if err := stampPersistRecreated(*failureMarker); err != nil {
			fmt.Fprintln(os.Stderr, "restore: stamp persist_recreated:", err)
		}
	}

	if *cleanup {
		// Remove the flag file FIRST (the reverse of backup's flag-file-last
		// order): once the flag file is gone the backup dir is ignored, so a crash
		// between the two removals is safe (the next boot GCs the leftover dir, above).
		if err := os.Remove(*flagFile); err != nil && !os.IsNotExist(err) {
			fmt.Fprintln(os.Stderr, "restore: remove flag file:", err)
			return 1
		}
		if err := os.RemoveAll(*backupDir); err != nil {
			fmt.Fprintln(os.Stderr, "restore: remove backup dir:", err)
			return 1
		}
	}
	return 0
}

// stampPersistRecreated sets "persist_recreated": true in the resize-failed.json
// marker at markerPath, preserving the fields storage-init's resize_abort already
// wrote (eve_release/step/rc/ts). baseosmgr reads this to report whether a failed
// conversion also wiped /persist (workloads lost) or left it intact.
func stampPersistRecreated(markerPath string) error {
	b, err := os.ReadFile(markerPath)
	if err != nil {
		return err
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("parse %s: %w", markerPath, err)
	}
	m["persist_recreated"] = true
	out, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return os.WriteFile(markerPath, append(out, '\n'), 0o644)
}

func cmdCleanup(args []string) int {
	fs := flag.NewFlagSet("cleanup", flag.ExitOnError)
	backupDir := fs.String("backup-dir", "/config/backup-persist", "backup dir on /config to remove")
	flagFile := fs.String("flag-file", "/config/repartition-inprogress", "repartition flag file that must already be gone")
	_ = fs.Parse(args)

	// The flag file gates the backup dir, so it MUST already be gone: while it is
	// present a shrink is still pending and the backup dir holds the only copy of
	// the device-identity files, so removing it would be data loss. Refuse.
	if _, present := readFlagFile(*flagFile); present {
		fmt.Fprintf(os.Stderr, "cleanup: flag file %s still present; shrink unfinished, refusing to remove %s\n",
			*flagFile, *backupDir)
		return 1
	}
	// Idempotent: RemoveAll on an absent dir is a no-op, so the caller may run
	// this after every backup cycle regardless of whether a restore happened.
	if err := os.RemoveAll(*backupDir); err != nil {
		fmt.Fprintln(os.Stderr, "cleanup: remove backup dir:", err)
		return 1
	}
	return 0
}

// backupPersistFiles copies every file matching the patterns (relative to
// persist) into backupDir, preserving the relative path. Returns the file count.
func backupPersistFiles(persist, backupDir string, patterns []string) (int, error) {
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		return 0, err
	}
	count := 0
	for _, p := range patterns {
		matches, err := filepath.Glob(filepath.Join(persist, p))
		if err != nil {
			return count, fmt.Errorf("glob %q: %w", p, err)
		}
		for _, m := range matches {
			rel, err := filepath.Rel(persist, m)
			if err != nil {
				return count, err
			}
			n, err := copyTree(m, filepath.Join(backupDir, rel))
			if err != nil {
				return count, err
			}
			count += n
		}
	}
	return count, nil
}

// writeBackupManifest hashes every file already copied into backupDir and writes
// the manifest named by manifestName. Returns the number of entries. Hashing the
// backup copies rather than the /persist originals means the manifest describes
// the reference bytes that were actually persisted, so a later mismatch is
// unambiguous.
func writeBackupManifest(backupDir string) (int, error) {
	sums := map[string]string{}
	err := filepath.Walk(backupDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(backupDir, path)
		if err != nil {
			return err
		}
		if rel == manifestName {
			return nil // a re-armed backup must not hash the previous manifest
		}
		sum, err := sha256File(path)
		if err != nil {
			return err
		}
		sums[filepath.ToSlash(rel)] = sum
		return nil
	})
	if err != nil {
		return 0, err
	}
	rels := make([]string, 0, len(sums))
	for rel := range sums {
		rels = append(rels, rel)
	}
	sort.Strings(rels) // stable output: the manifest is diffed across boots by hand
	var b strings.Builder
	for _, rel := range rels {
		fmt.Fprintf(&b, "%s  %s\n", sums[rel], rel)
	}
	return len(rels), writeFileAtomic(filepath.Join(backupDir, manifestName), []byte(b.String()))
}

// readBackupManifest parses the digest manifest into digest-by-relative-path.
// Returns a nil map and no error when the backup carries no manifest, which is
// the case for one written by a resizer predating it.
func readBackupManifest(backupDir string) (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(backupDir, manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		sum, rel, ok := strings.Cut(line, "  ")
		if !ok {
			return nil, fmt.Errorf("malformed manifest line %q", line)
		}
		sums[rel] = sum
	}
	return sums, nil
}

// sha256File returns the hex SHA-256 of the file at path. The error is returned
// unwrapped so the caller can test it with errors.Is(err, os.ErrNotExist).
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// digestReport is the outcome of comparing the live /persist copies against the
// digests recorded before the shrink.
type digestReport struct {
	checked  int
	matched  int
	changed  []string // volatile files EVE may legitimately have rewritten
	mismatch []string // files nothing rewrites, so the change is unexplained
	missing  []string // live copy gone; the restore repairs it
	skipped  bool     // backup carried no manifest
}

// verifyPersistAgainstManifest compares the live copy under persist of every file
// recorded in the backup's digest manifest against its pre-shrink digest. It
// detects the damage the per-type validators cannot: an interrupted relocation
// can leave a file at its original size, structurally valid, and still hold a
// partially-copied mix of old and new bytes.
//
// The comparison is reported before anything is restored, so it describes what
// the shrink left behind rather than what restore rewrites. needsRestore then
// repairs a mismatch by restoring the file from the backup — except a volatile
// file (see volatileBackupPatterns), whose change may be an ordinary newer
// version EVE wrote between the backup and the reboot: overwriting a newer
// lastconfig with the stale backup would lose the ssh keys and network config
// it carries, so a volatile mismatch stays report-only.
func verifyPersistAgainstManifest(backupDir, persist string) (digestReport, error) {
	var rep digestReport
	want, err := readBackupManifest(backupDir)
	if err != nil {
		return rep, err
	}
	if want == nil {
		rep.skipped = true
		return rep, nil
	}
	rels := make([]string, 0, len(want))
	for rel := range want {
		rels = append(rels, rel)
	}
	sort.Strings(rels)
	for _, rel := range rels {
		rep.checked++
		got, err := sha256File(filepath.Join(persist, filepath.FromSlash(rel)))
		switch {
		case errors.Is(err, os.ErrNotExist):
			rep.missing = append(rep.missing, rel)
		case err != nil:
			return rep, fmt.Errorf("hash %s: %w", rel, err)
		case got == want[rel]:
			rep.matched++
		case isVolatileBackupFile(rel):
			rep.changed = append(rep.changed, rel)
		default:
			rep.mismatch = append(rep.mismatch, rel)
		}
	}
	return rep, nil
}

// isVolatileBackupFile reports whether rel (slash-separated, relative to the
// persist root) is one of the files EVE rewrites on its own.
func isVolatileBackupFile(rel string) bool {
	for _, p := range volatileBackupPatterns {
		if ok, err := filepath.Match(p, rel); err == nil && ok {
			return true
		}
	}
	return false
}

// report writes the digest comparison to w, one line per unexplained mismatch
// followed by a machine-readable summary (the soak harness greps `mismatch=`).
func (r digestReport) report(w io.Writer) {
	if r.skipped {
		_, _ = fmt.Fprintln(w, "digest check: skipped (backup has no manifest)")
		return
	}
	for _, rel := range r.mismatch {
		_, _ = fmt.Fprintf(w, "digest MISMATCH: %s differs from its pre-shrink content\n", rel)
	}
	for _, rel := range r.missing {
		_, _ = fmt.Fprintf(w, "digest missing: %s absent from persist\n", rel)
	}
	line := fmt.Sprintf("digest check: checked=%d match=%d mismatch=%d changed-volatile=%d missing=%d",
		r.checked, r.matched, len(r.mismatch), len(r.changed), len(r.missing))
	if len(r.changed) > 0 {
		line += " changed=" + strings.Join(r.changed, ",")
	}
	_, _ = fmt.Fprintln(w, line)
}

// restorePersistFiles walks backupDir and copies each file into persist at the
// same relative path when the live copy is missing, empty, or fails its content
// validity check (see needsRestore). When the backup carries a digest manifest,
// the expected digest is passed along so needsRestore can also repair a
// same-size corruption the validators cannot see. An unreadable manifest
// degrades to the pre-manifest behavior — the digest check has already reported
// it, and refusing to restore over a damaged manifest would leave a wiped
// /persist wiped. Returns the number of files written.
func restorePersistFiles(backupDir, persist string) (int, error) {
	if _, err := os.Stat(backupDir); os.IsNotExist(err) {
		return 0, nil // nothing backed up
	}
	want, err := readBackupManifest(backupDir)
	if err != nil {
		want = nil
	}
	restored := 0
	err = filepath.Walk(backupDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(backupDir, path)
		if err != nil {
			return err
		}
		if rel == manifestName {
			return nil // describes the backup; not a /persist file
		}
		dst := filepath.Join(persist, rel)
		need, err := needsRestore(rel, dst, want[rel])
		if err != nil {
			return err
		}
		if !need {
			return nil
		}
		if err := copyFileAtomic(path, dst); err != nil {
			return err
		}
		restored++
		return nil
	})
	return restored, err
}

// needsRestore reports whether the backed-up file should overwrite the live
// /persist copy at dst. The live copy is always restored when it is missing or
// empty (the shrink lost it). When it is present and non-empty we restore only
// if it fails a per-type validity check, because truncation can leave a
// non-empty but unusable file that the size check alone would miss:
//
//   - certs/keys (*.pem): a valid file ends each block with a "-----END" marker,
//     so its absence means a truncated/corrupt cert -> restore.
//   - the pubsub files, DevicePortConfigList and VaultConfig (*.json and
//     *.json.bak): must parse as JSON; truncation always yields invalid JSON ->
//     restore.
//   - the fscrypt policies and protectors: must parse as the protobuf fscrypt
//     reads them as and pass fscrypt's own validity check (see
//     validFscryptMetadata) -> restore otherwise.
//
// wantDigest, when non-empty, is the file's pre-shrink digest from the backup's
// manifest. A present, valid-looking file whose bytes no longer hash to it was
// damaged by the interrupted relocation in a way the per-type checks above
// cannot see (the same size, still ending in "-----END", still valid JSON), so
// it is restored from the backup too — unless the file is volatile (see
// isVolatileBackupFile), where the change may be an ordinary newer version EVE
// wrote between backup and reboot: overwriting a newer lastconfig with the
// stale backup would lose the ssh keys and network config it carries, so the
// mismatch is only reported (see verifyPersistAgainstManifest). With no
// manifest the digest never fires, and a pre-manifest backup behaves exactly
// as before.
//
// Other backed-up files (the saved config lastconfig/.bak and controllercerts)
// have no cheap standalone validator here and can be legitimately newer on the
// live /persist than in the (stale) backup, so a present non-empty copy is kept
// unless the digest proves the live copy no longer matches what was backed up.
// pillar validates those itself and falls back to its .bak copies when one is
// truncated, and both copies are in the backup set for the wiped case.
func needsRestore(rel, dst, wantDigest string) (bool, error) {
	data, err := os.ReadFile(dst)
	if err != nil {
		if os.IsNotExist(err) {
			return true, nil // missing
		}
		return false, err
	}
	if len(data) == 0 {
		return true, nil // empty / truncated to zero length
	}
	switch {
	case strings.HasSuffix(rel, ".pem"):
		if !bytes.Contains(data, []byte("-----END")) {
			return true, nil
		}
	case strings.HasSuffix(rel, ".json"), strings.HasSuffix(rel, ".json.bak"):
		if !json.Valid(data) {
			return true, nil
		}
	case isFscryptMetadata(rel):
		if !validFscryptMetadata(rel, data) {
			return true, nil
		}
	}
	// Present and valid for its type. A digest mismatch is the one damage the
	// checks above cannot see; on a volatile file it has the benign explanation
	// (a newer version), so only the non-volatile ones are repaired.
	if wantDigest != "" && !isVolatileBackupFile(rel) {
		sum, err := sha256File(dst)
		if err != nil {
			return false, err
		}
		if sum != wantDigest {
			return true, nil
		}
	}
	return false, nil // present, valid, unchanged (or volatile) -> keep the live copy
}

// copyTree copies a file, or recursively a directory, from src to dst preserving
// structure. Returns the number of regular files copied.
func copyTree(src, dst string) (int, error) {
	info, err := os.Stat(src)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		if strings.HasSuffix(src, ".json.bak") {
			return copyPubsubBak(src, dst)
		}
		return 1, copyFileAtomic(src, dst)
	}
	count := 0
	err = filepath.Walk(src, func(path string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		if err := copyFileAtomic(path, filepath.Join(dst, rel)); err != nil {
			return err
		}
		count++
		return nil
	})
	return count, err
}

// copyPubsubBak copies a pubsub .json.bak, which pubsub rewrites in place, so a
// read can catch it partly written. A copy which still does not parse is left out
// without failing the backup: the .json next to it is renamed into place and is
// backed up on its own. Returns the number of files copied.
func copyPubsubBak(src, dst string) (int, error) {
	for attempt := 1; ; attempt++ {
		data, err := os.ReadFile(src)
		if err != nil {
			return 0, err
		}
		if json.Valid(data) {
			return 1, writeFileAtomic(dst, data)
		}
		if attempt == bakReadAttempts {
			fmt.Fprintf(os.Stderr, "backup: leaving out %s: not valid JSON\n", src)
			return 0, nil
		}
		bakRetryWait()
	}
}

// copyFileAtomic copies src to dst durably. The backed-up files are small, so it
// reads src fully and writes it through writeFileAtomic.
func copyFileAtomic(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dst, data)
}

// writeFileAtomic writes data to dst by streaming into a temp file in the same
// directory, fsyncing it, atomically renaming it into place, and fsyncing the
// directory. The rename means a crash leaves either the old file or the complete
// new one, never a truncated or zero-length file — critical because the shrink
// flag file gates a destructive repartition and the backup may be the only copy
// of the device-identity files. (The plain content fsync alone would still let a
// crash mid-write leave a partial file, and would not make the new directory
// entry durable.) Temp files are created 0o600, which suits the key material.
func writeFileAtomic(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeds
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	return syncDir(dir)
}

// syncDir fsyncs a directory so a newly created or renamed entry in it is
// durable; a file's own fsync persists its data, not its directory entry.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
