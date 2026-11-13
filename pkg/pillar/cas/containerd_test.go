// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cas

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/containerd"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// newTestContainerdCAS connects to the host containerd. These tests exercise
// the real content store, so they only run on systems that have a functional
// containerd and are skipped otherwise (same convention as containerd/oci_test.go).
func newTestContainerdCAS(t *testing.T) *containerdCAS {
	t.Helper()
	client, err := containerd.NewContainerdClient(false)
	if err != nil {
		t.Skipf("test must be run on a system with a functional containerd: %v", err)
	}
	return &containerdCAS{ctrdClient: client}
}

func leafBlob(sha string, data []byte, path string) types.BlobStatus {
	return types.BlobStatus{
		Sha256: sha,
		Size:   uint64(len(data)),
		Path:   path,
		// State must be < LOADED, otherwise IngestBlob short-circuits before
		// ever opening the file, which is the path under test here.
		State:     types.VERIFIED,
		MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
	}
}

// TestIngestBlobMissingFileAlreadyInCAS verifies that IngestBlob is idempotent
// when the verified blob file is gone but the blob is already in the content
// store. A layer blob shared by multiple content trees is backed by a single
// verified file that is removed once the blob has been committed to the content
// store; a content tree that ingests the same blob afterwards finds the file
// missing. Since the content is already present, IngestBlob must report the
// blob as loaded rather than fail.
func TestIngestBlobMissingFileAlreadyInCAS(t *testing.T) {
	c := newTestContainerdCAS(t)
	// Registered first so it runs last (t.Cleanup is LIFO): the blob removal
	// below must run while the client is still open.
	t.Cleanup(func() { _ = c.CloseClient() })

	data := []byte("shared layer blob contents")
	sum := sha256.Sum256(data)
	blobSha := hex.EncodeToString(sum[:])
	blobHash := fmt.Sprintf("sha256:%s", blobSha)

	blobPath := filepath.Join(t.TempDir(), "verified-blob")
	if err := os.WriteFile(blobPath, data, 0644); err != nil {
		t.Fatalf("failed to write blob file: %v", err)
	}
	t.Cleanup(func() { _ = c.RemoveBlob(blobHash) })

	// A single lease keeps the blob referenced (and out of containerd GC) across
	// both ingests, mirroring the image reference that holds it in production.
	ctx, deleteLease, err := c.ctrdClient.CtrNewUserServicesCtxWithLease()
	if err != nil {
		t.Fatalf("failed to create lease context: %v", err)
	}
	defer deleteLease()

	// First load: ingests the blob into CAS from the verified file.
	loaded, err := c.IngestBlob(ctx, leafBlob(blobSha, data, blobPath))
	if err != nil {
		t.Fatalf("first IngestBlob failed: %v", err)
	}
	if len(loaded) != 1 || loaded[0].State != types.LOADED {
		t.Fatalf("expected blob LOADED after first ingest, got %+v", loaded)
	}
	if !c.CheckBlobExists(blobHash) {
		t.Fatalf("blob %s not present in CAS after first ingest", blobHash)
	}

	// Simulate the verifier deleting the shared verified file once the first
	// tree finished loading it.
	if err := os.Remove(blobPath); err != nil {
		t.Fatalf("failed to remove blob file: %v", err)
	}

	// Second load from a fresh BlobStatus whose file is now gone. The blob is
	// already in CAS, so this must succeed.
	loaded2, err := c.IngestBlob(ctx, leafBlob(blobSha, data, blobPath))
	if err != nil {
		t.Fatalf("second IngestBlob failed although the blob is already present in CAS: %v", err)
	}
	if len(loaded2) != 1 || loaded2[0].State != types.LOADED {
		t.Fatalf("expected blob LOADED on second ingest, got %+v", loaded2)
	}
}

// TestIngestBlobMissingFileNotInCAS verifies the fallback does not swallow
// genuine errors: a missing file for a blob that is NOT in CAS must still fail.
func TestIngestBlobMissingFileNotInCAS(t *testing.T) {
	c := newTestContainerdCAS(t)
	defer c.CloseClient()

	// A sha that is not present in CAS, paired with a non-existent file.
	data := []byte("blob that was never ingested")
	sum := sha256.Sum256(data)
	blobSha := hex.EncodeToString(sum[:])
	if c.CheckBlobExists(fmt.Sprintf("sha256:%s", blobSha)) {
		t.Skipf("unexpected: blob %s already present in CAS", blobSha)
	}

	ctx, deleteLease, err := c.ctrdClient.CtrNewUserServicesCtxWithLease()
	if err != nil {
		t.Fatalf("failed to create lease context: %v", err)
	}
	defer deleteLease()

	missingPath := filepath.Join(t.TempDir(), "does-not-exist")
	if _, err := c.IngestBlob(ctx, leafBlob(blobSha, data, missingPath)); err == nil {
		t.Fatalf("expected IngestBlob to fail for a missing file not in CAS, got nil")
	}
}

func TestResolveUserGroup(t *testing.T) {
	rootfs := t.TempDir()
	if err := os.MkdirAll(filepath.Join(rootfs, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	passwd := "root:x:0:0:root:/root:/bin/bash\nzcli:x:1000:1000:Linux User:/home/zcli:/bin/bash\n"
	group := "root:x:0:\nstaff:x:50:\nzcli:x:1000:\n"
	if err := os.WriteFile(filepath.Join(rootfs, "etc", "passwd"), []byte(passwd), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootfs, "etc", "group"), []byte(group), 0644); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		userstr  string
		uid, gid uint32
		wantErr  bool
	}{
		{userstr: "", uid: 0, gid: 0},
		{userstr: "zcli", uid: 1000, gid: 1000},  // username resolved from /etc/passwd
		{userstr: "1000", uid: 1000, gid: 1000},  // numeric uid; gid from passwd
		{userstr: "1234", uid: 1234, gid: 0},     // uid absent from passwd; gid falls back to 0
		{userstr: "1000:50", uid: 1000, gid: 50}, // numeric group overrides
		{userstr: "zcli:staff", uid: 1000, gid: 50},
		{userstr: "1000:staff", uid: 1000, gid: 50},
		{userstr: "nobody", wantErr: true},
		{userstr: "zcli:nogroup", wantErr: true},
		{userstr: "2147483648", wantErr: true},      // uid > math.MaxInt32
		{userstr: "1000:2147483648", wantErr: true}, // gid > math.MaxInt32
	}
	for _, tt := range tests {
		uid, gid, err := resolveUserGroup(rootfs, tt.userstr)
		if tt.wantErr {
			if err == nil {
				t.Errorf("resolveUserGroup(%q): expected error, got uid=%d gid=%d", tt.userstr, uid, gid)
			}
			continue
		}
		if err != nil {
			t.Errorf("resolveUserGroup(%q): unexpected error: %v", tt.userstr, err)
			continue
		}
		if uid != tt.uid || gid != tt.gid {
			t.Errorf("resolveUserGroup(%q) = %d/%d, want %d/%d", tt.userstr, uid, gid, tt.uid, tt.gid)
		}
	}
}

func TestImageLabelsPinImage(t *testing.T) {
	labels := getImageLabels()
	if labels[types.EVEDownloadedLabel] != types.EVEDownloadedValue {
		t.Errorf("labels %v lack %s=%s", labels, types.EVEDownloadedLabel, types.EVEDownloadedValue)
	}
	if labels[criPinnedLabel] != criPinnedValue {
		t.Errorf("labels %v lack %s=%s", labels, criPinnedLabel, criPinnedValue)
	}
	if criPinnedLabel != "io.cri-containerd.pinned" || criPinnedValue != "pinned" {
		t.Errorf("CRI pinned label is %s=%s", criPinnedLabel, criPinnedValue)
	}
}

func TestReplaceImageFieldpaths(t *testing.T) {
	want := []string{
		"target",
		"labels." + types.EVEDownloadedLabel,
		"labels." + criPinnedLabel,
	}
	got := replaceImageFieldpaths()
	if len(got) != len(want) {
		t.Fatalf("fieldpaths %v, want %v", got, want)
	}
	have := map[string]bool{}
	for _, p := range got {
		have[p] = true
	}
	for _, p := range want {
		if !have[p] {
			t.Errorf("fieldpaths %v lack %s", got, p)
		}
	}
	if have["labels"] {
		t.Errorf("fieldpaths %v hold the bare labels path, which would drop other writers' labels", got)
	}
}
