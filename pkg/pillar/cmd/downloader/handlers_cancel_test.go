// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve-libs/zedUpload"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// resolveContext returns a downloader context for objectMetadata.
func resolveContext(t *testing.T) *downloaderContext {
	t.Helper()
	transport, err := zedUpload.NewDronaCtx("test", 1)
	if err != nil {
		t.Fatal(err)
	}
	return &downloaderContext{dCtx: transport, globalConfig: *types.DefaultConfigItemValueMap()}
}

// runObjectMetadata resolves a tag at a registry that stalls, reporting its
// cancel channels on receiveChan. The OCI transport ignores a cancel until the
// stalled request gives up, so callers shorten maxStalledTime.
func runObjectMetadata(t *testing.T, receiveChan chan<- CancelChannel) (bool, error) {
	t.Helper()
	srv := blobServer(t, true)
	t.Cleanup(srv.CloseClientConnections)
	host := strings.TrimPrefix(srv.URL, "http://")
	_, cancelled, err := objectMetadata(resolveContext(t), zedUpload.SyncOCIRegistryTr,
		zedUpload.SyncOpGetObjectMetaData, host, "", nil, "", "", nil, "", nil,
		"test/image:latest", receiveChan)
	return cancelled, err
}

// A cancel from the handler ends a tag resolution, and objectMetadata reports
// it as cancelled, which tells resolveTagsToHash not to try other addresses.
func TestObjectMetadataReportsTheCancel(t *testing.T) {
	defer func(d time.Duration) { maxStalledTime = d }(maxStalledTime)
	maxStalledTime = 5 * time.Second
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()
	type result struct {
		cancelled bool
		err       error
	}
	done := make(chan result, 1)
	go func() {
		cancelled, err := runObjectMetadata(t, receiveChan)
		done <- result{cancelled, err}
	}()
	awaitCancelChannel(t, h)
	h.cancel("test")
	select {
	case r := <-done:
		if r.err == nil || !r.cancelled {
			t.Fatalf("expected a cancelled resolution, got cancelled %v, err %v",
				r.cancelled, r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the cancelled resolution did not return")
	}
}

// A tag resolution that starts after its ResolveConfig was deleted is
// cancelled at once.
func TestObjectMetadataAfterDelete(t *testing.T) {
	defer func(d time.Duration) { maxStalledTime = d }(maxStalledTime)
	maxStalledTime = 5 * time.Second
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()
	h.cancelAll("deleted")

	cancelled, err := runObjectMetadata(t, receiveChan)
	if err == nil || !cancelled {
		t.Fatalf("expected the resolution to be cancelled, got cancelled %v, err %v",
			cancelled, err)
	}
}

// downloadHandler.modify with RefCount 0 cancels the download in progress.
func TestModifyRefCountZeroCancelsDownload(t *testing.T) {
	defer func(d time.Duration) { maxStalledTime = d }(maxStalledTime)
	maxStalledTime = 5 * time.Second
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()
	h.updateChan = make(chan Notify, 1)
	d := makeDownloadHandler()
	d.handlers["blob"] = h
	go func() {
		awaitCancelChannel(t, h)
		d.modify(nil, "blob", types.DownloaderConfig{ImageSha256: "blob", RefCount: 0})
	}()

	_, cancelled, err := runDownload(t, blobServer(t, true), receiveChan)
	if err == nil || !cancelled {
		t.Fatalf("expected the download to be cancelled, got cancelled %v, err %v",
			cancelled, err)
	}
}

// A download that starts after downloadHandler.delete is cancelled at once.
func TestDownloadAfterHandlerDelete(t *testing.T) {
	defer func(d time.Duration) { maxStalledTime = d }(maxStalledTime)
	maxStalledTime = 5 * time.Second
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()
	h.updateChan = make(chan Notify, 1)
	d := makeDownloadHandler()
	d.handlers["blob"] = h
	d.delete(nil, "blob", nil)

	_, cancelled, err := runDownload(t, blobServer(t, true), receiveChan)
	if err == nil || !cancelled {
		t.Fatalf("expected the download to be cancelled, got cancelled %v, err %v",
			cancelled, err)
	}
}
