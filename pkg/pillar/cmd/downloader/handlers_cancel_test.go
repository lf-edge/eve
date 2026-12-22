// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"testing"
	"time"

	"github.com/lf-edge/eve-libs/zedUpload"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// stalledResolution returns a function that resolves a tag through a transport
// that never takes the request, reporting its cancel channels on receiveChan,
// and returns whether it was cancelled.
//
// The zero DronaCtx has no request queue, so it refuses every request as a full
// queue does. A request that reaches eve-libs' OCI transport would end in a
// data race there between its result and its progress reporter.
func stalledResolution(receiveChan chan<- CancelChannel) func() (bool, error) {
	ctx := &downloaderContext{dCtx: &zedUpload.DronaCtx{},
		globalConfig: *types.DefaultConfigItemValueMap()}
	return func() (bool, error) {
		_, cancelled, err := objectMetadata(ctx, zedUpload.SyncOCIRegistryTr,
			zedUpload.SyncOpGetObjectMetaData, "registry.invalid", "", nil, "",
			"", nil, "", nil, "test/image:latest", receiveChan)
		return cancelled, err
	}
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
	resolve := stalledResolution(receiveChan)
	go func() {
		cancelled, err := resolve()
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

	cancelled, err := stalledResolution(receiveChan)()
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
	held := make(chan bool, 1)
	go func() {
		// The cancel is sent even without a channel to receive it, so that
		// the download below returns.
		held <- waitForCancelChannel(h)
		d.modify(nil, "blob", types.DownloaderConfig{ImageSha256: "blob", RefCount: 0})
	}()

	_, cancelled, err := runDownload(t, blobServer(t, true), receiveChan)
	if !<-held {
		t.Fatal("the handler never received the request's cancel channel")
	}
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
