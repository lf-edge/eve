// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-libs/zedUpload"
	"github.com/lf-edge/eve/pkg/pillar/cipher"
	"github.com/lf-edge/eve/pkg/pillar/controllerconn"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// stalledServer serves the first half of the blob and then holds the
// connection. started is closed once a download has got that far.
func stalledServer(t *testing.T) (srv *httptest.Server, started <-chan struct{}) {
	startedChan := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(testBlobSize))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), testBlobSize/2))
		w.(http.Flusher).Flush()
		once.Do(func() { close(startedChan) })
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		srv.Close()
	})
	return srv, startedChan
}

// handlerTest is a downloader on an in-memory pubsub. Its only management
// port is the loopback interface, and the test publishes the configs that
// volumemgr and zedagent would.
type handlerTest struct {
	ctx                *downloaderContext
	pubDownloadConfig  pubsub.Publication
	pubDatastoreConfig pubsub.Publication
}

func newHandlerTest(t *testing.T) *handlerTest {
	t.Helper()
	transport, err := zedUpload.NewDronaCtx("test", 1)
	if err != nil {
		t.Fatal(err)
	}
	ctx := &downloaderContext{
		dCtx:          transport,
		globalConfig:  *types.DefaultConfigItemValueMap(),
		agentMetrics:  controllerconn.NewAgentMetrics(),
		cipherMetrics: cipher.NewAgentMetrics(agentName),
		deviceNetworkStatus: types.DeviceNetworkStatus{
			Version: types.DPCIsMgmt,
			Ports: []types.NetworkPortStatus{{
				IfName:       "lo",
				IsMgmt:       true,
				IsL3Port:     true,
				AddrInfoList: []types.AddrInfo{{Addr: net.IPv4(127, 0, 0, 1)}},
			}},
		},
	}
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	h := &handlerTest{ctx: ctx}

	h.pubDatastoreConfig, err = ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "zedagent",
		TopicType: types.DatastoreConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx.subDatastoreConfig, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedagent",
		MyAgentName: agentName,
		TopicImpl:   types.DatastoreConfig{},
		Activate:    true,
		Ctx:         ctx,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx.pubDownloaderStatus, err = ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.DownloaderStatus{},
	})
	if err != nil {
		t.Fatal(err)
	}

	h.pubDownloadConfig, err = ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "volumemgr",
		TopicType: types.DownloaderConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	// The handlers the downloader registers for its DownloaderConfig.
	ctx.subDownloaderConfig, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		CreateHandler: handleDownloaderConfigCreate,
		ModifyHandler: handleDownloaderConfigModify,
		DeleteHandler: handleDownloaderConfigDelete,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
		AgentName:     "volumemgr",
		MyAgentName:   agentName,
		TopicImpl:     types.DownloaderConfig{},
		Activate:      true,
		Ctx:           ctx,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// processChange hands the next change of sub to its handlers, the way the
// main loop of the downloader does.
func processChange(t *testing.T, sub pubsub.Subscription) {
	t.Helper()
	select {
	case change := <-sub.MsgChan():
		sub.ProcessChange(change)
	case <-time.After(5 * time.Second):
		t.Fatal("no change arrived on the subscription")
	}
}

// addDatastore publishes an HTTP datastore at url and returns its ID.
func (h *handlerTest) addDatastore(t *testing.T, name, url string) uuid.UUID {
	t.Helper()
	ds := types.DatastoreConfig{
		UUID:   uuid.NewV5(uuid.NamespaceOID, name),
		DsType: zconfig.DsType_DsHttp.String(),
		Fqdn:   url,
	}
	if err := h.pubDatastoreConfig.Publish(ds.Key(), ds); err != nil {
		t.Fatal(err)
	}
	processChange(t, h.ctx.subDatastoreConfig)
	return ds.UUID
}

// Deleting a DownloaderConfig while its download is in progress cancels the
// download and stops the handler: the handler does not go on to the fallback
// datastore, and it removes its DownloaderStatus.
func TestDeleteConfigDuringDownload(t *testing.T) {
	stalled, started := stalledServer(t)
	var fallbackRequests atomic.Int32
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackRequests.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(fallback.Close)

	h := newHandlerTest(t)
	config := types.DownloaderConfig{
		ImageSha256: "sha256-of-" + t.Name(),
		DatastoreIDList: []uuid.UUID{
			h.addDatastore(t, "stalled", stalled.URL),
			h.addDatastore(t, "fallback", fallback.URL),
		},
		Name:     "blob",
		Target:   filepath.Join(t.TempDir(), "blob"),
		Size:     testBlobSize,
		RefCount: 1,
	}
	key := config.Key()

	if err := h.pubDownloadConfig.Publish(key, config); err != nil {
		t.Fatal(err)
	}
	processChange(t, h.ctx.subDownloaderConfig)
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the download from the first datastore did not start")
	}

	if err := h.pubDownloadConfig.Unpublish(key); err != nil {
		t.Fatal(err)
	}
	processChange(t, h.ctx.subDownloaderConfig)

	// The handler removes its status as the last thing it does.
	deadline := time.Now().Add(10 * time.Second)
	for lookupDownloaderStatus(h.ctx, key) != nil {
		if time.Now().After(deadline) {
			t.Fatal("the handler is still running after its DownloaderConfig was deleted")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if n := fallbackRequests.Load(); n != 0 {
		t.Fatalf("the fallback datastore got %d requests after the delete", n)
	}
	requireNoTransportSenders(t)
}
