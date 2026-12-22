// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"bytes"
	"context"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
)

// download has sent everything it sends on receiveChan by the time it returns:
// first the request's cancel channel, then nil when the request is over. The
// handler goroutine closes receiveChan right after its last operation, and a
// send on a closed channel would bring down all of pillar.
func TestDownloadSendsNothingAfterReturning(t *testing.T) {
	srv := blobServer(t, false)
	for i := 0; i < 2; i++ {
		receiveChan := untrackedReceiveChan()
		localFile, _, err := runDownload(t, srv, receiveChan)
		close(receiveChan)
		if err != nil {
			t.Fatal(err)
		}
		var sent []CancelChannel
		for ch := range receiveChan {
			sent = append(sent, ch)
		}
		if len(sent) != 2 || sent[0] == nil || sent[1] != nil {
			t.Fatalf("download sent %v on receiveChan before returning, "+
				"expected its cancel channel and then nil", sent)
		}
		requireDownloaded(t, localFile)
	}
}

// The stop of a cancel watch returns only after the watch has sent its last
// value on receiveChan, so an operation that stops its watch before returning,
// as download and objectMetadata do, sends nothing after it.
func TestWatchStopsAfterItsLastSend(t *testing.T) {
	receiveChan := make(chan CancelChannel)
	watching := make(chan func() bool)
	go func() {
		watching <- watchCancel(receiveChan, func() {}, "test")
	}()
	if ch := <-receiveChan; ch == nil {
		t.Fatal("the watch sent nil before its cancel channel")
	}
	stop := <-watching
	stopped := make(chan bool)
	go func() {
		stopped <- stop()
	}()
	select {
	case <-stopped:
		t.Fatal("stop returned before the watch took back its cancel channel")
	case <-time.After(100 * time.Millisecond):
	}
	if ch := <-receiveChan; ch != nil {
		t.Fatalf("the watch sent %v when it ended, expected nil", ch)
	}
	if <-stopped {
		t.Fatal("the watch reported a cancel nobody asked for")
	}
}

// trackedHandler returns a handler that tracks the cancel channels sent on the
// returned receiveChan, and a function that closes receiveChan and waits for
// the tracker to finish, as the handler goroutine does when it exits.
func trackedHandler(t *testing.T) (
	h *handlerChannels, receiveChan chan CancelChannel, closeHandler func()) {

	t.Helper()
	h = &handlerChannels{name: "testHandler"}
	receiveChan = make(chan CancelChannel, 1)
	tracked := make(chan struct{})
	go func() {
		defer close(tracked)
		h.trackCancelChannels(receiveChan)
	}()
	return h, receiveChan, func() {
		close(receiveChan)
		<-tracked
	}
}

// startWatch starts a request's cancel watch under a tracked handler, the way
// download does, and returns the watch's stop and the request's context.
func startWatch(t *testing.T, h *handlerChannels, receiveChan chan CancelChannel) (
	stop func() bool, reqCtx context.Context) {

	t.Helper()
	reqCtx, cancelReq := context.WithCancel(context.Background())
	t.Cleanup(cancelReq)
	return watchCancel(receiveChan, cancelReq, "test"), reqCtx
}

// waitForCancelChannel waits for the handler to hold a request's cancel
// channel and reports whether it got one.
func waitForCancelChannel(h *handlerChannels) bool {
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.mu.Lock()
		held := h.currentCancelChan != nil
		h.mu.Unlock()
		if held {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// awaitCancelChannel fails the test if the handler gets no cancel channel. Call
// it from the test goroutine only.
func awaitCancelChannel(t *testing.T, h *handlerChannels) {
	t.Helper()
	if !waitForCancelChannel(h) {
		t.Fatal("the handler never received the request's cancel channel")
	}
}

// A cancel from the handler stops a download in progress, and download reports
// it as cancelled, which tells its callers not to retry the download on another
// interface or datastore.
func TestCancelledDownloadReportsTheCancel(t *testing.T) {
	defer func(d time.Duration) { maxStalledTime = d }(maxStalledTime)
	maxStalledTime = time.Minute
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()
	type result struct {
		cancelled bool
		err       error
	}
	done := make(chan result)
	go func() {
		_, cancelled, err := runDownload(t, blobServer(t, true), receiveChan)
		done <- result{cancelled, err}
	}()
	awaitCancelChannel(t, h)
	h.cancel("test")
	select {
	case r := <-done:
		if r.err == nil {
			t.Fatal("a cancelled download reported no error")
		}
		if !r.cancelled {
			t.Fatalf("download did not report the cancel, its callers would "+
				"retry it elsewhere; error: %v", r.err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the cancelled download did not return")
	}
}

// A request that ends without a cancel is reported as not cancelled, and the
// handler forgets its cancel channel, so a later cancel has nothing to stop.
func TestFinishedRequestIsNotCancelled(t *testing.T) {
	h, receiveChan, closeHandler := trackedHandler(t)
	stop, _ := startWatch(t, h, receiveChan)
	if stop() {
		t.Fatal("the watch reported a cancel nobody asked for")
	}
	closeHandler()
	if h.currentCancelChan != nil {
		t.Fatal("the handler still holds the cancel channel of a finished request")
	}
	h.cancel("test")
}

// A delete cancels the operations that start after it, which the handler
// goroutine makes until it sees the delete, while a cancel for a refcount of
// zero stops only the operation in progress: the refcount may rise again.
func TestDeleteCancelsLaterOperations(t *testing.T) {
	h, receiveChan, closeHandler := trackedHandler(t)
	defer closeHandler()

	h.cancel("RefCount 0")
	stop, reqCtx := startWatch(t, h, receiveChan)
	awaitCancelChannel(t, h)
	if stop() || reqCtx.Err() != nil {
		t.Fatal("a cancel with no operation in progress cancelled a later one")
	}

	h.cancelAll("deleted")
	for i := 0; i < 2; i++ {
		stop, reqCtx = startWatch(t, h, receiveChan)
		select {
		case <-reqCtx.Done():
		case <-time.After(5 * time.Second):
			t.Fatalf("operation %d, started after the delete, was not cancelled", i)
		}
		if !stop() {
			t.Fatalf("the watch of operation %d did not report the cancel", i)
		}
	}
}

// A cancel racing the end of a request closes the request's cancel channel
// exactly once, whichever of the two comes first, and the watch reports the
// cancel exactly when it cancelled the request: closing the channel twice
// would bring down all of pillar.
func TestCancelRacingTheEndOfARequest(t *testing.T) {
	for i := 0; i < 1000; i++ {
		h, receiveChan, closeHandler := trackedHandler(t)
		stop, reqCtx := startWatch(t, h, receiveChan)
		awaitCancelChannel(t, h)
		var wg sync.WaitGroup
		var cancelled bool
		wg.Add(2)
		go func() {
			defer wg.Done()
			h.cancel("test")
		}()
		go func() {
			defer wg.Done()
			cancelled = stop()
		}()
		wg.Wait()
		closeHandler()
		if cancelled != (reqCtx.Err() != nil) {
			t.Fatalf("the watch reported cancelled=%v, but the request's "+
				"context says %v", cancelled, reqCtx.Err())
		}
	}
}

// handlerTestContext returns a downloader context with the publications and
// subscriptions the handler goroutines read, all empty.
func handlerTestContext(t *testing.T) *downloaderContext {
	t.Helper()
	ps := pubsub.New(&pubsub.EmptyDriver{}, logrus.StandardLogger(), log)
	publication := func(topic interface{}) pubsub.Publication {
		pub, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agentName,
			TopicType: topic,
		})
		if err != nil {
			t.Fatal(err)
		}
		return pub
	}
	subscription := func(topic interface{}) pubsub.Subscription {
		sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
			AgentName:   "volumemgr",
			MyAgentName: agentName,
			TopicImpl:   topic,
		})
		if err != nil {
			t.Fatal(err)
		}
		return sub
	}
	return &downloaderContext{
		pubDownloaderStatus: publication(types.DownloaderStatus{}),
		pubResolveStatus:    publication(types.ResolveStatus{}),
		subDownloaderConfig: subscription(types.DownloaderConfig{}),
		subResolveConfig:    subscription(types.ResolveConfig{}),
	}
}

// deletedObject returns the update channel of an object deleted before its
// handler goroutine started, after a config change if notified is set.
func deletedObject(notified bool) <-chan Notify {
	updateChan := make(chan Notify, 1)
	if notified {
		updateChan <- Notify{}
	}
	close(updateChan)
	return updateChan
}

// flexTickers counts the goroutines of running flex tickers.
func flexTickers() int {
	var buf bytes.Buffer
	_ = pprof.Lookup("goroutine").WriteTo(&buf, 2)
	return strings.Count(buf.String(), "flextimer.flexTicker(")
}

// requireClosedWhenDone runs a handler goroutine on updateChan and fails unless
// the goroutine closes its receive channel and stops its retry ticker when it
// exits: nothing else closes the channel or stops the ticker, and the tracker
// and the ticker would run for as long as pillar does.
func requireClosedWhenDone(t *testing.T, updateChan <-chan Notify,
	run func(updateChan <-chan Notify, receiveChan chan<- CancelChannel)) {

	t.Helper()
	tickers := flexTickers()
	receiveChan := make(chan CancelChannel, 1)
	go run(updateChan, receiveChan)
	select {
	case _, open := <-receiveChan:
		if open {
			t.Fatal("the handler sent on its receive channel without an operation")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler goroutine did not close its receive channel")
	}
	deadline := time.Now().Add(5 * time.Second)
	for flexTickers() > tickers {
		if time.Now().After(deadline) {
			t.Fatal("the handler goroutine left its retry ticker running")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDownloadHandlerClosesItsReceiveChannel(t *testing.T) {
	ctx := handlerTestContext(t)
	requireClosedWhenDone(t, deletedObject(false), func(updateChan <-chan Notify,
		receiveChan chan<- CancelChannel) {
		runHandler(ctx, "test", updateChan, receiveChan)
	})
}

func TestResolveHandlerClosesItsReceiveChannel(t *testing.T) {
	ctx := handlerTestContext(t)
	requireClosedWhenDone(t, deletedObject(false), func(updateChan <-chan Notify,
		receiveChan chan<- CancelChannel) {
		runResolveHandler(ctx, "test", updateChan, receiveChan)
	})
}

// A config change followed by a delete, both while a handler is busy, reaches
// the handler goroutine after pubsub has dropped the config: the goroutine
// skips the change and ends.
func TestHandlersSkipADeletedConfig(t *testing.T) {
	ctx := handlerTestContext(t)
	requireClosedWhenDone(t, deletedObject(true), func(updateChan <-chan Notify,
		receiveChan chan<- CancelChannel) {
		runHandler(ctx, "test", updateChan, receiveChan)
	})
	requireClosedWhenDone(t, deletedObject(true), func(updateChan <-chan Notify,
		receiveChan chan<- CancelChannel) {
		runResolveHandler(ctx, "test", updateChan, receiveChan)
	})
}
