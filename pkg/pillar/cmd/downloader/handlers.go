// Copyright (c) 2019-2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"sync"

	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Notify simple struct to pass notification messages
type Notify struct{}

// CancelChannel is the type we send over a channel for the per-download cancels
type CancelChannel chan Notify

type downloadHandler struct {
	// We have one goroutine per provisioned domU object.
	// The go-routine owns writing status for the object
	// The key in the map is the objects Key().

	handlers map[string]*handlerChannels
}

// handlerChannels connects the pubsub handlers to the goroutine working on one
// object. updateChan notifies it of config changes and is closed when the
// object is deleted. The operations that goroutine runs send their cancel
// channel on a receive channel, which trackCancelChannels reads into
// currentCancelChan, so that cancel can stop the operation in progress when
// the refcount drops to zero or the object is deleted. Only those operations
// send on the receive channel, and they are done when the goroutine exits, so
// the goroutine closes it.
type handlerChannels struct {
	name       string // for logs: the handler and the object's key
	updateChan chan<- Notify

	mu                sync.Mutex
	currentCancelChan chan<- Notify
	deleted           bool // cancel every operation that starts from now on
}

// trackCancelChannels keeps the cancel channel of the operation in progress
// until receiveChan is closed.
func (h *handlerChannels) trackCancelChannels(receiveChan <-chan CancelChannel) {
	for ch := range receiveChan {
		h.mu.Lock()
		if ch != nil && h.deleted {
			log.Noticef("%s cancels an operation started after the delete",
				h.name)
			ch <- Notify{}
			close(ch)
			h.mu.Unlock()
			continue
		}
		if h.currentCancelChan != nil && ch != nil {
			log.Noticef("%s received updated cancelChan %v old %v",
				h.name, ch, h.currentCancelChan)
		}
		if ch != h.currentCancelChan {
			if h.currentCancelChan != nil {
				close(h.currentCancelChan)
			}
			h.currentCancelChan = ch
		}
		h.mu.Unlock()
	}
	log.Functionf("%s receive channel closed", h.name)
}

// cancel asks the operation in progress, if any, to stop. An operation is
// cancelled at most once.
func (h *handlerChannels) cancel(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cancelLocked(reason)
}

// cancelAll cancels the operation in progress and every one that starts after
// it, because the object is deleted: the handler goroutine sees the delete
// only once it has finished the attempts it is making, on other interfaces or
// datastores, and those should stop at once too.
func (h *handlerChannels) cancelAll(reason string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.deleted = true
	h.cancelLocked(reason)
}

func (h *handlerChannels) cancelLocked(reason string) {
	if h.currentCancelChan == nil {
		return
	}
	select {
	case h.currentCancelChan <- Notify{}:
		log.Noticef("%s sent cancel (%s) to %v", h.name, reason,
			h.currentCancelChan)
	default:
		log.Warnf("%s NOT sent cancel (%s). Slow handler?", h.name, reason)
	}
	close(h.currentCancelChan)
	h.currentCancelChan = nil
}

func makeDownloadHandler() *downloadHandler {
	return &downloadHandler{
		handlers: make(map[string]*handlerChannels),
	}
}

// Wrappers around createObject, modifyObject, and deleteObject

func (d *downloadHandler) modify(ctxArg interface{},
	key string, configArg interface{}) {

	log.Functionf("downloadHandler.modify(%s)", key)
	config := configArg.(types.DownloaderConfig)
	h, ok := d.handlers[config.Key()]
	if !ok {
		log.Fatalf("downloadHandler.modify called on config that does not exist")
	}
	select {
	case h.updateChan <- Notify{}:
		log.Functionf("downloadHandler.modify(%s) sent update", key)
	default:
		// handler is slow
		log.Warnf("downloadHandler.modify(%s) NOT sent update. Slow handler?", key)
	}
	// Cancel a download if client/user set RefCount = 0
	if config.RefCount == 0 {
		h.cancel("RefCount 0")
	}
}

func (d *downloadHandler) create(ctxArg interface{},
	key string, configArg interface{}) {

	log.Functionf("downloadHandler.create(%s)", key)
	ctx := ctxArg.(*downloaderContext)
	config := configArg.(types.DownloaderConfig)
	_, ok := d.handlers[config.Key()]
	if ok {
		log.Fatalf("downloadHandler.create called on config that already exists")
	}
	updateChan := make(chan Notify, 1)
	receiveChan := make(chan CancelChannel, 1)
	h := &handlerChannels{
		name:       "downloadHandler(" + key + ")",
		updateChan: updateChan,
	}
	d.handlers[config.Key()] = h
	go h.trackCancelChannels(receiveChan)

	log.Functionf("Creating %s at %s", "runHandler", agentlog.GetMyStack())
	go runHandler(ctx, key, updateChan, receiveChan)
	select {
	case h.updateChan <- Notify{}:
		log.Functionf("downloadHandler.create(%s) sent notify", key)
	default:
		// Shouldn't happen since we just created channel
		log.Fatalf("downloadHandler.create(%s) NOT sent notify", key)
	}
}

func (d *downloadHandler) delete(ctxArg interface{}, key string,
	configArg interface{}) {

	log.Functionf("downloadHandler.delete(%s)", key)
	// Do we have a channel/goroutine?
	h, ok := d.handlers[key]
	if !ok {
		log.Functionf("downloadHandler.delete: unknown %s", key)
		return
	}
	h.cancelAll("deleted")
	log.Functionf("Closing update channel")
	close(h.updateChan)
	h.updateChan = nil

	delete(d.handlers, key)
	log.Functionf("downloadHandler.delete(%s) done", key)
}
