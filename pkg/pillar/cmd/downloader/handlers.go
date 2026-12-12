// Copyright (c) 2019-2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"context"
	"sync"

	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Notify simple struct to pass notification messages
type Notify struct{}

// cancelRegistry holds the cancel function of the operation (download or tag
// resolution) a handler is running, so that the handler can be cancelled from
// the goroutine that processes config changes. The operation registers
// itself when it starts and unregisters when it returns.
type cancelRegistry struct {
	mu     sync.Mutex
	cancel context.CancelFunc
	closed bool
}

// register records cancel as the cancel function of the running operation.
// It returns false if the handler has already been shut down; the operation
// must then stop without being retried.
func (r *cancelRegistry) register(cancel context.CancelFunc) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return false
	}
	r.cancel = cancel
	return true
}

// unregister forgets the cancel function of the operation that is returning.
func (r *cancelRegistry) unregister() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancel = nil
}

// cancelCurrent cancels the running operation, if any, and reports whether
// there was one.
func (r *cancelRegistry) cancelCurrent() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cancel == nil {
		return false
	}
	r.cancel()
	r.cancel = nil
	return true
}

// shutdown cancels the running operation, if any, and makes every later
// register fail.
func (r *cancelRegistry) shutdown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
}

type downloadHandler struct {
	// We have one goroutine per provisioned domU object.
	// The go-routine owns writing status for the object
	// The key in the map is the objects Key().

	handlers map[string]*handlerChannels
}

// updateChan is used to send notifications about config (add and updates)
// and is closed when the object is deleted.
// cancels is passed to the networking code, which registers the cancel
// function of each operation there. It is used when refcount goes from
// N->0 to cancel pending downloads, and when the object is deleted.
type handlerChannels struct {
	updateChan chan<- Notify
	cancels    *cancelRegistry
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
	if config.RefCount == 0 && h.cancels.cancelCurrent() {
		log.Noticef("downloadHandler.modify(%s) cancelled download", key)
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
	h := handlerChannels{
		updateChan: updateChan,
		cancels:    &cancelRegistry{},
	}
	d.handlers[config.Key()] = &h

	log.Functionf("Creating %s at %s", "runHandler", agentlog.GetMyStack())
	go runHandler(ctx, key, updateChan, h.cancels)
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
	h.cancels.shutdown()
	log.Functionf("Closing update channel")
	close(h.updateChan)
	h.updateChan = nil

	delete(d.handlers, key)
	log.Functionf("downloadHandler.delete(%s) done", key)
}
