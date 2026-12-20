// Copyright (c) 2019-2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package downloader

import (
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
)

type resolveHandler struct {
	// We have one goroutine per provisioned domU object.
	// The go-routine owns writing status for the object
	// The key in the map is the objects Key().

	handlers map[string]*handlerChannels
}

func makeResolveHandler() *resolveHandler {
	return &resolveHandler{
		handlers: make(map[string]*handlerChannels),
	}
}

// Wrappers around modifyObject, and deleteObject

func (r *resolveHandler) create(ctxArg interface{},
	key string, configArg interface{}) {

	log.Functionf("resolveHandler.modify(%s)", key)
	ctx := ctxArg.(*downloaderContext)
	_, ok := r.handlers[key]
	if ok {
		log.Fatalf("resolveHandler.create called on config that already exists")
	}
	updateChan := make(chan Notify, 1)
	receiveChan := make(chan CancelChannel, 1)
	h := &handlerChannels{
		name:       "resolveHandler(" + key + ")",
		updateChan: updateChan,
	}
	r.handlers[key] = h
	go h.trackCancelChannels(receiveChan)

	log.Functionf("Creating %s at %s", "runResolveHandler",
		agentlog.GetMyStack())
	go runResolveHandler(ctx, key, updateChan, receiveChan)

	select {
	case h.updateChan <- Notify{}:
		log.Functionf("resolveHandler.modify(%s) sent notify", key)
	default:
		// handler is slow
		log.Warnf("resolveHandler.modify(%s) NOT sent notify. Slow handler?", key)
	}
}

func (r *resolveHandler) modify(ctxArg interface{},
	key string, configArg interface{}, oldConfigArg interface{}) {

	log.Functionf("resolveHandler.modify(%s)", key)
	h, ok := r.handlers[key]
	if !ok {
		log.Fatalf("resolveHandler.modify called on config that does not exist")
	}
	select {
	case h.updateChan <- Notify{}:
		log.Functionf("resolveHandler.modify(%s) sent notify", key)
	default:
		// handler is slow
		log.Warnf("resolveHandler.modify(%s) NOT sent notify. Slow handler?", key)
	}
}

func (r *resolveHandler) delete(ctxArg interface{},
	key string, configArg interface{}) {

	log.Functionf("resolveHandler.delete(%s)", key)
	// Do we have a channel/goroutine?
	h, ok := r.handlers[key]
	if !ok {
		log.Functionf("resolveHandler.delete: unknown %s", key)
		return
	}

	h.cancelAll("deleted")
	log.Functionf("Closing update channel")
	close(h.updateChan)
	h.updateChan = nil

	delete(r.handlers, key)
	log.Functionf("resolveHandler.delete(%s) done", key)
}
