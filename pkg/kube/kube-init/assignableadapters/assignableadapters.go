// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package assignableadapters subscribes to domainmgr's AssignableAdapters
// topic and caches the latest value for the rest of kube-init. kube-init
// uses it to follow which GPUs domainmgr keeps on their host driver: a GPU
// that domainmgr no longer keeps in the host but that is still on its
// driver is on its way to vfio-pci.
//
//   - Register(m) hands the subscription to the shared pubsubclient.Manager;
//     call once at startup from main.go before m.Run is started.
//   - Get returns the cached value; false until domainmgr has published.
package assignableadapters

import (
	"sync"

	"github.com/lf-edge/eve/pkg/kube/kube-init/pubsubclient"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// SubscriptionLabel is the Manager label of the AssignableAdapters
// subscription.
const SubscriptionLabel = "AssignableAdapters"

// publisherAgentName is domainmgr, which owns AssignableAdapters.
const publisherAgentName = "domainmgr"

var (
	mu     sync.RWMutex
	have   bool
	cached types.AssignableAdapters
)

// Register creates the AssignableAdapters subscription on m.
func Register(m *pubsubclient.Manager) error {
	_, err := m.Register(SubscriptionLabel, pubsub.SubscriptionOptions{
		AgentName:     publisherAgentName,
		MyAgentName:   pubsubclient.AgentName(),
		TopicImpl:     types.AssignableAdapters{},
		Persistent:    false,
		CreateHandler: handleCreate,
		ModifyHandler: handleModify,
		DeleteHandler: handleDelete,
	})
	return err
}

func handleCreate(_ interface{}, _ string, val interface{}) {
	setCached(val.(types.AssignableAdapters))
}

func handleModify(_ interface{}, _ string, val interface{}, _ interface{}) {
	setCached(val.(types.AssignableAdapters))
}

func handleDelete(_ interface{}, _ string, _ interface{}) {
	mu.Lock()
	have = false
	cached = types.AssignableAdapters{}
	mu.Unlock()
}

func setCached(v types.AssignableAdapters) {
	mu.Lock()
	cached = v
	have = true
	mu.Unlock()
}

// Get returns the latest AssignableAdapters domainmgr published; the bool is
// false before the first delivery and after a delete.
func Get() (types.AssignableAdapters, bool) {
	mu.RLock()
	defer mu.RUnlock()
	return cached, have
}
