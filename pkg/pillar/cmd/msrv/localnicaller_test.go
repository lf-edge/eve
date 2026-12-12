// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package msrv

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/onsi/gomega"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

// TestLocalNICaller checks that the TPM endpoints serve only applications on a
// Local network instance, on that network instance's bridge.
func TestLocalNICaller(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	savedTpmInUse := tpmInUse
	tpmInUse = func() bool { return false }
	t.Cleanup(func() { tpmInUse = savedTpmInUse })

	logger := logrus.StandardLogger()
	log := base.NewSourceLogObject(logger, "localnicaller_test", os.Getpid())
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	publish := func(agent, key string, item interface{}) {
		pub, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agent, TopicType: item, Persistent: true})
		g.Expect(err).ToNot(gomega.HaveOccurred())
		g.Expect(pub.Publish(key, item)).To(gomega.Succeed())
	}

	localNI := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000010")
	switchNI := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000011")
	localApp := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000020")
	switchApp := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000021")
	localBridge := net.ParseIP("10.1.0.1")
	switchBridge := net.ParseIP("192.168.0.10")
	appIP := net.ParseIP("10.1.0.2")

	for _, ni := range []struct {
		id  uuid.UUID
		typ types.NetworkInstanceType
	}{{localNI, types.NetworkInstanceTypeLocal}, {switchNI, types.NetworkInstanceTypeSwitch}} {
		publish("zedrouter", ni.id.String(), types.NetworkInstanceStatus{
			NetworkInstanceConfig: types.NetworkInstanceConfig{
				UUIDandVersion: types.UUIDandVersion{UUID: ni.id}, Type: ni.typ}})
	}
	// The switch NI app has configured the local NI app's address itself.
	publish("zedrouter", localApp.String(), types.AppNetworkStatus{
		UUIDandVersion: types.UUIDandVersion{UUID: localApp},
		AppNetAdapterList: []types.AppNetAdapterStatus{{
			AppNetAdapterConfig: types.AppNetAdapterConfig{Network: localNI},
			BridgeIPAddr:        localBridge,
			AssignedAddresses: types.AssignedAddrs{IPv4Addrs: []types.AssignedAddr{
				{Address: appIP, AssignedBy: types.AddressSourceInternalDHCP}}},
		}},
	})
	publish("zedrouter", switchApp.String(), types.AppNetworkStatus{
		UUIDandVersion: types.UUIDandVersion{UUID: switchApp},
		AppNetAdapterList: []types.AppNetAdapterStatus{{
			AppNetAdapterConfig: types.AppNetAdapterConfig{Network: switchNI},
			BridgeIPAddr:        switchBridge,
			AssignedAddresses: types.AssignedAddrs{IPv4Addrs: []types.AssignedAddr{
				{Address: appIP, AssignedBy: types.AddressSourceStatic}}},
		}},
	})

	srv := &Msrv{Log: log, PubSub: ps, Logger: logger}
	g.Expect(srv.Init(t.TempDir(), true)).To(gomega.Succeed())
	g.Expect(srv.Activate()).To(gomega.Succeed())
	for len(srv.subNetworkInstanceStatus.GetAll()) < 2 {
		srv.subNetworkInstanceStatus.ProcessChange(<-srv.subNetworkInstanceStatus.MsgChan())
	}
	for len(srv.subAppNetworkStatus.GetAll()) < 2 {
		srv.subAppNetworkStatus.ProcessChange(<-srv.subAppNetworkStatus.MsgChan())
	}

	st := srv.lookupLocalNIAppByIP(appIP, localBridge)
	g.Expect(st).ToNot(gomega.BeNil())
	g.Expect(st.UUIDandVersion.UUID).To(gomega.Equal(localApp))
	g.Expect(srv.lookupLocalNIAppByIP(appIP, switchBridge)).To(gomega.BeNil())
	g.Expect(srv.lookupLocalNIAppByIP(net.ParseIP("10.1.0.3"), localBridge)).To(gomega.BeNil())

	handler := srv.MakeMetadataHandler()
	doBody := func(method, path string, bridge net.IP, body []byte) int {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.RemoteAddr = appIP.String() + ":0"
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey,
			&net.TCPAddr{IP: bridge, Port: 80}))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec.Code
	}
	do := func(method, path string, bridge net.IP) int {
		return doBody(method, path, bridge, nil)
	}
	// Admitted: the handler runs and finds no TPM.
	g.Expect(do(http.MethodGet, "/eve/v1/tpm/identity", localBridge)).To(
		gomega.Equal(http.StatusNotFound))
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/eve/v1/tpm/quote"},
		{http.MethodGet, "/eve/v1/tpm/identity"},
		{http.MethodPost, "/eve/v1/tpm/activate"},
		{http.MethodPost, "/eve/v1/tpm/signer"},
		{http.MethodGet, "/eve/v1/tpm/activatecredential/"},
		{http.MethodPost, "/eve/v1/tpm/activatecredential/"},
	} {
		g.Expect(do(route.method, route.path, switchBridge)).To(
			gomega.Equal(http.StatusForbidden), "%s %s", route.method, route.path)
	}

	// The legacy endpoints share the per-IP limit with the others: the
	// identity request above and this GET each take one token of the burst.
	// An oversized body is refused before the handler opens the TPM.
	g.Expect(do(http.MethodGet, "/eve/v1/tpm/activatecredential/", localBridge)).ToNot(
		gomega.BeElementOf(http.StatusTooManyRequests, http.StatusForbidden))
	oversized := make([]byte, SignerMaxSize+1)
	for i := 2; i < tpmPerIPBurst; i++ {
		g.Expect(doBody(http.MethodPost, "/eve/v1/tpm/activatecredential/", localBridge, oversized)).To(
			gomega.Equal(http.StatusBadRequest))
	}
	g.Expect(doBody(http.MethodPost, "/eve/v1/tpm/activatecredential/", localBridge, oversized)).To(
		gomega.Equal(http.StatusTooManyRequests))
	g.Expect(do(http.MethodGet, "/eve/v1/tpm/identity", localBridge)).To(
		gomega.Equal(http.StatusTooManyRequests))
}
