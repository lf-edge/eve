// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package msrv

import (
	"context"
	"net"
	"os"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/onsi/gomega"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

func TestResolveCallerImages(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	logger := logrus.StandardLogger()
	log := base.NewSourceLogObject(logger, "caller_test", os.Getpid())
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	publish := func(agent string, key string, item interface{}) {
		pub, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agent, TopicType: item, Persistent: true})
		g.Expect(err).ToNot(gomega.HaveOccurred())
		g.Expect(pub.Publish(key, item)).To(gomega.Succeed())
	}

	appUUID := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000000")
	imageVol := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000001")
	blankVol := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000002")
	contentID := uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-000000000003")
	const digest = "812b10e6d2d4270e506a31112a35121f3e138dffea98332498863fea56b3c79f"

	publish("zedrouter", appUUID.String(), types.AppNetworkStatus{
		UUIDandVersion: types.UUIDandVersion{UUID: appUUID, Version: "2"},
		DisplayName:    "attested-time",
		AppNetAdapterList: []types.AppNetAdapterStatus{{
			AssignedAddresses: types.AssignedAddrs{IPv4Addrs: []types.AssignedAddr{
				{Address: net.ParseIP("192.168.1.1")}}},
		}},
	})
	publish("zedmanager", appUUID.String(), types.AppInstanceStatus{
		UUIDandVersion: types.UUIDandVersion{UUID: appUUID, Version: "2"},
		VolumeRefStatusList: []types.VolumeRefStatus{
			{VolumeID: imageVol, GenerationCounter: 1, AppUUID: appUUID},
			{VolumeID: blankVol, AppUUID: appUUID},
		},
	})
	imageVolStatus := types.VolumeStatus{VolumeID: imageVol, GenerationCounter: 1,
		ContentID: contentID}
	publish("volumemgr", imageVolStatus.Key(), imageVolStatus)
	blankVolStatus := types.VolumeStatus{VolumeID: blankVol}
	publish("volumemgr", blankVolStatus.Key(), blankVolStatus)
	publish("volumemgr", contentID.String(), types.ContentTreeStatus{
		ContentID:     contentID,
		DisplayName:   "attested-time-0.2",
		RelativeURL:   "erik621/attested-time@sha256:" + digest,
		ContentSha256: digest,
	})

	srv := &Msrv{Log: log, PubSub: ps, Logger: logger}
	g.Expect(srv.Init(t.TempDir(), true)).To(gomega.Succeed())
	g.Expect(srv.Activate()).To(gomega.Succeed())
	for _, sub := range []pubsub.Subscription{srv.subAppNetworkStatus,
		srv.subAppInstanceStatus, srv.subVolumeStatus, srv.subContentTreeStatus} {
		for len(sub.GetAll()) == 0 {
			sub.ProcessChange(<-sub.MsgChan())
		}
	}
	for len(srv.subVolumeStatus.GetAll()) < 2 {
		srv.subVolumeStatus.ProcessChange(<-srv.subVolumeStatus.MsgChan())
	}

	id, err := srv.resolveCaller(context.Background(),
		srv.lookupAppNetworkStatusByAppIP(net.ParseIP("192.168.1.1")))
	g.Expect(err).ToNot(gomega.HaveOccurred())
	g.Expect(id.Kind).To(gomega.Equal(CallerKindAppInstance))
	g.Expect(id.AppVersion).To(gomega.Equal("2"))
	g.Expect(id.Images).To(gomega.Equal([]ImageIdentity{{
		ContentTreeUUID: contentID.String(),
		Name:            "attested-time-0.2",
		URL:             "erik621/attested-time@sha256:" + digest,
		SHA256:          digest,
	}}))
}
