// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

import (
	"bytes"
	"time"

	"github.com/golang/protobuf/ptypes"
	"github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"google.golang.org/protobuf/proto"
)

func kubeClusterUpdateStatusTask(ctxPtr *zedagentContext, triggerClusterUpdateInfo <-chan destinationBitset) {
	wdName := agentName + "clusterupdatestatus"

	stillRunning := time.NewTicker(30 * time.Second)
	ctxPtr.ps.StillRunning(wdName, warningTime, errorTime)
	ctxPtr.ps.RegisterFileWatchdog(wdName)

	for {
		select {
		case dest := <-triggerClusterUpdateInfo:
			start := time.Now()
			log.Function("kubeClusterUpdateStatusTask got message")

			publishKubeClusterUpdateStatus(ctxPtr, dest)
			ctxPtr.iteration++
			log.Function("kubeClusterUpdateStatusTask done with message")
			ctxPtr.ps.CheckMaxTimeTopic(wdName, "clusterupdatestatus", start,
				warningTime, errorTime)
		case <-stillRunning.C:
		}
		ctxPtr.ps.StillRunning(wdName, warningTime, errorTime)
	}
}

// publishKubeClusterUpdateStatus send ZInfoKubeClusterUpdateStatus message
func publishKubeClusterUpdateStatus(ctx *zedagentContext, dest destinationBitset) {
	items := ctx.subClusterUpdateStatus.GetAll()
	psKubeUpdateStatusGlb, ok := items["global"].(types.KubeClusterUpdateStatus)
	if !ok {
		return
	}

	// Setup Container
	var UpdateStatusInfo = &info.ZInfoMsg{}
	key := "kubeclusterupdatestatus"
	bailOnHTTPErr := true
	infoType := new(info.ZInfoTypes)
	*infoType = info.ZInfoTypes_ZiKubeClusterUpdateStatus
	UpdateStatusInfo.Ztype = *infoType
	UpdateStatusInfo.DevId = *proto.String(devUUID.String())
	UpdateStatusInfo.AtTimeStamp = ptypes.TimestampNow()
	log.Functionf("publishKubeClusterUpdateStatus uuid %s", key)

	updateStatus := new(info.ZInfoKubeClusterUpdateStatus)

	updateStatus.Component = psKubeUpdateStatusGlb.Component.KubeComp()
	updateStatus.Status = psKubeUpdateStatusGlb.Status.KubeCompUpdateStatus()
	updateStatus.CurrentNode = psKubeUpdateStatusGlb.CurrentNode
	updateStatus.Error = nil
	if !psKubeUpdateStatusGlb.ErrorTime.IsZero() {
		updateStatus.Error = psKubeUpdateStatusGlb.ErrorAndTime.ErrorDescription.ToProto()
	}

	UpdateStatusInfo.InfoContent = new(info.ZInfoMsg_ClusterUpdateInfo)
	if x, ok := UpdateStatusInfo.GetInfoContent().(*info.ZInfoMsg_ClusterUpdateInfo); ok {
		x.ClusterUpdateInfo = updateStatus
	}

	log.Functionf("publishKubeClusterUpdateStatus sending %v", UpdateStatusInfo)
	data, err := proto.Marshal(UpdateStatusInfo)
	if err != nil {
		log.Errorf("publishKubeClusterUpdateStatus proto marshaling error: %v", err)
		return
	}

	buf := bytes.NewBuffer(data)
	if buf == nil {
		log.Errorf("publishKubeClusterUpdateStatus malloc error")
		return
	}

	log.Function("publishKubeClusterUpdateStatus to controller")
	queueInfoToDest(ctx, dest, key, buf, bailOnHTTPErr, false, false,
		info.ZInfoTypes_ZiKubeClusterUpdateStatus)
}

func isKubeClusterUpdating(ctx *zedagentContext) bool {
	if ctx == nil {
		return false
	}
	if ctx.subClusterUpdateStatus == nil {
		return false
	}
	// A deferred pass is run again later and leaves its last step's
	// status behind; the device is not updating meanwhile.
	if status, ok := ctx.kubeComponentsGate.Status(); ok &&
		status.UpdateState == types.KubeInitUpdateStateDeferred {
		return false
	}
	items := ctx.subClusterUpdateStatus.GetAll()
	if status, ok := items["global"].(types.KubeClusterUpdateStatus); ok {
		if (status.Component == types.CompLonghorn) && (status.Status == types.CompStatusCompleted) {
			return false
		}
		// A failed update is not retried by the running image, so it
		// is not in progress either. Its error is still reported.
		if status.Status == types.CompStatusFailed ||
			status.Status == types.CompStatusDownloadFailed {
			return false
		}
		return true
	}
	return false
}

func initKubeSubs(ctx *zedagentContext) {
	subClusterUpdateStatus, err := ctx.ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     agentName,
		MyAgentName:   agentName,
		TopicImpl:     types.KubeClusterUpdateStatus{},
		Persistent:    true,
		Activate:      false, //need to have the zedagentCtx.subClusterUpdateStatus set before activation
		Ctx:           ctx,
		CreateHandler: handleClusterUpdateStatusCreate,
		ModifyHandler: handleClusterUpdateStatusModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subClusterUpdateStatus = subClusterUpdateStatus
	ctx.subClusterUpdateStatus.Activate()

	ctx.subKubeClusterInfo, err = ctx.ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "zedkube",
		MyAgentName:   agentName,
		TopicImpl:     types.KubeClusterInfo{},
		Persistent:    false,
		Activate:      false,
		Ctx:           ctx,
		CreateHandler: handleKubeClusterInfoCreate,
		ModifyHandler: handleKubeClusterInfoModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subKubeClusterInfo.Activate()

	// kube-init, not zedkube, publishes this one: it has to be known
	// when the cluster API, and with it zedkube's report, is gone.
	ctx.subClusterNodeConn, err = ctx.ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:     "kube-init",
		MyAgentName:   agentName,
		TopicImpl:     types.ClusterNodeConnection{},
		Persistent:    false,
		Activate:      false,
		Ctx:           ctx,
		CreateHandler: handleClusterNodeConnectionCreate,
		ModifyHandler: handleClusterNodeConnectionModify,
		WarningTime:   warningTime,
		ErrorTime:     errorTime,
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.subClusterNodeConn.Activate()

	if base.IsHVTypeKube() {
		ctx.kubeComponentsGate, err = kubeapi.NewKubeComponentsGate(ctx.ps, agentName)
		if err != nil {
			log.Fatal(err)
		}
	}
}

func handleClusterNodeConnectionCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleClusterNodeConnectionImpl(ctxArg, key, statusArg)
}

func handleClusterNodeConnectionModify(ctxArg interface{}, key string,
	statusArg interface{}, _ interface{}) {
	handleClusterNodeConnectionImpl(ctxArg, key, statusArg)
}

// handleClusterNodeConnectionImpl sends this node's own view of its
// cluster connection to the controller. kube-init publishes only when
// the view changes, so each change is one message.
func handleClusterNodeConnectionImpl(ctxArg interface{}, key string,
	statusArg interface{}) {
	ctx, ok := ctxArg.(*zedagentContext)
	if !ok {
		log.Errorf("handleClusterNodeConnectionImpl invalid type in ctxArg: %v", ctxArg)
		return
	}
	conn, ok := statusArg.(types.ClusterNodeConnection)
	if !ok {
		log.Errorf("handleClusterNodeConnectionImpl invalid type in statusArg: %v", statusArg)
		return
	}
	publishClusterNodeConnection(ctx, conn, AllDest)
}

// publishClusterNodeConnection sends a ZInfoClusterNode message.
func publishClusterNodeConnection(ctx *zedagentContext, conn types.ClusterNodeConnection,
	dest destinationBitset) {
	infoMsg := &info.ZInfoMsg{
		Ztype:       info.ZInfoTypes_ZiClusterNode,
		DevId:       devUUID.String(),
		AtTimeStamp: ptypes.TimestampNow(),
		InfoContent: &info.ZInfoMsg_ClusterNode{
			ClusterNode: conn.ZInfoClusterNode(),
		},
	}
	data, err := proto.Marshal(infoMsg)
	if err != nil {
		log.Errorf("publishClusterNodeConnection proto marshaling error: %v", err)
		return
	}
	log.Functionf("publishClusterNodeConnection sending %v", infoMsg)
	queueInfoToDest(ctx, dest, "clusternodeconnection", bytes.NewBuffer(data),
		true, false, false, info.ZInfoTypes_ZiClusterNode)
}

func kubeClusterInfoTask(ctxPtr *zedagentContext, triggerClusterInfo <-chan destinationBitset) {
	topicSuffix := "clusterinfo"
	wdName := agentName + topicSuffix

	stillRunning := time.NewTicker(30 * time.Second)
	ctxPtr.ps.StillRunning(wdName, warningTime, errorTime)
	ctxPtr.ps.RegisterFileWatchdog(wdName)

	for {
		select {
		case dest := <-triggerClusterInfo:
			start := time.Now()
			log.Function("kubeClusterInfoTask got message")

			publishKubeClusterInfo(ctxPtr, dest)
			ctxPtr.iteration++
			log.Function("kubeClusterInfoTask done with message")
			ctxPtr.ps.CheckMaxTimeTopic(wdName, topicSuffix, start,
				warningTime, errorTime)
		case <-stillRunning.C:
		}
		ctxPtr.ps.StillRunning(wdName, warningTime, errorTime)
	}
}

// send ZInfoTypes_ZiKubeCluster message
func publishKubeClusterInfo(ctx *zedagentContext, dest destinationBitset) {
	items := ctx.subKubeClusterInfo.GetAll()
	psKubeClusterInfoGlb, ok := items["global"].(types.KubeClusterInfo)
	if !ok {
		return
	}
	// Read cluster configuration to obtain the cluster ID.
	// If not available (e.g. in single-node eve-k deployments),
	// proceed and publish ClusterInfo with an empty cluster ID.
	cfgItems := ctx.pubEdgeNodeClusterConfig.GetAll()
	var clusterID types.UUIDandVersion
	if clusterCfgVal, haveClusterCfg := cfgItems["global"]; haveClusterCfg {
		clusterCfg, ok := clusterCfgVal.(types.EdgeNodeClusterConfig)
		if !ok {
			log.Error("Unexpected type received from EdgeNodeClusterConfig publication")
			return
		}
		clusterID = clusterCfg.ClusterID
	}

	// Setup Container
	var infoMsg = &info.ZInfoMsg{}
	key := "kubeclusterinfo"
	bailOnHTTPErr := true
	infoType := new(info.ZInfoTypes)
	*infoType = info.ZInfoTypes_ZiKubeCluster
	infoMsg.Ztype = *infoType
	infoMsg.DevId = *proto.String(devUUID.String())
	infoMsg.AtTimeStamp = ptypes.TimestampNow()
	log.Functionf("publishKubeClusterInfo uuid %s", key)

	// Translate the pubsub type to the proto type
	kci := new(info.ZInfoKubeCluster)
	for _, node := range psKubeClusterInfoGlb.Nodes {
		kci.Nodes = append(kci.Nodes, node.ZKubeNodeInfo())
	}
	for _, pod := range psKubeClusterInfoGlb.AppPods {
		kci.EveApps = append(kci.EveApps, pod.ZKubeEVEAppPodInfo())
	}
	for _, vmi := range psKubeClusterInfoGlb.AppVMIs {
		kci.EveVmApps = append(kci.EveVmApps, vmi.ZKubeVMIInfo())
	}
	kci.Storage = psKubeClusterInfoGlb.Storage.ZKubeStorageInfo()
	kci.ClusterId = clusterID.UUID.String()
	// Nil unless a witness is configured and the node hosting it has
	// reported; every other cluster leaves this absent.
	kci.Witness = psKubeClusterInfoGlb.Witness.ZKubeWitnessInfo()

	// Put it in the info msg
	infoMsg.InfoContent = new(info.ZInfoMsg_ClusterInfo)
	if x, ok := infoMsg.GetInfoContent().(*info.ZInfoMsg_ClusterInfo); ok {
		x.ClusterInfo = kci
	}

	// Send it on its way
	log.Functionf("publishKubeClusterInfo sending %v", infoMsg)
	data, err := proto.Marshal(infoMsg)
	if err != nil {
		log.Errorf("publishKubeClusterInfo proto marshaling error: %v", err)
		return
	}

	buf := bytes.NewBuffer(data)
	if buf == nil {
		log.Errorf("publishKubeClusterInfo malloc error")
		return
	}

	log.Functionf("publishKubeClusterInfo to controller")
	queueInfoToDest(ctx, dest, key, buf, bailOnHTTPErr, false, false,
		info.ZInfoTypes_ZiKubeClusterUpdateStatus)
}
