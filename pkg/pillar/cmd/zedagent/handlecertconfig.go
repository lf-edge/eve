// Copyright (c) 2017-2018 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

// certs API specific parser/utility routines

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/lf-edge/eve-api/go/attest"
	zcert "github.com/lf-edge/eve-api/go/certs"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/pkg/pillar/agentlog"
	"github.com/lf-edge/eve/pkg/pillar/controllerconn"
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"google.golang.org/protobuf/proto"
)

// Cipher Information Context
type cipherContext struct {
	zedagentCtx *zedagentContext // Cross link

	// post and get certs triggers
	triggerEdgeNodeCerts   chan struct{}
	triggerControllerCerts chan struct{}

	cfgControllerCertHash string // Last controllercert_confighash received from controller
	iteration             int
}

var controllerCertHash []byte

// isControllerCertsDecodable reports whether the checkpointed controller certs file
// (e.g. "controllercerts") decodes structurally as a ZControllerCert. Chain
// verification is intentionally skipped, so this distinguishes a
// corrupt/truncated/missing file (returns false) from an intact file that
// merely fails verification -- for example an expired but well-formed signing
// chain (returns true). Only the former is safe to restore from a backup.
func isControllerCertsDecodable(filename string) bool {
	contents, _, err := persist.ReadSavedConfig(log, filename)
	if err != nil || len(contents) == 0 {
		return false
	}
	return proto.Unmarshal(contents, &zcert.ZControllerCert{}) == nil
}

// maybeHealControllerCertsFromBackup restores controllercerts from
// controllercerts.bak when the primary is corrupt (does not decode) but the
// backup is good. Without this a later cert update would move the corrupt
// primary onto the good backup (WriteRenameWithBackup in
// MaybeSaveControllerCerts), leaving no valid controller certs to fall back to.
func maybeHealControllerCertsFromBackup() {
	if isControllerCertsDecodable("controllercerts") {
		return // primary intact (or only fails verification); leave it
	}
	if !isControllerCertsDecodable("controllercerts.bak") {
		return // no good backup to restore from
	}
	log.Warnf("Restoring corrupt controllercerts from controllercerts.bak")
	persist.CloneContentAndTimes(log, "controllercerts.bak", "controllercerts")
}

// parse and update controller certs
// Returns true if there was a change to the set of certs.
func parsePublishControllerCerts(ctx *zedagentContext, contents []byte) (changed bool, err error) {
	log.Functionf("Started parsing controller certs")
	cfgConfig := &zcert.ZControllerCert{}
	err = proto.Unmarshal(contents, cfgConfig)
	if err != nil {
		err = fmt.Errorf("parsePublishControllerCerts(): Unmarshal error %w", err)
		log.Error(err)
		return false, err
	}

	cfgCerts := cfgConfig.GetCerts()
	h := sha256.New()
	for _, cfgCert := range cfgCerts {
		computeConfigElementSha(h, cfgCert)
	}
	newHash := h.Sum(nil)
	if bytes.Equal(newHash, controllerCertHash) {
		return false, nil
	}
	log.Functionf("parsePublishControllerCerts: Applying updated config "+
		"Last Sha: % x, "+
		"New  Sha: % x, "+
		"Num of cfgCert: %d",
		controllerCertHash, newHash, len(cfgCerts))

	controllerCertHash = newHash

	// First look for deleted ones
	items := ctx.getconfigCtx.pubControllerCert.GetAll()
	for _, item := range items {
		config := item.(types.ControllerCert)
		configHash := config.CertHash
		found := false
		for _, cfgConfig := range cfgCerts {
			cfgConfigHash := cfgConfig.GetCertHash()
			if bytes.Equal(configHash, cfgConfigHash) {
				found = true
				break
			}
		}
		if found {
			continue
		}
		// Is the ControllerCert in use? Then keep it around in memory.
		if lookupCipherContextByCCH(ctx.getconfigCtx, configHash) != nil {
			log.Noticef("ControllerCert %s hash %s in use",
				config.Key(), string(configHash))
		} else {
			log.Noticef("ControllerCert %s hash %s delete",
				config.Key(), string(configHash))
			unpublishControllerCert(ctx.getconfigCtx, config.Key())
			changed = true
		}
	}

	for _, cfgConfig := range cfgCerts {
		certKey := hex.EncodeToString(cfgConfig.GetCertHash())
		cert := lookupControllerCert(ctx.getconfigCtx, certKey)
		if cert == nil {
			log.Functionf("parsePublishControllerCerts: not found %s", certKey)
			cert = &types.ControllerCert{
				HashAlgo: cfgConfig.GetHashAlgo(),
				Type:     cfgConfig.GetType(),
				Cert:     cfgConfig.GetCert(),
				CertHash: cfgConfig.GetCertHash(),
			}
			publishControllerCert(ctx.getconfigCtx, *cert)
			changed = true
		}
	}
	log.Functionf("parsing controller certs done")
	return changed, nil
}

// look up controller cert
func lookupControllerCert(ctx *getconfigContext,
	key string) *types.ControllerCert {
	log.Functionf("lookupControllerCert(%s)", key)
	pub := ctx.pubControllerCert
	item, err := pub.Get(key)
	if err != nil {
		log.Errorf("lookupControllerCert(%s) not found", key)
		return nil
	}
	status := item.(types.ControllerCert)
	log.Functionf("lookupControllerCert(%s) Done", key)
	return &status
}

// look up the first controller cert of the specified type
func lookupControllerCertByType(ctx *getconfigContext, certType zcert.ZCertType) *types.ControllerCert {
	pub := ctx.pubControllerCert
	items := pub.GetAll()
	for _, item := range items {
		cert := item.(types.ControllerCert)
		if cert.Type == certType {
			return &cert
		}
	}
	return nil
}

// Return the first zcert.ZCertType_CERT_TYPE_CONTROLLER_SIGNING
func lookupControllerSigningCert(ctx *getconfigContext) *types.ControllerCert {
	return lookupControllerCertByType(ctx,
		zcert.ZCertType_CERT_TYPE_CONTROLLER_SIGNING)
}

// Return the first zcert.ZCertType_CERT_TYPE_CONTROLLER_ECDH_EXCHANGE
func lookupControllerEncryptionCert(ctx *getconfigContext) *types.ControllerCert {
	return lookupControllerCertByType(ctx,
		zcert.ZCertType_CERT_TYPE_CONTROLLER_ECDH_EXCHANGE)
}

// pubsub functions
// for controller cert
func publishControllerCert(ctx *getconfigContext,
	config types.ControllerCert) {
	key := config.Key()
	log.Tracef("publishControllerCert %s", key)
	pub := ctx.pubControllerCert
	pub.Publish(key, config)
	log.Tracef("publishControllerCert %s Done", key)
}

func unpublishControllerCert(ctx *getconfigContext, key string) {
	log.Tracef("unpublishControllerCert %s", key)
	pub := ctx.pubControllerCert
	c, _ := pub.Get(key)
	if c == nil {
		log.Errorf("unpublishControllerCert(%s) not found", key)
		return
	}
	log.Tracef("unpublishControllerCert %s Done", key)
	pub.Unpublish(key)
}

func handleEdgeNodeCertCreate(ctxArg interface{}, key string,
	configArg interface{}) {
	handleEdgeNodeCertImpl(ctxArg, key, configArg)
}

func handleEdgeNodeCertModify(ctxArg interface{}, key string,
	configArg interface{}, oldConfigArg interface{}) {
	handleEdgeNodeCertImpl(ctxArg, key, configArg)
}

func handleEdgeNodeCertImpl(ctxArg interface{}, key string,
	configArg interface{}) {

	ctx := ctxArg.(*zedagentContext)
	status := configArg.(types.EdgeNodeCert)
	log.Functionf("handleEdgeNodeCertImpl for %s", status.Key())
	triggerEdgeNodeCertEvent(ctx)
}

func handleEdgeNodeCertDelete(ctxArg interface{}, key string,
	configArg interface{}) {

	ctx := ctxArg.(*zedagentContext)
	status := configArg.(types.EdgeNodeCert)
	log.Functionf("handleEdgeNodeCertDelete for %s", status.Key())
	triggerEdgeNodeCertEvent(ctx)
}

// Run a task certificate post task, on change trigger
func controllerCertsTask(ctx *zedagentContext, triggerCerts <-chan struct{}) {

	log.Functionln("starting controller certificate fetch task")
	success := getCertsFromController(ctx, "initial")
	retry := !success

	wdName := agentName + "ccerts"

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(25 * time.Second)
	ctx.ps.StillRunning(wdName, warningTime, errorTime)
	ctx.ps.RegisterFileWatchdog(wdName)

	// Run a timer for extra safety to handle controller certificates updates
	// If we failed with the initial we have a short timer, otherwise
	// the configurable one.
	const shortTime = 120 // Two minutes
	certInterval := ctx.globalConfig.GlobalValueInt(types.CertInterval)
	if retry {
		log.Noticef("Initial getCertsFromController failed; switching to short timer")
		certInterval = shortTime
	}
	interval := time.Duration(certInterval) * time.Second
	max := float64(interval)
	min := max * 0.3
	periodicTicker := flextimer.NewRangeTicker(time.Duration(min),
		time.Duration(max))
	ctx.getconfigCtx.certTickerHandle = periodicTicker

	for {
		select {
		case <-triggerCerts:
			start := time.Now()
			success = getCertsFromController(ctx, "triggered")
			ctx.ps.CheckMaxTimeTopic(wdName, "publishCerts", start,
				warningTime, errorTime)

		case <-periodicTicker.C:
			start := time.Now()
			success = getCertsFromController(ctx, "periodic")
			ctx.ps.CheckMaxTimeTopic(wdName, "publishCerts", start,
				warningTime, errorTime)

		case <-stillRunning.C:
		}
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		if retry && success {
			log.Noticef("getCertsFromController succeeded; switching to long timer %d seconds",
				ctx.globalConfig.GlobalValueInt(types.CertInterval))
			updateTaskTimer(ctx.globalConfig.GlobalValueInt(types.CertInterval),
				ctx.getconfigCtx.certTickerHandle)
			retry = false
		} else if !retry && !success {
			log.Noticef("getCertsFromController failed; switching to short timer")
			updateTaskTimer(shortTime,
				ctx.getconfigCtx.certTickerHandle)
			retry = true
		}
	}
}

// Returns an error if there are issues parsing or verifying
// the certByte (a server signing cert) OR if that certificate is older
// than the server signing certificate we've received/saved already.
// If the server signing cert has not yet been receive/saved, than this
// returns nil, indicating that certByte is acceptable.
func verifySigningCertNewest(ctx *zedagentContext, certByte []byte) error {
	block, _ := pem.Decode(certByte)
	if block == nil {
		err := fmt.Errorf("verifyCertNewest: pem.Decode() failed")
		return err
	}
	newCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		err = fmt.Errorf("verifyCertNewest: x509.ParseCertificate() failed: %w", err)
		return err
	}
	// If we already have processed an AuthContainer this would be loaded.
	// But if not we look at both /persist/checkpoint/controllercerts
	// and controllercerts.bak
	err = ctrlClient.LoadSavedServerSigningCert(false)
	if err != nil {
		log.Warnf("Failed to LoadSavedServerSigningCert - falling back: %s", err)
		err = ctrlClient.LoadSavedServerSigningCert(true)
	}
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Certificates were not loaded, accept
			return nil
		}
		err = fmt.Errorf("verifyCertNewest: LoadSavedServerSigningCert() failed: %w", err)
		return err
	}
	oldCert := ctrlClient.GetServerSigningCert()
	if newCert.NotBefore.Before(oldCert.NotBefore) {
		err = fmt.Errorf("verifyCertNewest: received old signing certificate, new.NotBefore '%v' < '%v' old.NotBefore",
			newCert.NotBefore, oldCert.NotBefore)
		return err
	}

	return nil
}

// Fetch and verify the controller certificates. Returns true if certificates have
// not changed or the update was successfully applied.
// False is returned if the function failed to fetch/verify/unmarshal certs.
func requestCertsByURL(ctx *zedagentContext, certURL string, desc string,
	requireSigningCertNewest, expectNoConn bool) bool {
	log.Functionf("getCertsFromController started for %s", desc)
	ctxWork, cancel := ctrlClient.GetContextForAllIntfFunctions()
	defer cancel()
	rv, err := ctrlClient.SendOnAllIntf(ctxWork, certURL, nil, controllerconn.RequestOptions{
		WithNetTracing: false,
		NetTraceFolder: "",
		BailOnHTTPErr:  false,
		Iteration:      0,
		SuppressLogs:   expectNoConn,
		DSCP:           ctx.mgmtDSCP(),
	})
	if err != nil {
		switch rv.Status {
		case types.SenderStatusUpgrade:
			log.Noticef("getCertsFromController: Controller upgrade in progress")
		case types.SenderStatusRefused:
			log.Noticef("getCertsFromController: Controller returned ECONNREFUSED")
		case types.SenderStatusCertInvalid:
			log.Warnf("getCertsFromController: Controller certificate invalid time")
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		case types.SenderStatusCertMiss:
			log.Noticef("getCertsFromController: Controller certificate miss")
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		default:
			if !expectNoConn {
				log.Errorf("getCertsFromController failed: %s", err)
			}
		}
		return false
	}

	switch rv.HTTPResp.StatusCode {
	case http.StatusOK:
		log.Functionf("getCertsFromController: status %d", rv.Status)
	default:
		log.Errorf("getCertsFromController: failed, statuscode %d %s",
			rv.HTTPResp.StatusCode, http.StatusText(rv.HTTPResp.StatusCode))
		switch rv.Status {
		case types.SenderStatusCertMiss, types.SenderStatusCertInvalid:
			// trigger to acquire new controller certs from cloud
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		}
		return false
	}

	if err := controllerconn.ValidateProtoContentType(rv.HTTPResp); err != nil {
		log.Error("getCertsFromController: resp header error")
		return false
	}
	if len(rv.RespContents) > 0 {
		err = ctrlClient.RemoveAndVerifyAuthContainer(&rv, true)
		if err != nil {
			log.Errorf("RemoveAndVerifyAuthContainer failed: %s", err)
			return false
		}
	}

	// validate the certificate message payload and certificate chains
	// down to the signing and ECDH leaves
	signingCertBytes, ret := ctrlClient.VerifyProtoSigningCertChain(rv.RespContents)
	if ret != nil {
		log.Errorf("getCertsFromController: verify err %v", ret)
		switch rv.Status {
		case types.SenderStatusCertMiss, types.SenderStatusCertInvalid:
			// trigger to acquire new controller certs from cloud
			log.Noticef("%s trigger", rv.Status.String())
			triggerControllerCertEvent(ctx)
		}
		return false
	}

	// verify if signing certificate is the newest
	if requireSigningCertNewest {
		err := verifySigningCertNewest(ctx, signingCertBytes)
		if err != nil {
			log.Error(err)
			return false
		}
	}

	// Parse and publish the controller certificates
	changed, err := parsePublishControllerCerts(ctx, rv.RespContents)
	if err != nil {
		// Note that err is already logged.
		return false
	}
	if !changed {
		return true
	}

	// Update the checkpoint - note that since we've verified semantic
	// difference in parsePublishControllerCerts this will not be triggered
	// due to mere order differences in the protobuf contents
	persist.MaybeSaveControllerCerts(log, rv.RespContents)

	// Save the chain in the client structure
	ctrlClient.StoreCertChainBytes(rv.RespContents)

	if err = ctrlClient.StoreServerSigningCert(signingCertBytes); err != nil {
		errStr := fmt.Sprintf("%v", err)
		log.Error("getCertsFromController: " + errStr)
		return false
	}

	log.Noticef("getCertsFromController: success for %s", desc)
	return true
}

// Fetch and verify the controller certificates. Returns true if certificates
// have not changed or the update was successfully applied. False is returned
// if the function failed to fetch/verify/unmarshal certs.
//
// If main controller is unavailable (@false is returned), the next set of
// attempts is to fallback to retrieve certs from the LOC.
func getCertsFromController(ctx *zedagentContext, desc string) bool {
	url := controllerconn.URLPathString(serverNameAndPort,
		nilUUID, "certs")

	// Controller is in the power to push us outdated certs.
	// Do not question the power of the controller, this is
	// insubordition.
	requireSigningCertNewest := false

	expectNoConn := ctx.airgapMode
	rv := requestCertsByURL(ctx, url, desc, requireSigningCertNewest, expectNoConn)
	if !rv && !expectNoConn {
		log.Warningf("getCertsFromController: fetching certs from controller failed")
	}
	if !rv && ctx.getconfigCtx.locConfig != nil && ctx.getconfigCtx.locConfig.LocURL != "" {
		locURL := ctx.getconfigCtx.locConfig.LocURL
		url = controllerconn.URLPathString(locURL,
			nilUUID, "certs")

		// Don't let LOC push us outdated certs
		requireSigningCertNewest := true

		// Request certs from LOC if previous request has failed and LOC
		// configuration exists and is valid
		expectNoConn = false
		rv = requestCertsByURL(ctx, url, desc, requireSigningCertNewest, expectNoConn)
		log.Warningf("getCertsFromController: certs were requested from the LOC with the result '%v'",
			rv)
	}

	return rv
}

// edge node certificate post task, on change trigger
func edgeNodeCertsTask(ctx *zedagentContext, triggerEdgeNodeCerts chan struct{}) {
	log.Functionln("starting edge node certificates publish task")

	publishEdgeNodeCertsToController(ctx)

	wdName := agentName + "ecerts"

	stillRunning := time.NewTicker(25 * time.Second)
	ctx.ps.StillRunning(wdName, warningTime, errorTime)
	ctx.ps.RegisterFileWatchdog(wdName)

	for {
		select {
		case <-triggerEdgeNodeCerts:
			start := time.Now()
			publishEdgeNodeCertsToController(ctx)
			ctx.ps.CheckMaxTimeTopic(wdName,
				"publishEdgeNodeCertsToController", start,
				warningTime, errorTime)

		case <-stillRunning.C:
		}
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
	}
}

// prepare the edge node certs list proto message
// Note that this can be rejected by the controller if a cert has changed
// (which can happen if /persist, hence /persist/certs, have been destroyed
// and recreated). In that case we set edgeNodeCertsRefused which will make
// nodeagent put this device in maintenance mode.
func publishEdgeNodeCertsToController(ctx *zedagentContext) {
	var attestReq = &attest.ZAttestReq{}

	attestReq = new(attest.ZAttestReq)
	startPubTime := time.Now()
	attestReq.ReqType = attest.ZAttestReqType_ATTEST_REQ_CERT
	// no quotes

	sub := ctx.subEdgeNodeCert
	items := sub.GetAll()
	if len(items) == 0 {
		//Nothing to be sent
		return
	}

	ecdhCertExists := false

	for _, item := range items {
		config := item.(types.EdgeNodeCert)
		certMsg := zcert.ZCert{
			HashAlgo: convertLocalToApiHashAlgo(config.HashAlgo),
			Type:     convertLocalToApiCertType(config.CertType),
			Cert:     config.Cert,
			CertHash: config.CertID,
		}
		for _, metaData := range config.MetaDataItems {
			certMetaData := new(zcert.ZCertMetaData)
			certMetaData.Type = convertLocalToAPICertMetaDataType(metaData.Type)
			certMetaData.MetaData = metaData.Data
			certMsg.MetaDataItems = append(certMsg.MetaDataItems, certMetaData)
		}
		attestReq.Certs = append(attestReq.Certs, &certMsg)
		if certMsg.Type == zcert.ZCertType_CERT_TYPE_DEVICE_ECDH_EXCHANGE {
			ecdhCertExists = true
		}
	}

	if !ecdhCertExists {
		//we expect it to be published first
		log.Warn("publishEdgeNodeCertsToController: no ecdh")
	}

	log.Tracef("publishEdgeNodeCertsToController, sending %s", attestReq)
	sendAttestReqProtobuf(ctx, attestReq, ctx.cipherCtx.iteration)
	log.Tracef("publishEdgeNodeCertsToController: after send, total elapse sec %v",
		time.Since(startPubTime).Seconds())
	ctx.cipherCtx.iteration++
	// The getDeferredSentHandlerFunction will set ctx.publishedEdgeNodeCerts
	// when the message has been sent.
}

// Try all (first free, then rest) until it gets through.
// Each iteration we try a different port for load spreading.
// For each port we try all its local IP addresses until we get a success.
func sendAttestReqProtobuf(
	ctx *zedagentContext, attestReq *attest.ZAttestReq, iteration int) {
	data, err := proto.Marshal(attestReq)
	if err != nil {
		log.Fatal("SendInfoProtobufStr proto marshaling error: ", err)
	}

	deferKey := "attest:" + devUUID.String()

	attestURL := controllerconn.URLPathString(serverNameAndPort,
		devUUID, "attest")
	buf := bytes.NewBuffer(data)
	if buf == nil {
		log.Fatal("malloc error")
	}

	// We queue the message and then get the highest priority message to send.
	// If there are no failures and defers we'll send this message,
	// but if there is a queue we'll retry sending the highest priority message.
	// An attest message that fails, e.g. on a certificate mismatch, is not worth
	// keeping queued: the sentHandler callback re-triggers the request instead.
	ctx.deferredEventQueue.SetDeferred(deferKey, buf, attestURL,
		attestReq.ReqType, controllerconn.DeferredItemOpts{
			BailOnHTTPErr:    false,
			WithNetTracing:   false,
			DiscardOnFailure: true,
			DSCP:             ctx.mgmtDSCP(),
		})
}

// initialize cipher pubsub trigger handlers and channels
func cipherModuleInitialize(ctx *zedagentContext) {

	// create the trigger channels
	ctx.cipherCtx.triggerEdgeNodeCerts = make(chan struct{}, 1)
	ctx.cipherCtx.triggerControllerCerts = make(chan struct{}, 1)
}

// start the task threads
func cipherModuleStart(ctx *zedagentContext) {
	// start the edge node certificate push task
	log.Functionf("Creating %s at %s", "edgeNodeCertsTask", agentlog.GetMyStack())
	go edgeNodeCertsTask(ctx, ctx.cipherCtx.triggerEdgeNodeCerts)

	// start the controller certificate fetch task
	log.Functionf("Creating %s at %s", "controllerCertsTask", agentlog.GetMyStack())
	go controllerCertsTask(ctx, ctx.cipherCtx.triggerControllerCerts)
}

// Controller certificate, check whether there is a Sha mismatch
// to trigger the post request
func handleControllerCertsSha(ctx *zedagentContext,
	config *zconfig.EdgeDevConfig) {

	certHash := config.GetControllercertConfighash()
	if certHash != ctx.cipherCtx.cfgControllerCertHash {
		log.Noticef("handleControllerCertsSha trigger due to controller %v vs current %v",
			certHash, ctx.cipherCtx.cfgControllerCertHash)
		ctx.cipherCtx.cfgControllerCertHash = certHash
		triggerControllerCertEvent(ctx)
	}
}

// controller certificate pull trigger function
func triggerControllerCertEvent(ctxPtr *zedagentContext) {

	log.Noticef("Trigger for Controller Certs")
	select {
	case ctxPtr.cipherCtx.triggerControllerCerts <- struct{}{}:
		// Do nothing more
	default:
		log.Warnf("triggerControllerCertEvent(): already triggered, still not processed")
	}
}

// edge node certificate post trigger function
func triggerEdgeNodeCertEvent(ctxPtr *zedagentContext) {

	log.Function("Trigger Edge Node Certs publish")
	select {
	case ctxPtr.cipherCtx.triggerEdgeNodeCerts <- struct{}{}:
		// Do nothing more
	default:
		log.Warnf("triggerEdgeNodeCertEvent(): already triggered, still not processed")
	}
}

func triggerEdgeNodeCertDelayedEvent(ctxPtr *zedagentContext, d time.Duration) {
	go func() {
		time.Sleep(d)
		triggerEdgeNodeCertEvent(ctxPtr)
	}()
}

func convertLocalToApiHashAlgo(algo types.CertHashType) evecommon.HashAlgorithm {
	switch algo {
	case types.CertHashTypeSha256First16:
		return evecommon.HashAlgorithm_HASH_ALGORITHM_SHA256_16BYTES
	default:
		errStr := fmt.Sprintf("convertLocalToApiHashAlgo(): unknown hash algorithm: %v", algo)
		log.Fatal(errStr)
		return evecommon.HashAlgorithm_HASH_ALGORITHM_INVALID
	}
}

func convertLocalToApiCertType(certType types.CertType) zcert.ZCertType {
	switch certType {
	case types.CertTypeOnboarding:
		return zcert.ZCertType_CERT_TYPE_DEVICE_ONBOARDING
	case types.CertTypeRestrictSigning:
		return zcert.ZCertType_CERT_TYPE_DEVICE_RESTRICTED_SIGNING
	case types.CertTypeEk:
		return zcert.ZCertType_CERT_TYPE_DEVICE_ENDORSEMENT_RSA
	case types.CertTypeEcdhXchange:
		return zcert.ZCertType_CERT_TYPE_DEVICE_ECDH_EXCHANGE
	default:
		errStr := fmt.Sprintf("convertLocalToApiCertType(): unknown certificate type: %v", certType)
		log.Fatal(errStr)
		return zcert.ZCertType_CERT_TYPE_CONTROLLER_NONE
	}
}

func convertLocalToAPICertMetaDataType(metaDataType types.CertMetaDataType) zcert.ZCertMetaDataType {
	switch metaDataType {
	case types.CertMetaDataTypeTpm2Public:
		return zcert.ZCertMetaDataType_Z_CERT_META_DATA_TYPE_TPM2_PUBLIC
	default:
		log.Errorf("convertLocalToAPICertMetaDataType: unknown type %v", metaDataType)
		return zcert.ZCertMetaDataType_Z_CERT_META_DATA_TYPE_INVALID
	}
}
