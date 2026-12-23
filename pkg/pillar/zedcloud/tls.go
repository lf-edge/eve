// Copyright (c) 2017-2022 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Common code to communicate to zedcloud

package zedcloud

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	etpm "github.com/lf-edge/eve/pkg/pillar/evetpm"
	"github.com/lf-edge/eve/pkg/pillar/types"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"golang.org/x/crypto/ocsp"
)

// GetClientCert prepares tls.Certificate to connect to the cloud Controller
func GetClientCert() (tls.Certificate, error) {
	if !etpm.IsTpmEnabled() {
		//Not a TPM capable device, return openssl certificate
		return tls.LoadX509KeyPair(types.DeviceCertName, types.DeviceKeyName)
	}

	// TPM capable device, return TPM bcased certificate
	deviceCertBytes, err := os.ReadFile(types.DeviceCertName)
	if err != nil {
		return tls.Certificate{}, err
	}
	deviceCertDERBytes, _ := pem.Decode(deviceCertBytes)
	deviceTLSCert := tls.Certificate{}
	deviceTLSCert.Certificate = append(deviceTLSCert.Certificate,
		deviceCertDERBytes.Bytes)

	tpmPrivKey := etpm.TpmPrivateKey{}
	tpmPrivKey.PublicKey = tpmPrivKey.Public()

	deviceTLSCert.PrivateKey = tpmPrivKey
	return deviceTLSCert, nil
}

// UpdateTLSConfig sets the TlsConfig based on current root CA certificates
// If a clientCert is specified it overrides the device*Name files.
func UpdateTLSConfig(zedcloudCtx *ZedCloudContext, clientCert *tls.Certificate) error {
	tlsConfig, err := GetTlsConfig(zedcloudCtx.DeviceNetworkStatus, clientCert, zedcloudCtx)
	if err != nil {
		return err
	}
	zedcloudCtx.TlsConfig = tlsConfig
	return nil
}

// loadRootCAs builds a fresh pool so removed proxy certificates are no longer trusted.
// V1 trusts only the controller root. V2 also trusts system and proxy roots.
func loadRootCAs(dns *types.DeviceNetworkStatus, ctx *ZedCloudContext) (*x509.CertPool, error) {
	var caCertPool *x509.CertPool
	if ctx != nil && ctx.V2API {
		var err error
		caCertPool, err = x509.SystemCertPool()
		if err != nil {
			ctx.log.Warnf("SystemCertPool failed (%v), using configured roots only", err)
			caCertPool = x509.NewCertPool()
		}

		// Append any proxy certs from any interface/port to caCertPool
		for _, port := range dns.Ports {
			for _, pem := range port.ProxyConfig.ProxyCertPEM {
				if !caCertPool.AppendCertsFromPEM(pem) {
					pemStr := string(pem)
					// Keep the error message length reasonable.
					const maxPrintedLen = 128
					if len(pemStr) > maxPrintedLen {
						pemStr = pemStr[:maxPrintedLen/2] + "..." +
							pemStr[len(pemStr)-(maxPrintedLen/2):]
					}
					return nil, fmt.Errorf("failed to append ProxyCertPEM %s for %s",
						pemStr, port.IfName)
				}
			}
		}
	} else {
		caCertPool = x509.NewCertPool()
	}

	// The controller root is also trusted for object signing.
	controllerRoot, err := os.ReadFile(types.RootCertFileName)
	if err != nil {
		return nil, err
	}
	if !caCertPool.AppendCertsFromPEM(controllerRoot) {
		return nil, fmt.Errorf("failed to append certs from %s", types.RootCertFileName)
	}
	return caCertPool, nil
}

// GetTlsConfig creates and returns a TlsConfig based on current root CA certificates
// If a clientCert is specified it overrides the device*Name files.
// XXX why would ctx be nil??
func GetTlsConfig(dns *types.DeviceNetworkStatus, clientCert *tls.Certificate, ctx *ZedCloudContext) (*tls.Config, error) {
	if clientCert == nil {
		deviceTLSCert, err := GetClientCert()
		if err != nil {
			return nil, err
		}
		clientCert = &deviceTLSCert
	}

	caCertPool, err := loadRootCAs(dns, ctx)
	if err != nil {
		return nil, err
	}
	if ctx != nil && ctx.V2API {
		ctx.PrevCertPEM = cacheProxyCerts(dns)
	}

	// Note that we do not set ServerName here (used to verify the hostname on the returned
	// certificates and as the SNI value of the ClientHello TLS message).
	// Instead, we let the higher-level packages like net/http [1] and gorilla/websocket [2]
	// to set it automatically from the destination URL.
	// Setting this manually actually breaks certificate verification when (non-transparent)
	// network proxy listening on HTTPS is being used between the device and the destination.
	// In that case, the first TLS handshake is being done with the proxy and it is expected
	// that proxy presents its own certificate, with CN set to its hostname.
	// With ServerName set to destination hostname already for this first TLS handshake,
	// proxy cert verification would fail with:
	//   proxyconnect tcp: x509: certificate is valid for <proxy-hostname>, not <destination-hostname>
	// Higher-level packages first set ServerName to the proxy hostname, then for the subsequent
	// TLS handshake they use the destination hostname.
	//
	// [1]: https://github.com/golang/go/blob/release-branch.go1.16/src/net/http/transport.go#L1511-L1513
	// [2]: https://github.com/gorilla/websocket/blob/v1.5.0/client.go#L340-L342
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{*clientCert},
		RootCAs:      caCertPool,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		// TLS 1.2 because we can
		MinVersion: tls.VersionTLS12,
		// Session Resumption, zero means using the default, which is 64
		ClientSessionCache: tls.NewLRUClientSessionCache(0),
	}
	tlsConfig.BuildNameToCertificate()
	return tlsConfig, nil
}

func cacheProxyCerts(dns *types.DeviceNetworkStatus) [][]byte {
	var certPEM [][]byte
	// find all unique certs and save them
	for _, port := range dns.Ports {
		for _, pem := range port.ProxyCertPEM {
			if !containsCert(certPEM, pem) {
				certPEM = append(certPEM, pem)
			}
		}
	}
	return certPEM
}

func containsCert(certPEM [][]byte, pem []byte) bool {
	for _, prevPEM := range certPEM {
		if bytes.Equal(prevPEM, pem) {
			return true
		}
	}
	return false
}

// check to see if all the dns new proxy certs we already have
func checkProxyCertsChanged(ctx *ZedCloudContext, dns *types.DeviceNetworkStatus) bool {
	newCerts := cacheProxyCerts(dns)
	if len(newCerts) != len(ctx.PrevCertPEM) {
		return false
	}

	for _, pem := range newCerts {
		foundIt := false
		for _, pem2 := range ctx.PrevCertPEM {
			if bytes.Equal(pem, pem2) {
				foundIt = true
				break
			}
		}
		if !foundIt {
			return false // new one not in prev
		}
	}

	return true // both has same pems or both empty, no change
}

// UpdateTLSProxyCerts - Update when DeviceNetworkStatus changes
func UpdateTLSProxyCerts(ctx *ZedCloudContext) bool {
	log := ctx.log
	tlsCfg := ctx.TlsConfig
	devNS := ctx.DeviceNetworkStatus
	if tlsCfg == nil || devNS == nil {
		log.Errorln("UpdateTLSProxyCerts: tlsconfig or dev NS missing")
		return false
	}

	if !ctx.V2API || checkProxyCertsChanged(ctx, devNS) {
		return false
	}

	caCertPool, err := loadRootCAs(devNS, ctx)
	if err != nil {
		log.Errorf("UpdateTLSProxyCerts: %v", err)
		return false
	}

	// May updating the /etc/ssl/certs for proxy certs in /usr/local/share/ca-certificates directory
	updateEtcSSLforProxyCerts(ctx, devNS)

	log.Functionf("UpdateTLSProxyCerts: root CA updated")
	ctx.TlsConfig.RootCAs = caCertPool
	// save the new proxy Certs, or null it out
	ctx.PrevCertPEM = cacheProxyCerts(devNS)
	return true
}

func stapledCheck(log *base.LogObject, connState *tls.ConnectionState) (bool, error) {
	if connState.OCSPResponse == nil {
		return false, errors.New("no OCSP response")
	}
	if connState.VerifiedChains == nil {
		return false, errors.New("stapledCheck: No VerifiedChains")

	}
	if len(connState.VerifiedChains[0]) == 0 {
		return false, errors.New("stapledCheck: No VerifiedChains 2")

	}

	issuer := connState.VerifiedChains[0][1]
	resp, err := ocsp.ParseResponse(connState.OCSPResponse, issuer)
	if err != nil {
		return false,
			fmt.Errorf("stapledCheck: error parsing response: %s ",
				err)

	}
	now := time.Now()
	age := now.Unix() - resp.ProducedAt.Unix()
	remain := resp.NextUpdate.Unix() - now.Unix()
	log.Tracef("OCSP age %d, remain %d\n", age, remain)
	if remain < 0 {
		return false, errors.New("OCSP expired.")
	}
	switch resp.Status {
	case ocsp.Good:
		log.Traceln("Certificate Status Good.")
		return true, nil
	case ocsp.Unknown:
		return false, errors.New("Certificate Status Unknown")
	case ocsp.Revoked:
		return false, errors.New("Certificate Status Revoked")
	default:
		return false, fmt.Errorf("Unknown OCSP status %d", resp.Status)
	}
}

func updateEtcSSLforProxyCerts(ctx *ZedCloudContext, dns *types.DeviceNetworkStatus) {
	log := ctx.log
	// Only zedagent is to update the host ca-certificates
	if !ctx.V2API || ctx.AgentName != "zedagent" {
		log.Functionf("updateEtcSSLforProxyCerts: skip agent %s", ctx.AgentName)
		return
	}

	proxyCertPrefix := "/proxy-cert-"
	proxyCertDirFile := types.ShareCertDirname + proxyCertPrefix
	err := filepath.Walk(types.ShareCertDirname, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			log.Error(err)
		}
		if path != types.ShareCertDirname && info.IsDir() {
			return filepath.SkipDir
		}
		if strings.HasPrefix(path, proxyCertDirFile) {
			log.Functionf("updateEtcSSLforProxyCerts: remove file %s", path)
			os.Remove(path)
		}
		return err
	})
	if err != nil {
		log.Errorf("updateEtcSSLforProxyCerts: reomove proxy certs (%s)", err)
	}

	newCerts := cacheProxyCerts(dns)
	for i, pem := range newCerts {
		proxyFilename := proxyCertDirFile + strconv.Itoa(i) + ".pem"
		err = fileutils.WriteRename(proxyFilename, pem)
		if err != nil {
			log.Errorf("updateEtcSSLforProxyCerts: file %s save err %v", proxyFilename, err)
		}
		log.Functionf("updateEtcSSLforProxyCerts: file saved to %s", proxyFilename)
	}

	cmdName := "/usr/sbin/update-ca-certificates"
	log.Functionf("updateEtcSSLforProxyCerts: Calling command %s", cmdName)
	out, err := base.Exec(log, cmdName).CombinedOutput()
	if err != nil {
		log.Errorf("updateEtcSSLforProxyCerts: update-ca-certificates, certs num %d, (%s)", len(newCerts), err)
	} else {
		log.Functionf("updateEtcSSLforProxyCerts: update-ca-certificates %s, certs num %d", out, len(newCerts))
	}
}

// InitializeCertDir ensures the persistent certificate directory exists.
func InitializeCertDir(log *base.LogObject) error {
	if _, err := os.Stat(types.CertificateDirname); err != nil {
		log.Tracef("Create %s", types.CertificateDirname)
		if err := os.MkdirAll(types.CertificateDirname, 0700); err != nil {
			return err
		}
	}
	return nil
}
