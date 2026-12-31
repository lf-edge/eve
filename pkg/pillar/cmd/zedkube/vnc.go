// Copyright (c) 2024 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/netutils"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"kubevirt.io/client-go/kubecli"
)

// vncFileLock keeps releaseAppVNC from running between runAppVNC's check that
// the app still wants its console and the write of the VNC file.
var vncFileLock sync.Mutex

// runAppVNC - run vnc for EVE 'k' VMI remote console
func (z *zedkube) runAppVNC(config *types.AppInstanceConfig) {
	log.Noticef("runAppVNC: starting for app %s, RemoteConsole=%v",
		config.DisplayName, config.RemoteConsole)

	vmconfig := config.FixedResources

	vncPort := vmconfig.VncDisplay + 5900

	appUUID := config.UUIDandVersion.UUID.String()
	if config.RemoteConsole {
		var vmiName string
		for i := 5; i >= 0; i-- {
			var err error
			vmiName, err = z.getVMIdomainName(config)
			if err != nil {
				log.Noticef("runAppVNC: get vmi domainname error %v, retries left %d", err, i)
				time.Sleep(3 * time.Second)
				continue
			}
			break
		}
		if vmiName == "" {
			log.Errorf("runAppVNC: can not find vmiName for app %s", config.DisplayName)
			return
		}
		log.Noticef("runAppVNC: found vmiName %s for app %s", vmiName, config.DisplayName)

		// The app may have been deleted or its console turned off during the
		// lookup.
		vncFileLock.Lock()
		defer vncFileLock.Unlock()
		if !z.wantsRemoteConsole(appUUID) {
			log.Noticef("runAppVNC: app %s no longer wants its remote console", config.DisplayName)
			return
		}

		// Block only on an active session; reclaim the file otherwise.
		if !canClaimVNCFile(appUUID) {
			return
		}

		// Ensure the VNC directory exists
		if err := os.MkdirAll(types.VmiVNCDir, 0755); err != nil {
			log.Errorf("runAppVNC: Error creating VNC directory %s: %v", types.VmiVNCDir, err)
			return
		}

		// Write JSON format config file
		vncConfig := types.VmiVNCConfig{
			VMIName: vmiName,
			VNCPort: uint32(vncPort),
			AppUUID: appUUID,
			// CallerPID is not set for remote-console VNC (only edgeview sets it)
		}

		content, err := json.Marshal(vncConfig)
		if err != nil {
			log.Errorf("runAppVNC: Error marshaling VNC config: %v", err)
			return
		}

		err = os.WriteFile(types.VmiVNCFileName, content, 0644)
		if err != nil {
			log.Errorf("runAppVNC: Error creating file %s: %v", types.VmiVNCFileName, err)
			return
		}
		log.Noticef("runAppVNC: vmiName %s, port %d, vmiVNC file %s created",
			vmiName, vncPort, types.VmiVNCFileName)
		// Race detection: re-read to check whether an edgeview VNC request
		// overwrote our file in the window between canClaimVNCFile and WriteFile.
		if rb, rerr := os.ReadFile(types.VmiVNCFileName); rerr == nil {
			var rbCfg types.VmiVNCConfig
			if json.Unmarshal(rb, &rbCfg) == nil && rbCfg.CallerPID != 0 {
				log.Errorf("runAppVNC: race detected — vmiVNC.run overwritten by concurrent edgeview VNC (CallerPID=%d); sessions may interfere",
					rbCfg.CallerPID)
			}
		}
	} else {
		releaseAppVNC(appUUID)
	}
	log.Noticef("runAppVNC: done for app %s", config.DisplayName)
}

// wantsRemoteConsole reports whether the app still exists with its remote
// console turned on.
func (z *zedkube) wantsRemoteConsole(appUUID string) bool {
	item, err := z.subAppInstanceConfig.Get(appUUID)
	return err == nil && item.(types.AppInstanceConfig).RemoteConsole
}

// releaseAppVNC ends the remote console of appUUID by removing the VNC file,
// if the file holds that console. Another app's remote console or an
// edgeview session stays.
func releaseAppVNC(appUUID string) {
	vncFileLock.Lock()
	defer vncFileLock.Unlock()
	data, err := os.ReadFile(types.VmiVNCFileName)
	if err != nil {
		return
	}
	var existing types.VmiVNCConfig
	if err := json.Unmarshal(data, &existing); err != nil ||
		existing.CallerPID != 0 || existing.AppUUID != appUUID {
		return
	}
	log.Noticef("releaseAppVNC: removing VNC file %s of app %s", types.VmiVNCFileName, appUUID)
	if err := os.Remove(types.VmiVNCFileName); err != nil && !os.IsNotExist(err) {
		log.Errorf("releaseAppVNC: %v", err)
	}
}

// canClaimVNCFile returns true if the current vmiVNC.run (if any) is safe to
// overwrite for remote-console of appUUID. It blocks only on a session that is
// currently live: an active edgeview instance, or a different app's
// remote-console whose virtctl proxy is still listening. A stale file from a
// dead edgeview or an earlier zedkube incarnation is removed so the caller can
// proceed.
func canClaimVNCFile(appUUID string) bool {
	data, err := os.ReadFile(types.VmiVNCFileName)
	if err != nil {
		return true // absent or unreadable via Stat path upstream
	}
	var existing types.VmiVNCConfig
	if err := json.Unmarshal(data, &existing); err != nil || existing.VNCPort == 0 {
		log.Noticef("canClaimVNCFile: unreadable VNC file, removing")
		os.Remove(types.VmiVNCFileName)
		return true
	}
	if existing.CallerPID > 0 {
		if existing.OwnerAlive() {
			if isPortListening(existing.VNCPort) {
				log.Errorf("canClaimVNCFile: active edgeview VNC session (pid %d), cannot start remote-console",
					existing.CallerPID)
				return false
			}
			// edgeview PID is alive but the virtctl port is gone — proxy
			// crashed. Treat the file as stale so this request can proceed.
			log.Noticef("canClaimVNCFile: edgeview pid %d alive but VNC port %d not listening, removing stale file",
				existing.CallerPID, existing.VNCPort)
			os.Remove(types.VmiVNCFileName)
			return true
		}
		log.Noticef("canClaimVNCFile: removing stale edgeview VNC file (pid %d dead or reused)",
			existing.CallerPID)
		os.Remove(types.VmiVNCFileName)
		return true
	}
	// CallerPID unset: zedkube-owned remote-console file.
	if existing.AppUUID == appUUID {
		log.Noticef("canClaimVNCFile: reclaiming own VNC file for app %s", appUUID)
		os.Remove(types.VmiVNCFileName)
		return true
	}
	if isPortListening(existing.VNCPort) {
		log.Errorf("canClaimVNCFile: remote-console already active for app %s, cannot start for %s",
			existing.AppUUID, appUUID)
		return false
	}
	log.Noticef("canClaimVNCFile: removing stale remote-console VNC file for app %s",
		existing.AppUUID)
	os.Remove(types.VmiVNCFileName)
	return true
}

// isPortListening reports whether something is bound and listening on port on
// localhost. Delegates to netutils.IsLocalPortListening which reads
// /proc/net/tcp[6] directly — no Dial, so a live virtctl VNC proxy is not
// disturbed.
func isPortListening(port uint32) bool {
	return netutils.IsLocalPortListening(port)
}

// getKubeConfig is a variable so that tests can point it at a fake API.
var getKubeConfig = kubeapi.GetKubeConfig

func (z *zedkube) getVMIdomainName(config *types.AppInstanceConfig) (string, error) {
	kubeConfig, err := getKubeConfig()
	if err != nil {
		log.Errorf("getVMIs: config is nil")
		return "", fmt.Errorf("getVMIs: config get failed error %v", err)
	}
	virtClient, err := kubecli.GetKubevirtClientFromRESTConfig(kubeConfig)
	if err != nil {
		log.Errorf("getVMIs: get virtclient error %v", err)
		return "", err
	}

	vmiName := base.GetAppKubeNameWithPurge(config.DisplayName, config.UUIDandVersion.UUID, config.PurgeCmd.Counter+config.LocalPurgeCmd.Counter)
	var domainName string
	vmis, err := virtClient.VirtualMachineInstance(kubeapi.EVEKubeNameSpace).List(context.Background(), metav1.ListOptions{})
	if err != nil {
		log.Errorf("getVMIs: get VMI list error %v", err)
		return "", err
	}

	for _, vmi := range vmis.Items {
		if !strings.Contains(vmi.ObjectMeta.Name, vmiName) {
			continue
		}
		domainName = vmi.ObjectMeta.Name
		break
	}

	return domainName, nil
}
