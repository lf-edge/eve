// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
	virtv1 "kubevirt.io/api/core/v1"
)

// vncTestApp is an app whose remote console the tests turn off or delete.
func vncTestApp(t *testing.T) types.AppInstanceConfig {
	t.Helper()
	return types.AppInstanceConfig{
		UUIDandVersion: types.UUIDandVersion{UUID: testUUID(t)},
		DisplayName:    "vnc-app",
		FixedResources: types.VmConfig{VncDisplay: 1},
	}
}

// otherVNCSessions are the sessions the VNC file can hold besides app's own
// remote console.
func otherVNCSessions(t *testing.T, app types.AppInstanceConfig) map[string]types.VmiVNCConfig {
	t.Helper()
	return map[string]types.VmiVNCConfig{
		"another app's remote console": {
			VMIName: "other-app-x7k2p", VNCPort: 5902, AppUUID: testUUID(t).String(),
		},
		"an edgeview VNC session to the app": {
			VMIName: "vnc-app-x7k2p", VNCPort: 5901,
			AppUUID: app.UUIDandVersion.UUID.String(), CallerPID: 4242,
		},
	}
}

// setVNCFile writes cfg as the VNC file and removes the file after the test.
func setVNCFile(t *testing.T, cfg types.VmiVNCConfig) {
	t.Helper()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal VNC config: %v", err)
	}
	if err := os.MkdirAll(types.VmiVNCDir, 0755); err != nil {
		t.Fatalf("create VNC directory: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(types.VmiVNCFileName) })
	if err := os.WriteFile(types.VmiVNCFileName, data, 0644); err != nil {
		t.Fatalf("write VNC file: %v", err)
	}
}

func vncFileExists(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(types.VmiVNCFileName)
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("stat VNC file: %v", err)
	}
	return err == nil
}

// fakeVMIAPI serves a list of the named VMIs in place of the kubevirt API and
// points getKubeConfig at it for the length of the test.
func fakeVMIAPI(t *testing.T, vmiNames ...string) {
	t.Helper()
	list := virtv1.VirtualMachineInstanceList{
		TypeMeta: metav1.TypeMeta{Kind: "VirtualMachineInstanceList", APIVersion: "kubevirt.io/v1"},
	}
	for _, name := range vmiNames {
		list.Items = append(list.Items, virtv1.VirtualMachineInstance{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: kubeapi.EVEKubeNameSpace},
		})
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	}))
	t.Cleanup(srv.Close)
	saved := getKubeConfig
	t.Cleanup(func() { getKubeConfig = saved })
	getKubeConfig = func() (*rest.Config, error) {
		return &rest.Config{Host: srv.URL}, nil
	}
}

func newVNCDeleteTestCtx(t *testing.T) *zedkube {
	t.Helper()
	ps := pubsub.New(&pubsub.EmptyDriver{}, logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.ENClusterAppStatus{},
	})
	if err != nil {
		t.Fatalf("NewPublication: %v", err)
	}
	return &zedkube{pubENClusterAppStatus: pub}
}

// TestRemoteConsoleOffWithVMIGone: turning a remote console off ends it even
// when the app's VMI is already gone, for example because the app is being
// deleted.
func TestRemoteConsoleOffWithVMIGone(t *testing.T) {
	app := vncTestApp(t)
	setVNCFile(t, types.VmiVNCConfig{
		VMIName: "vnc-app-x7k2p", VNCPort: 5901, AppUUID: app.UUIDandVersion.UUID.String(),
	})
	fakeVMIAPI(t)
	z := &zedkube{}

	z.runAppVNC(&app)

	if vncFileExists(t) {
		t.Error("turning the remote console off left its VNC file behind")
	}
}

func TestRemoteConsoleOffLeavesOtherSessions(t *testing.T) {
	app := vncTestApp(t)
	// The app's VMI exists, so only the session's owner can keep the file.
	vmiName := base.GetAppKubeNameWithPurge(app.DisplayName, app.UUIDandVersion.UUID, 0) + "-x7k2p"
	for name, session := range otherVNCSessions(t, app) {
		t.Run(name, func(t *testing.T) {
			setVNCFile(t, session)
			fakeVMIAPI(t, vmiName)
			z := &zedkube{}

			z.runAppVNC(&app)

			if !vncFileExists(t) {
				t.Errorf("turning the app's remote console off ended %s", name)
			}
		})
	}
}

// TestAppDeleteReleasesRemoteConsole: a deleted app's remote console must
// not stay behind, or no other app can get one.
func TestAppDeleteReleasesRemoteConsole(t *testing.T) {
	app := vncTestApp(t)
	app.RemoteConsole = true
	setVNCFile(t, types.VmiVNCConfig{
		VMIName: "vnc-app-x7k2p", VNCPort: 5901, AppUUID: app.UUIDandVersion.UUID.String(),
	})
	z := newVNCDeleteTestCtx(t)

	handleAppInstanceConfigDelete(z, app.Key(), app)

	if vncFileExists(t) {
		t.Error("deleting the app left its remote console's VNC file behind")
	}
}

func TestAppDeleteLeavesOtherSessions(t *testing.T) {
	app := vncTestApp(t)
	app.RemoteConsole = true
	for name, session := range otherVNCSessions(t, app) {
		t.Run(name, func(t *testing.T) {
			setVNCFile(t, session)
			z := newVNCDeleteTestCtx(t)

			handleAppInstanceConfigDelete(z, app.Key(), app)

			if !vncFileExists(t) {
				t.Errorf("deleting the app ended %s", name)
			}
		})
	}
}
