// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/docker/cli/cli/config"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// useDockerConfig points the broker's registry credentials (the Docker config
// it reads for every pull) at a temporary config.json with the given content,
// or at none if content is empty, for the rest of the test.
func useDockerConfig(t *testing.T, content string) {
	t.Helper()
	dir := t.TempDir()
	prev := config.Dir()
	config.SetDir(dir)
	t.Cleanup(func() { config.SetDir(prev) })
	if content == "" {
		return
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPullEVEContainerImagePullsMissingImage checks that the broker pulls an
// image it does not have from a registry that needs a login, with the
// credentials in its Docker config, and that without them the client gets
// NotFound with the reason.
func TestPullEVEContainerImagePullsMissingImage(t *testing.T) {
	if err := exec.Command("docker", "version").Run(); err != nil {
		t.Skipf("docker is not available: %v", err)
	}
	if os.Getenv("DOCKER_HOST") != "" {
		t.Skip("the Docker daemon must share this host's loopback to reach the test registry")
	}
	const user, password = "evetest", "pa:ss=word"
	reg := registry.New()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != password {
			w.Header().Set("WWW-Authenticate", `Basic realm="evetest"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")

	ref := &api.ImageRef{
		Repo:       host + "/evetest-pulltest/eve",
		Version:    "0.0.0-pr1-abcd1234",
		Hypervisor: api.HypervisorType_HV_KVM,
		Arch:       api.ArchType_ARCH_AMD64,
	}
	imageName := host + "/evetest-pulltest/eve:0.0.0-pr1-abcd1234-kvm-amd64"
	t.Cleanup(func() { _ = exec.Command("docker", "image", "rm", "-f", imageName).Run() })

	img, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	cfg = cfg.DeepCopy()
	cfg.OS, cfg.Architecture = "linux", runtime.GOARCH
	if img, err = mutate.ConfigFile(img, cfg); err != nil {
		t.Fatal(err)
	}
	tag, err := name.NewTag(imageName, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(tag, img,
		remote.WithAuth(&authn.Basic{Username: user, Password: password})); err != nil {
		t.Fatalf("pushing the test image: %v", err)
	}

	b := &broker{
		globalLog:     logrus.New(),
		imageUsage:    newImageUsageTracker(t.TempDir()),
		eveImagePulls: make(map[string]*eveImagePull),
		sessions: map[string]*session{
			"c1": {clientID: "c1", log: logrus.NewEntry(logrus.New())},
		},
	}
	pull := func() ([]byte, error) {
		stream := &fakePullStream{}
		err := b.PullEVEContainerImage(&api.PullEVEImageRequest{ClientId: "c1", Image: ref}, stream)
		return stream.data, err
	}

	useDockerConfig(t, "")
	if _, err := pull(); status.Code(err) != codes.NotFound ||
		!strings.Contains(status.Convert(err).Message(), "could not be pulled") {
		t.Fatalf("pull without credentials: want NotFound with the reason, got %v", err)
	}

	auth := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	useDockerConfig(t, fmt.Sprintf(`{"auths":{%q:{"auth":%q}}}`, host, auth))
	data, err := pull()
	if err != nil {
		t.Fatalf("pull with credentials: %v", err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("pulled data is not gzip: %v", err)
	}
	if n, err := io.Copy(io.Discard, zr); err != nil || n == 0 {
		t.Fatalf("pulled archive: %d bytes, %v", n, err)
	}
}

// TestWaitForEVEImagePullReportsProgress checks that every client waiting for
// the broker's pull of an image, whoever started it, is told how far it has
// got, and then gets the pull's result, or gives up on its own.
func TestWaitForEVEImagePullReportsProgress(t *testing.T) {
	prev := eveImagePullReportInterval
	eveImagePullReportInterval = 10 * time.Millisecond
	t.Cleanup(func() { eveImagePullReportInterval = prev })
	const image = "ghcr.io/lf-edge/eve-pr:0.0.0-pr1-abcd1234-k-amd64"

	// wait starts a client waiting for pull and returns its log and result.
	wait := func(ctx context.Context, pull *eveImagePull) (*logtest.Hook, chan error) {
		logger, hook := logtest.NewNullLogger()
		result := make(chan error, 1)
		go func() { result <- waitForEVEImagePull(ctx, logrus.NewEntry(logger), image, pull) }()
		return hook, result
	}
	logged := func(hook *logtest.Hook, text string) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
			for _, e := range hook.AllEntries() {
				if strings.Contains(e.Message, text) {
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("no log line with %q; got %d lines", text, len(hook.AllEntries()))
	}
	newPull := func() *eveImagePull {
		return &eveImagePull{started: time.Now(), done: make(chan struct{})}
	}

	pull := newPull()
	first, firstResult := wait(context.Background(), pull)
	second, secondResult := wait(context.Background(), pull)
	logged(first, "no download progress yet")
	pull.progress.Store(&eveImagePullProgress{current: 1_650_000_000, total: 4_400_000_000})
	logged(first, "37.5% downloaded (1650 of 4400 MB)")
	logged(second, "37.5% downloaded (1650 of 4400 MB)")
	close(pull.done)
	for _, result := range []chan error{firstResult, secondResult} {
		if err := <-result; err != nil {
			t.Fatalf("a successful pull: %v", err)
		}
	}

	pull = newPull()
	_, result := wait(context.Background(), pull)
	pull.err = errors.New("unauthorized")
	close(pull.done)
	var unavailable *eveImageUnavailableError
	if err := <-result; !errors.As(err, &unavailable) || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("a failed pull: want an eveImageUnavailableError with the reason, got %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pull = newPull()
	hook, result := wait(ctx, pull)
	cancel()
	if err := <-result; status.Code(err) != codes.Canceled {
		t.Fatalf("a client that gives up: want Canceled, got %v", err)
	}
	logged(hook, "which goes on")
	close(pull.done)
}
