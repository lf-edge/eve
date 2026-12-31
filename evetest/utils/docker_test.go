// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/docker/cli/cli/config"
	"github.com/moby/moby/api/types/container"
	"github.com/sirupsen/logrus"
)

type nopCloser struct{ io.Reader }

func (nopCloser) Close() error { return nil }

type testHook struct{ messages []string }

func (h *testHook) Levels() []logrus.Level { return logrus.AllLevels }
func (h *testHook) Fire(e *logrus.Entry) error {
	h.messages = append(h.messages, e.Message)
	return nil
}

func runLogDockerResp(t *testing.T, lines []string) []string {
	var hook testHook
	log := logrus.New()
	log.SetLevel(logrus.TraceLevel)
	log.AddHook(&hook)
	entry := log.WithField("t", "x")

	r := nopCloser{strings.NewReader(strings.Join(lines, "\n") + "\n")}
	if err := logDockerResp(entry, r, "test-image", nil); err != nil {
		t.Fatalf("logDockerResp: %v", err)
	}
	return hook.messages
}

func TestLogDockerRespWaitsForAllLayers(t *testing.T) {
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"layer1"}`,
		`{"status":"Pulling fs layer","id":"layer2"}`,
		`{"status":"Pulling fs layer","id":"layer3"}`,
		`{"status":"Pulling fs layer","id":"layer4"}`,
		`{"status":"Pulling fs layer","id":"layer5"}`,
		`{"status":"Pulling fs layer","id":"layer6"}`,
		`{"status":"Pulling fs layer","id":"layer7"}`,
		`{"status":"Pulling fs layer","id":"layer8"}`,
		`{"status":"Pulling fs layer","id":"layerBIG"}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":100,"total":100}}`,
		`{"status":"Downloading","id":"layer2","progressDetail":{"current":200,"total":200}}`,
		`{"status":"Downloading","id":"layer3","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layer4","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layer5","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layer6","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layer7","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layer8","progressDetail":{"current":50,"total":50}}`,
		`{"status":"Downloading","id":"layerBIG","progressDetail":{"current":1000,"total":780000000}}`,
	}
	for _, msg := range runLogDockerResp(t, lines) {
		if strings.Contains(msg, "100.0%") {
			t.Errorf("premature 100%% progress logged before all layers known: %q", msg)
		}
	}
}

func TestLogDockerRespIgnoresAlreadyExists(t *testing.T) {
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"cached1"}`,
		`{"status":"Pulling fs layer","id":"layerBIG"}`,
		`{"status":"Already exists","id":"cached1"}`,
		`{"status":"Downloading","id":"layerBIG","progressDetail":{"current":1000,"total":780000000}}`,
		`{"status":"Downloading","id":"layerBIG","progressDetail":{"current":390000000,"total":780000000}}`,
	}
	msgs := runLogDockerResp(t, lines)
	found := false
	for _, msg := range msgs {
		if strings.Contains(msg, "Pull progress") {
			found = true
			if !strings.Contains(msg, "780000000") {
				t.Errorf("progress line has wrong total (cached layer shouldn't block or skew it): %q", msg)
			}
		}
	}
	if !found {
		t.Errorf("expected at least one aggregate progress line, got none: %v", msgs)
	}
}

func TestLogDockerRespLogsFinalOnlyOnce(t *testing.T) {
	// Two layers both send their final "Downloading" tick (current==total)
	// within the same batch -- each independently computes an aggregate
	// current>=total, which must not produce two identical "100.0%" lines.
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"layer1"}`,
		`{"status":"Pulling fs layer","id":"layer2"}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":50,"total":100}}`,
		`{"status":"Downloading","id":"layer2","progressDetail":{"current":50,"total":100}}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":100,"total":100}}`,
		`{"status":"Downloading","id":"layer2","progressDetail":{"current":100,"total":100}}`,
	}
	msgs := runLogDockerResp(t, lines)
	count := 0
	for _, msg := range msgs {
		if strings.Contains(msg, "100.0%") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected exactly one 100%% progress line, got %d: %v", count, msgs)
	}
}

func TestLogDockerRespIgnoresExtractingPhase(t *testing.T) {
	// A small layer finishes downloading and moves into Extracting (which
	// reports a completely different, uncompressed total) while the big
	// layer is still mid-download -- the aggregate must not be skewed by
	// the small layer's Extracting numbers.
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"small"}`,
		`{"status":"Pulling fs layer","id":"layerBIG"}`,
		`{"status":"Downloading","id":"small","progressDetail":{"current":100,"total":100}}`,
		`{"status":"Downloading","id":"layerBIG","progressDetail":{"current":1000,"total":780000000}}`,
		`{"status":"Extracting","id":"small","progressDetail":{"current":50000000,"total":50000000}}`,
		`{"status":"Downloading","id":"layerBIG","progressDetail":{"current":390000000,"total":780000000}}`,
	}
	msgs := runLogDockerResp(t, lines)
	for _, msg := range msgs {
		if strings.Contains(msg, "Pull progress") && strings.Contains(msg, "50000000") {
			t.Errorf("Extracting-phase bytes leaked into the download aggregate: %q", msg)
		}
	}
}

// An error that Docker reports once the response has started arrives as a
// JSON line; it must fail the pull rather than be logged and dropped.
func TestLogDockerRespReturnsStreamError(t *testing.T) {
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"layer1"}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":100,"total":1000}}`,
		`{"errorDetail":{"message":"read: connection reset by peer"},"error":"read: connection reset by peer"}`,
	}
	r := nopCloser{strings.NewReader(strings.Join(lines, "\n") + "\n")}
	err := logDockerResp(logrus.NewEntry(logrus.New()), r, "test-image", nil)
	if err == nil || !strings.Contains(err.Error(), "connection reset by peer") {
		t.Fatalf("expected the stream's error, got %v", err)
	}
}

// The progress callback gets the download aggregate on every update, but only
// once Docker has reported every layer, like the logged percentage.
func TestLogDockerRespReportsProgress(t *testing.T) {
	lines := []string{
		`{"status":"Pulling from lfedge/eve","id":"0.0.0-master-abc"}`,
		`{"status":"Pulling fs layer","id":"layer1"}`,
		`{"status":"Pulling fs layer","id":"layer2"}`,
		`{"status":"Pulling fs layer","id":"layer3"}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":10,"total":100}}`,
		`{"status":"Already exists","id":"layer3"}`,
		`{"status":"Downloading","id":"layer2","progressDetail":{"current":50,"total":300}}`,
		`{"status":"Downloading","id":"layer1","progressDetail":{"current":100,"total":100}}`,
		`{"status":"Extracting","id":"layer1","progressDetail":{"current":999,"total":999}}`,
		`{"status":"Downloading","id":"layer2","progressDetail":{"current":300,"total":300}}`,
	}
	var got [][2]int64
	r := nopCloser{strings.NewReader(strings.Join(lines, "\n") + "\n")}
	err := logDockerResp(logrus.NewEntry(logrus.New()), r, "test-image", func(current, total int64) {
		got = append(got, [2]int64{current, total})
	})
	if err != nil {
		t.Fatalf("logDockerResp: %v", err)
	}
	want := [][2]int64{{60, 400}, {150, 400}, {400, 400}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("progress reported %v, want %v", got, want)
	}
}

// The broker pulls with the credentials of the image's registry, from a Docker
// config as the broker installer writes it: a Docker Hub entry and one more
// per --docker-auth.
func TestGetRegistryAuthPicksTheImagesRegistry(t *testing.T) {
	dir := t.TempDir()
	prev := config.Dir()
	config.SetDir(dir)
	t.Cleanup(func() { config.SetDir(prev) })
	auth := func(user, password string) string {
		return base64.StdEncoding.EncodeToString([]byte(user + ":" + password))
	}
	cfg := fmt.Sprintf(`{"auths":{"https://index.docker.io/v1/":{"auth":%q},"ghcr.io":{"auth":%q}}}`,
		auth("hubuser", "hubtoken"), auth("ghcruser", "ghcr:token"))
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ image, user, password string }{
		{"ghcr.io/lf-edge/eve-pr:0.0.0-pr1-abcd1234-kvm-amd64", "ghcruser", "ghcr:token"},
		{"lfedge/eve:16.0.0-kvm-amd64", "hubuser", "hubtoken"},
		{"docker.io/lfedge/eve:16.0.0-kvm-amd64", "hubuser", "hubtoken"},
		{"127.0.0.1:5000/eve:0.0.0-kvm-amd64", "", ""},
	} {
		got, err := getRegistryAuth(logrus.NewEntry(logrus.New()), tc.image)
		if err != nil {
			t.Fatalf("%s: %v", tc.image, err)
		}
		if got.Username != tc.user || got.Password != tc.password {
			t.Errorf("%s: got %q:%q, want %q:%q", tc.image, got.Username, got.Password, tc.user, tc.password)
		}
	}
}

func TestContainerExitError(t *testing.T) {
	if err := containerExitError(container.WaitResponse{}, "done"); err != nil {
		t.Errorf("successful exit reported as %v", err)
	}

	output := "start" + strings.Repeat("x", 2*maxExitErrorOutput) +
		"dd: No space left on device\r\n"
	err := containerExitError(container.WaitResponse{StatusCode: 1}, output)
	if err == nil {
		t.Fatal("non-zero exit not reported")
	}
	msg := err.Error()
	for _, want := range []string{"status 1", "No space left on device"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "start") {
		t.Error("output was not truncated to its end")
	}
}
