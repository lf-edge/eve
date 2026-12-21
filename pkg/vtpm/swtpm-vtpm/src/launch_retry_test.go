// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLaunchSkipsExpiredRetry(t *testing.T) {
	id := generateUUID()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/launch?id="+id.String(), nil).WithContext(ctx)
	// Simulate a retry waiting behind the first launch for the same VM.
	unlock := lockID(id)
	done := make(chan struct{})
	w := httptest.NewRecorder()
	go func() {
		defer close(done)
		handleLaunch(w, req)
	}()
	cancel()
	unlock()
	<-done
	if w.Body.Len() != 0 {
		t.Fatalf("expired retry performed launch work: %s", w.Body.String())
	}
	m.Lock()
	_, exists := instances[id]
	m.Unlock()
	if exists {
		t.Fatal("expired retry created an instance")
	}
}

func TestExpiredControlRequestDoesNotTouchNewInstance(t *testing.T) {
	for _, endpoint := range []string{"terminate", "purge"} {
		t.Run(endpoint, func(t *testing.T) {
			id := generateUUID()
			stateDir := fmt.Sprintf(workDir, id.String())
			if err := os.MkdirAll(stateDir, 0700); err != nil {
				t.Fatal(err)
			}
			stateFile := filepath.Join(stateDir, "preserve-me")
			if err := os.WriteFile(stateFile, []byte("TPM state"), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cleanupFiles(id) })
			ctx, cancel := context.WithCancel(context.Background())
			req := httptest.NewRequest(http.MethodGet, "/"+endpoint+"?id="+id.String(), nil).WithContext(ctx)
			unlock := lockID(id)
			done := make(chan struct{})
			handler := handleTerminate
			if endpoint == "purge" {
				handler = handlePurge
			}
			go func() {
				defer close(done)
				handler(httptest.NewRecorder(), req)
			}()
			cancel()
			// Simulate a newer launch completing while the old control request waited.
			m.Lock()
			instances[id] = &swtpmInstance{}
			liveInstances++
			m.Unlock()
			unlock()
			<-done
			m.Lock()
			_, exists := instances[id]
			m.Unlock()
			if !exists {
				t.Fatal("expired request removed the newer instance")
			}
			if data, err := os.ReadFile(stateFile); err != nil || string(data) != "TPM state" {
				t.Fatalf("expired request changed persistent state: %q, %v", data, err)
			}
		})
	}
}

// Delay the success response until the HTTP caller disconnects. SWTPM is
// already running at this point, so the handler must clean up its late result.
type lateLaunchResponse struct {
	http.ResponseWriter
	request *http.Request
	started chan struct{}
}

func (w *lateLaunchResponse) WriteHeader(status int) {
	if status == http.StatusOK {
		close(w.started)
		<-w.request.Context().Done()
	}
	w.ResponseWriter.WriteHeader(status)
}

func TestLaunchHTTPCancellationStopsLateInstance(t *testing.T) {
	if _, err := os.Stat(swtpmPath); err != nil {
		t.Skip("swtpm executable is not installed")
	}
	oldTPM := isTPMAvailable
	isTPMAvailable = func() bool { return false }
	t.Cleanup(func() { isTPMAvailable = oldTPM })
	id := generateUUID()
	t.Cleanup(func() { _ = cleanupFiles(id) })
	started, done := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		handleLaunch(&lateLaunchResponse{ResponseWriter: w, request: r, started: started}, r)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 30 * time.Second}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+"/launch?id="+id.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		resp, err := client.Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		result <- err
	}()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("launch did not reach the success response: %v", err)
	case <-time.After(25 * time.Second):
		t.Fatal("SWTPM did not finish launching")
	}
	// Cancel only after the daemon is running. The hypervisor HTTP test covers
	// deadline-triggered cancellation; this avoids timing SWTPM startup in CI.
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected HTTP cancellation after launch, got %v", err)
	}

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("late launch did not finish cleanup")
	}
	m.Lock()
	_, exists := instances[id]
	m.Unlock()
	if exists {
		t.Fatal("cancelled launch left a registered instance")
	}
	if pid, err := readPidFile(fmt.Sprintf(swtpmPidPath, id)); err == nil && isSwtpm(pid, id) {
		t.Fatalf("cancelled launch left SWTPM pid %d running", pid)
	}
	if _, err := os.Stat(filepath.Join(fmt.Sprintf(workDir, id.String()), "tpm2-00.permall")); err != nil {
		t.Fatalf("cleanup did not preserve persistent TPM state: %v", err)
	}
}

func TestTerminateMissingInstanceIsIdempotent(t *testing.T) {
	id := generateUUID()
	for attempt := 0; attempt < 2; attempt++ {
		w := httptest.NewRecorder()
		handleTerminate(w, httptest.NewRequest(http.MethodGet, "/terminate?id="+id.String(), nil))
		if w.Code != http.StatusOK {
			t.Fatalf("terminate attempt %d: status=%d, body=%s", attempt, w.Code, w.Body.String())
		}
	}
}

func TestPurgeStopsRunningInstance(t *testing.T) {
	if _, err := os.Stat(swtpmPath); err != nil {
		t.Skip("swtpm executable is not installed")
	}
	oldTPM := isTPMAvailable
	isTPMAvailable = func() bool { return false }
	t.Cleanup(func() { isTPMAvailable = oldTPM })
	id := generateUUID()
	t.Cleanup(func() { _ = cleanupFiles(id) })
	w := httptest.NewRecorder()
	handleLaunch(w, httptest.NewRequest(http.MethodGet, "/launch?id="+id.String(), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("launch failed: %s", w.Body.String())
	}
	pid, err := readPidFile(fmt.Sprintf(swtpmPidPath, id))
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	handlePurge(w, httptest.NewRequest(http.MethodGet, "/purge?id="+id.String(), nil))
	if w.Code != http.StatusOK {
		t.Fatalf("purge failed: %s", w.Body.String())
	}
	if isSwtpm(pid, id) {
		t.Fatal("purge returned while SWTPM was still running")
	}
	if _, err := os.Stat(fmt.Sprintf(workDir, id.String())); !os.IsNotExist(err) {
		t.Fatalf("purge did not remove persistent state: %v", err)
	}
}
