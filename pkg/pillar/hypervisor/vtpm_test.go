// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

type vtpmRoundTripper func(*http.Request) (*http.Response, error)

func (f vtpmRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestVirtualTPMLaunchTimeout(t *testing.T) {
	deadlineRemaining := make(chan time.Duration, 1)
	saved := vTPMClient
	vTPMClient = &http.Client{
		Timeout: vtpmControlRequestTimeout,
		Transport: vtpmRoundTripper(func(req *http.Request) (*http.Response, error) {
			deadline, _ := req.Context().Deadline()
			deadlineRemaining <- time.Until(deadline)
			return &http.Response{StatusCode: http.StatusServiceUnavailable,
				Body: io.NopCloser(strings.NewReader("TPM busy")), Header: make(http.Header)}, nil
		}),
	}
	t.Cleanup(func() { vTPMClient = saved })
	logger := logrus.New()
	log := base.NewSourceLogObject(logger, "vtpm-test", 0)
	wp := &types.WatchdogParam{Ps: pubsub.New(pubsub.NewMemoryDriver(), logger, log),
		AgentName: "vtpm-test", WarnTime: time.Minute, ErrTime: time.Minute}
	err := requestvTPMLaunch(uuid.FromStringOrNil(DefaultUUID), wp, swtpmPIDWaitTimeoutSeconds)
	if err == nil || !strings.Contains(err.Error(), "TPM busy") {
		t.Fatalf("expected the service error to reach the caller, got %v", err)
	}
	remaining := <-deadlineRemaining
	if remaining < 14*time.Second || remaining > 15*time.Second {
		t.Fatalf("launch request deadline is %s away, want 15s", remaining)
	}
	if vTPMClient.Timeout != vtpmControlRequestTimeout {
		t.Fatal("launch changed the timeout for terminate/purge requests")
	}
}

func TestVirtualTPMRequestDeadlineCancelsHTTP(t *testing.T) {
	cancelled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		close(cancelled)
	}))
	defer server.Close()
	client := &http.Client{Timeout: 200 * time.Millisecond,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", server.Listener.Addr().String())
		}}}
	defer client.CloseIdleConnections()
	_, err := makeRequest(client, nil, vtpmLaunchEndpoint, DefaultUUID)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected request deadline, got %v", err)
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP request was not cancelled when the caller timed out")
	}
}

func TestVirtualTPMControlRequestTimeout(t *testing.T) {
	for _, endpoint := range []string{vtpmTermEndpoint, vtpmPurgeEndpoint} {
		t.Run(endpoint, func(t *testing.T) {
			deadlineRemaining := make(chan time.Duration, 1)
			saved := vTPMClient
			client := *saved
			client.Transport = vtpmRoundTripper(func(req *http.Request) (*http.Response, error) {
				deadline, _ := req.Context().Deadline()
				deadlineRemaining <- time.Until(deadline)
				return &http.Response{StatusCode: http.StatusOK,
					Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			})
			vTPMClient = &client
			t.Cleanup(func() { vTPMClient = saved })
			logger := logrus.New()
			log := base.NewSourceLogObject(logger, "vtpm-test", 0)
			wp := &types.WatchdogParam{Ps: pubsub.New(pubsub.NewMemoryDriver(), logger, log),
				AgentName: "vtpm-test", WarnTime: time.Minute, ErrTime: time.Minute}
			request := requestvTPMTermination
			if endpoint == vtpmPurgeEndpoint {
				request = requestvTPMPurge
			}
			if err := request(uuid.FromStringOrNil(DefaultUUID), wp); err != nil {
				t.Fatal(err)
			}
			remaining := <-deadlineRemaining
			if remaining < 44*time.Second || remaining > 45*time.Second {
				t.Fatalf("control deadline is %s away, want 45s", remaining)
			}
		})
	}
}
