// Copyright (c) 2025 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package msrv

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"golang.org/x/time/rate"
)

type middlewareKeys int

const (
	patchEnvelopesContextKey middlewareKeys = iota
	appUUIDContextKey
	localNICallerContextKey
)

// PrometheusMetricsConf structure storing global config
// for request limiter
type PrometheusMetricsConf struct {
	RPS         int
	Burst       int
	IdleTimeout time.Duration
}

// Get default values for PrometheusMetrics needed for testing
func defaultPrometheusMetricsConf() *PrometheusMetricsConf {
	return &PrometheusMetricsConf{
		RPS:         1,
		Burst:       10,
		IdleTimeout: 4 * time.Minute,
	}
}

// withPatchEnvelopesByIP is a middleware for Patch Envelopes which adds
// to a context patchEnvelope variable containing available patch envelopes
// for given IP address (it gets resolved to app instance UUID)
// in case there is no patch envelopes available it returns StatusNoContent
func (msrv *Msrv) withPatchEnvelopesByIP() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			remoteIP := net.ParseIP(strings.Split(r.RemoteAddr, ":")[0])
			anStatus := msrv.lookupAppNetworkStatusByAppIP(remoteIP)
			if anStatus == nil {
				w.WriteHeader(http.StatusNoContent)
				msrv.Log.Errorf("No AppNetworkStatus for %s",
					remoteIP.String())
				return
			}

			appUUID := anStatus.UUIDandVersion.UUID

			accessablePe := msrv.PatchEnvelopes.Get(appUUID.String())
			if len(accessablePe.Envelopes) == 0 {
				sendError(w, http.StatusNotFound, fmt.Sprintf("No envelopes for %s", appUUID.String()))
			}

			ctx := context.WithValue(r.Context(), patchEnvelopesContextKey, accessablePe)
			ctx = context.WithValue(ctx, appUUIDContextKey, appUUID.String())

			r = r.WithContext(ctx)
			next.ServeHTTP(w, r)
		})
	}
}

// withLocalNICaller admits only requests from an application on a Local
// network instance that arrive on that network instance's bridge, and puts
// the application's AppNetworkStatus in the request context (see
// localNICaller). On a switch network instance an application's address is
// one EVE learned by snooping, not one it allocated, and binding the bridge
// stops an application on one network instance from presenting the address
// of an application on another.
func (msrv *Msrv) withLocalNICaller() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				http.Error(w, "invalid remote address", http.StatusBadRequest)
				return
			}
			var localIP net.IP
			if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok {
				localIP = addr.IP
			}
			st := msrv.lookupLocalNIAppByIP(net.ParseIP(host), localIP)
			if st == nil {
				msrv.Log.Warnf("withLocalNICaller: %s on %s is not an application on a local network instance",
					host, localIP)
				http.Error(w, errNotLocalNICaller.Error(), http.StatusForbidden)
				return
			}
			ctx := context.WithValue(r.Context(), localNICallerContextKey, st)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

var errNotLocalNICaller = errors.New("only applications on a local network instance may use this endpoint")

// localNICaller returns the AppNetworkStatus withLocalNICaller put in ctx.
func localNICaller(ctx context.Context) *types.AppNetworkStatus {
	st, _ := ctx.Value(localNICallerContextKey).(*types.AppNetworkStatus)
	return st
}

type ipEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// withRateLimiterPerIP is a middleware that limits incoming HTTP requests per IP address.
// It enforces a rate limit with the given RPS and burst size, and automatically removes
// inactive IPs after the specified idle timeout.
func (msrv *Msrv) withRateLimiterPerIP() func(http.Handler) http.Handler {
	return rateLimiterPerIP(func() (rate.Limit, int, time.Duration) {
		return rate.Limit(msrv.pmc.RPS), msrv.pmc.Burst, msrv.pmc.IdleTimeout
	})
}

// rateLimiterPerIP limits requests per source IP to the rate and burst conf
// returns, dropping IPs idle longer than its idle timeout.
func rateLimiterPerIP(conf func() (rate.Limit, int, time.Duration)) func(http.Handler) http.Handler {
	var (
		mu       sync.Mutex
		visitors = make(map[string]*ipEntry)
	)

	// goroutine to cleanup idle IPs
	go func() {
		for {
			time.Sleep(time.Minute)
			_, _, idle := conf()
			mu.Lock()
			now := time.Now()
			for ip, v := range visitors {
				if now.Sub(v.lastSeen) > idle {
					delete(visitors, ip)
				}
			}
			mu.Unlock()
		}
	}()

	getLimiter := func(ip string) *rate.Limiter {
		limit, burst, _ := conf()
		mu.Lock()
		defer mu.Unlock()

		v, exists := visitors[ip]
		if !exists {
			limiter := rate.NewLimiter(limit, burst)
			visitors[ip] = &ipEntry{limiter: limiter, lastSeen: time.Now()}
			return limiter
		}

		if v.limiter.Limit() != limit || v.limiter.Burst() != burst {
			v.limiter.SetLimit(limit)
			v.limiter.SetBurst(burst)
		}

		v.lastSeen = time.Now()
		return v.limiter
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				http.Error(w, "Invalid IP address", http.StatusInternalServerError)
				return
			}

			limiter := getLimiter(ip)
			if !limiter.Allow() {
				http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// withTpmSlot holds the TPM, as acquireTpm does, for the whole of a handler
// that opens the TPM itself. The request body is read first, so a slow sender
// cannot hold the TPM; it is cut at maxBody+1 bytes, which leaves the handler
// to reject a body over maxBody.
func (msrv *Msrv) withTpmSlot(maxBody int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
			if err != nil {
				http.Error(w, "reading the request body failed", http.StatusBadRequest)
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			release, err := msrv.tpmAttestState().acquireTpm(r.Context())
			if err != nil {
				http.Error(w, err.Error(), tpmErrorStatus(err))
				return
			}
			defer release()
			next.ServeHTTP(w, r)
		})
	}
}

// withWriteDeadline replaces the server's write deadline, past which a reply
// is lost, with one d from now.
func withWriteDeadline(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(d))
			next.ServeHTTP(w, r)
		})
	}
}
