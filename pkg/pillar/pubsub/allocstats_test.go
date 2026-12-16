// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package pubsub

import (
	"math"
	"runtime"
	"testing"
)

var allocSink []byte

// TestAllocSizeMatchesRuntime holds AllocSize, a copy of the Go allocator's
// size classes, against the bytes the runtime accounts for allocations of
// those sizes, so that a Go upgrade changing the classes fails here.
func TestAllocSizeMatchesRuntime(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	// 16 bytes and up: smaller allocations without pointers share 16-byte
	// blocks, which the runtime accounts per block.
	for _, n := range []int{16, 17, 33, 100, 1000, 1025, 4097, 20000, 32768, 32769, 65536, 100000, 1 << 20} {
		if got, want := allocated(n), AllocSize(n); got != want {
			t.Errorf("%d bytes: the runtime accounts %d, AllocSize says %d", n, got, want)
		}
	}
}

// allocated returns the bytes the runtime accounts for one allocation of n
// bytes. TotalAlloc also counts what other goroutines of the test binary
// allocate meanwhile, which can only add to a measurement, so allocated
// measures single allocations and returns the smallest measurement.
func allocated(n int) int {
	const attempts = 20
	smallest := uint64(math.MaxUint64)
	for i := 0; i < attempts; i++ {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		allocSink = make([]byte, n)
		runtime.ReadMemStats(&after)
		smallest = min(smallest, after.TotalAlloc-before.TotalAlloc)
	}
	return int(smallest)
}
