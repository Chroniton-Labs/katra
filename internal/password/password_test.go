package password

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var fast = Params{Memory: 1024, Time: 1, Threads: 1}

func TestHashVerify(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := NewHasher(fast, 2)
	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil || !strings.HasPrefix(enc, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("Hash = %q, %v", enc, err)
	}
	if ok, rehash, err := h.Verify(ctx, "correct horse battery staple", enc); !ok || rehash || err != nil {
		t.Fatalf("right password: %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := h.Verify(ctx, "correct horse battery stapl", enc); ok {
		t.Fatal("wrong password accepted")
	}
	if again, _ := h.Hash(ctx, "correct horse battery staple"); again == enc {
		t.Fatal("same salt twice")
	}
	// Stronger parameters later: still verifies, asks for a rehash.
	stronger := NewHasher(Params{Memory: 2048, Time: 1, Threads: 1}, 1)
	if ok, rehash, _ := stronger.Verify(ctx, "correct horse battery staple", enc); !ok || !rehash {
		t.Fatalf("after a parameter change: ok=%v rehash=%v", ok, rehash)
	}
	// No hash: never matches, even the dummy's own input.
	if ok, _, err := h.Verify(ctx, "katra", ""); ok || err != nil {
		t.Fatalf("empty hash: %v %v", ok, err)
	}

}

func TestVerifyRejectsMalformed(t *testing.T) {
	t.Parallel()
	h := NewHasher(fast, 1)
	for _, bad := range []string{
		"plaintext",
		"$argon2i$v=19$m=1024,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=99999999,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAA", // memory bomb
		"$argon2id$v=19$m=1024,t=1,p=1$AAAA$AA",
	} {
		if _, _, err := h.Verify(context.Background(), "x", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}

}

func TestConcurrencyCap(t *testing.T) {
	t.Parallel()
	h := NewHasher(fast, 2)
	var running, peak atomic.Int32
	h2 := &wrapped{h: h, running: &running, peak: &peak}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { h2.hash() })
	}
	wg.Wait()
	if peak.Load() > 2 {
		t.Fatalf("%d hashes ran at once, cap is 2", peak.Load())
	}

}

type wrapped struct {
	h             *Hasher
	running, peak *atomic.Int32
}

func (w *wrapped) hash() {
	_ = w.h.acquire(context.Background())
	n := w.running.Add(1)
	for {
		p := w.peak.Load()
		if n <= p || w.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(5 * time.Millisecond)
	w.running.Add(-1)
	w.h.release()
}

func TestPolicy(t *testing.T) {
	t.Parallel()
	for pw, ok := range map[string]bool{
		"short":                        false,
		"twelve chars":                 true,
		"ada.lovelace":                 false, // the username
		strings.Repeat("x", 257):       false,
		"\xff\xfe invalid utf8 text..": false,
	} {
		if (Check(pw, "Ada.Lovelace", MinLength) == nil) != ok {
			t.Errorf("%.20q: want ok=%v", pw, ok)
		}
	}
	// A raised minimum applies; a lower one never goes below Katra's own.
	for _, tc := range []struct {
		pw  string
		min int
		ok  bool
	}{
		{"twelve chars", 16, false},
		{"sixteen chars ok", 16, true},
		{"eleven char", 8, false},
	} {
		if (Check(tc.pw, "ada", tc.min) == nil) != tc.ok {
			t.Errorf("%q with minimum %d: want ok=%v", tc.pw, tc.min, tc.ok)
		}
	}

}
