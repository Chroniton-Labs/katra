package throttle_test

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/chroniton-labs/katra/internal/store/storetest"
	"github.com/chroniton-labs/katra/internal/throttle"
)

func TestIntegrationLockout(t *testing.T) {
	t.Parallel()
	st := storetest.Open(t)
	th := throttle.New(st)
	ctx := context.Background()
	l := throttle.Limit{Max: 3, Window: time.Minute, BaseLock: time.Minute, MaxLock: 3 * time.Minute}
	key := throttle.AccountKey("Ada")

	for i := range 2 {
		if err := th.Fail(ctx, key, l); err != nil {
			t.Fatal(err)
		}
		if until := lockedUntil(t, th, key); !until.IsZero() {
			t.Fatalf("locked after %d failures", i+1)
		}
	}
	_ = th.Fail(ctx, key, l)
	first := lockedUntil(t, th, key, "addr:192.0.2.1")
	if d := time.Until(first); d < 50*time.Second || d > 70*time.Second {
		t.Fatalf("first lockout %s, want about a minute", d)
	}

	// The next lockout doubles; the one after is capped.
	for range 3 {
		_ = th.Fail(ctx, key, l)
	}
	second := lockedUntil(t, th, key)
	if d := time.Until(second); d < 110*time.Second || d > 130*time.Second {
		t.Fatalf("second lockout %s, want about two minutes", d)
	}
	for range 3 {
		_ = th.Fail(ctx, key, l)
	}
	third := lockedUntil(t, th, key)
	if d := time.Until(third); d > 3*time.Minute+5*time.Second {
		t.Fatalf("third lockout %s exceeds the cap", d)
	}

	// Other keys are unaffected; usernames are matched case-insensitively.
	if until := lockedUntil(t, th, throttle.AccountKey("grace")); !until.IsZero() {
		t.Fatal("another account locked")
	}
	if until := lockedUntil(t, th, throttle.AccountKey("ADA")); until.IsZero() {
		t.Fatal("ADA and Ada are different keys")
	}

}

func TestIntegrationConcurrentFailuresAllCount(t *testing.T) {
	t.Parallel()
	st := storetest.Open(t)
	th := throttle.New(st)
	ctx := context.Background()
	l := throttle.Limit{Max: 20, Window: time.Minute, BaseLock: time.Minute, MaxLock: time.Hour}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if err := th.Fail(ctx, "account:race", l); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if until := lockedUntil(t, th, "account:race"); until.IsZero() {
		t.Fatal("20 concurrent failures did not reach the limit of 20: some were lost")
	}

}

func TestIntegrationSucceedResets(t *testing.T) {
	t.Parallel()
	st := storetest.Open(t)
	th := throttle.New(st)
	ctx := context.Background()
	l := throttle.Limit{Max: 3, Window: time.Minute, BaseLock: time.Minute, MaxLock: time.Hour}
	_ = th.Fail(ctx, "k", l)
	_ = th.Fail(ctx, "k", l)
	_ = th.Succeed(ctx, "k")
	_ = th.Fail(ctx, "k", l)
	if until := lockedUntil(t, th, "k"); !until.IsZero() {
		t.Fatal("success did not reset the count")
	}

}

func TestAddressKey(t *testing.T) {
	t.Parallel()
	a := throttle.AddressKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	b := throttle.AddressKey(netip.MustParseAddr("2001:db8:1:2:bbbb::9"))
	c := throttle.AddressKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if a != b || a == c || a != "addr:2001:db8:1:2::/64" {
		t.Fatalf("%s %s %s", a, b, c)
	}
	if throttle.AddressKey(netip.MustParseAddr("::ffff:192.0.2.1")) != "addr:192.0.2.1" {
		t.Fatal("IPv4-mapped address not unmapped")
	}

}

func lockedUntil(t *testing.T, th *throttle.Throttle, keys ...string) time.Time {
	t.Helper()
	until, err := th.LockedUntil(context.Background(), keys...)
	if err != nil {
		t.Fatal(err)
	}
	return until
}
