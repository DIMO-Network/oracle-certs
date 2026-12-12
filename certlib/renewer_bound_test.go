package certlib

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/rs/zerolog"
)

// blockingIssuer blocks until release is closed, then delegates to inner.
type blockingIssuer struct {
	inner   *fakeIssuer
	release chan struct{}
	started chan struct{}
}

func newBlockingIssuer(inner *fakeIssuer) *blockingIssuer {
	return &blockingIssuer{inner: inner, release: make(chan struct{}), started: make(chan struct{}, 8)}
}

func (b *blockingIssuer) RequestCertificates(addr *common.Address, k *ecdsa.PrivateKey, a, c, d, e, g string) (string, string, error) {
	b.started <- struct{}{}
	<-b.release
	return b.inner.RequestCertificates(addr, k, a, c, d, e, g)
}

func TestRenewIfDueTimesOutAndKeepsCert(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	before := serialOf(t, r)
	bi := newBlockingIssuer(f.iss)
	defer close(bi.release)
	r.cfg.Issuer = bi
	r.cfg.IssueTimeout = 50 * time.Millisecond
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	start := time.Now()
	err := r.renewIfDue(context.Background())
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("want timeout error, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
	if serialOf(t, r) != before {
		t.Fatal("cert changed after timed-out renewal")
	}
}

func TestNewRenewerBlockingIssuerTimesOut(t *testing.T) {
	f := newFixture(t)
	bi := newBlockingIssuer(f.iss)
	defer close(bi.release)
	f.cfg.Issuer = bi
	f.cfg.IssueTimeout = 50 * time.Millisecond
	start := time.Now()
	_, err := NewRenewer(context.Background(), f.cfg)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("want timeout error, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestNewRenewerCancelUnblocks(t *testing.T) {
	f := newFixture(t)
	bi := newBlockingIssuer(f.iss)
	defer close(bi.release)
	f.cfg.Issuer = bi
	f.cfg.IssueTimeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-bi.started
		cancel()
	}()
	start := time.Now()
	_, err := NewRenewer(ctx, f.cfg)
	if err == nil || !strings.Contains(err.Error(), "cancel") {
		t.Fatalf("want cancel error, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestLateResultAfterTimeoutIsDiscarded(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	before := serialOf(t, r)
	bi := newBlockingIssuer(f.iss)
	r.cfg.Issuer = bi
	r.cfg.IssueTimeout = 30 * time.Millisecond
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), nil)
	if err := r.renewIfDue(context.Background()); err == nil {
		t.Fatal("expected timeout")
	}
	close(bi.release) // late, valid result
	time.Sleep(100 * time.Millisecond)
	if serialOf(t, r) != before {
		t.Fatal("late result replaced the cert")
	}
}

func TestNewRenewerValidatesDurations(t *testing.T) {
	cases := []struct {
		name  string
		mut   func(*RenewerConfig)
		field string
	}{
		{"checkInterval", func(c *RenewerConfig) { c.CheckInterval = 500 * time.Millisecond }, "CheckInterval"},
		{"negCheck", func(c *RenewerConfig) { c.CheckInterval = -time.Second }, "CheckInterval"},
		{"renewBefore", func(c *RenewerConfig) { c.RenewBefore = -time.Hour }, "RenewBefore"},
		{"issueTimeout", func(c *RenewerConfig) { c.IssueTimeout = -time.Second }, "IssueTimeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.mut(&f.cfg)
			_, err := NewRenewer(context.Background(), f.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("want error naming %s, got %v", tc.field, err)
			}
			if f.iss.calls.Load() != 0 {
				t.Fatal("issuer called despite invalid config")
			}
		})
	}
}

func TestStrictCNRejectsLowercase(t *testing.T) {
	f := newFixture(t)
	lower := strings.ToLower(f.conn.Hex())
	if lower == f.conn.Hex() {
		t.Fatal("fixture address has no checksum case")
	}
	f.iss.set(lower, f.clk.now().Add(720*time.Hour), nil)
	if _, err := NewRenewer(context.Background(), f.cfg); err == nil {
		t.Fatal("expected start error for lowercase CN")
	}
	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), nil)
	r := f.renewer(t)
	before := serialOf(t, r)
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(lower, f.clk.now().Add(720*time.Hour), nil)
	if err := r.renewIfDue(context.Background()); err == nil {
		t.Fatal("expected renewal error for lowercase CN")
	}
	if serialOf(t, r) != before {
		t.Fatal("lowercase-CN cert was swapped in")
	}
}

func TestTrailingSlashTrimmed(t *testing.T) {
	f := newFixture(t)
	f.cfg.DexURL = "http://dex.invalid///"
	f.cfg.StepCAURL = "http://ca.invalid/"
	r := f.renewer(t)
	if r.cfg.DexURL != "http://dex.invalid" || r.cfg.StepCAURL != "http://ca.invalid" {
		t.Fatalf("not trimmed: %q %q", r.cfg.DexURL, r.cfg.StepCAURL)
	}
}

func TestCreateSignRequestErrorDoesNotLeakToken(t *testing.T) {
	const marker = "tok-SECRET-MARKER-789"
	var buf bytes.Buffer
	cfg := NewDefaultConfig()
	cfg.Logger = zerolog.New(&buf).Level(zerolog.TraceLevel)
	cl := NewCertLib(cfg)
	_, _, err := cl.createSignRequest(marker, common.Address{1}.Hex())
	if err == nil {
		t.Fatal("expected error for non-JWT")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(buf.String(), marker) {
		t.Fatalf("token leaked: err=%v log=%s", err, buf.String())
	}
	_, _, err = cl.signWeb3Certificate(marker, common.Address{1}.Hex(), "http://127.0.0.1:1", "fp")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(buf.String(), marker) {
		t.Fatalf("token leaked: err=%v log=%s", err, buf.String())
	}
}

func TestDexErrorBodyTruncated(t *testing.T) {
	long := strings.Repeat("A", 2000)
	got := truncateBody([]byte(long))
	if len(got) > 300+len("...(truncated)") || !strings.HasSuffix(got, "(truncated)") {
		t.Fatalf("bad truncation len=%d", len(got))
	}
	if truncateBody([]byte("short")) != "short" {
		t.Fatal("short body altered")
	}
}
