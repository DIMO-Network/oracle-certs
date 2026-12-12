package certlib

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

type fakeIssuer struct {
	mu       sync.Mutex
	calls    atomic.Int32
	cn       string
	notAfter time.Time
	err      error
	gotAddr  common.Address
}

func (f *fakeIssuer) set(cn string, notAfter time.Time, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cn, f.notAfter, f.err = cn, notAfter, err
}

func (f *fakeIssuer) RequestCertificates(addr *common.Address, _ *ecdsa.PrivateKey, _, _, _, _, _ string) (string, string, error) {
	f.calls.Add(1)
	f.mu.Lock()
	cn, na, ierr := f.cn, f.notAfter, f.err
	f.gotAddr = *addr
	f.mu.Unlock()
	if ierr != nil {
		return "", "", ierr
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return "", "", err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{addr.Hex()}},
		NotBefore:    na.Add(-721 * time.Hour),
		NotAfter:     na,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})), nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

type fixture struct {
	iss  *fakeIssuer
	clk  *clock
	conn common.Address
	cfg  RenewerConfig
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	srv := caServer(t, http.StatusOK, goodCAConfig)
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	conn := common.HexToAddress("0x5e31bBc786D7bEd95216383787deA1ab0f1c1897")
	clk := &clock{t: time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)}
	iss := &fakeIssuer{}
	iss.set(conn.Hex(), clk.now().Add(720*time.Hour), nil)
	return &fixture{iss: iss, clk: clk, conn: conn, cfg: RenewerConfig{
		WalletKey:         key,
		ConnectionAddress: conn,
		DexURL:            "http://dex.invalid",
		StepCAURL:         "http://ca.invalid",
		CAConfigURL:       srv.URL,
		Issuer:            iss,
		HTTPClient:        srv.Client(),
		Now:               clk.now,
	}}
}

func (f *fixture) renewer(t *testing.T) *Renewer {
	t.Helper()
	r, err := NewRenewer(context.Background(), f.cfg)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func serialOf(t *testing.T, r *Renewer) string {
	t.Helper()
	c, err := r.GetClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	return c.Leaf.SerialNumber.String()
}

func TestNewRenewerIssuesOnStart(t *testing.T) {
	f := newFixture(t)
	issued := f.clk.now().Add(720 * time.Hour)
	r := f.renewer(t)
	c, err := r.GetClientCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Leaf.Subject.CommonName != f.conn.Hex() {
		t.Fatalf("cn %q", c.Leaf.Subject.CommonName)
	}
	if !r.NotAfter().Equal(issued) {
		t.Fatalf("notAfter %v want %v", r.NotAfter(), issued)
	}
	if f.iss.calls.Load() != 1 {
		t.Fatalf("calls %d", f.iss.calls.Load())
	}
	if want := crypto.PubkeyToAddress(f.cfg.WalletKey.PublicKey); f.iss.gotAddr != want {
		t.Fatal("issuer not called with wallet address")
	}
}

func TestNewRenewerFailsWhenIssuanceFails(t *testing.T) {
	f := newFixture(t)
	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), errors.New("boom"))
	if _, err := NewRenewer(context.Background(), f.cfg); err == nil {
		t.Fatal("expected error")
	}
}

func TestRenewIfDueSkipsWhenFresh(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	f.clk.set(f.clk.now().Add(479 * time.Hour))
	if err := r.renewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.iss.calls.Load() != 1 {
		t.Fatalf("calls %d", f.iss.calls.Load())
	}
}

func TestRenewIfDueRenewsWhenDue(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	first := r.NotAfter()
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), nil)
	if err := r.renewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.iss.calls.Load() != 2 {
		t.Fatalf("calls %d", f.iss.calls.Load())
	}
	if !r.NotAfter().After(first) {
		t.Fatal("NotAfter did not move")
	}
}

func TestRenewFailureKeepsOldCert(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	before := serialOf(t, r)
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), errors.New("stack down"))
	if err := r.renewIfDue(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	if serialOf(t, r) != before {
		t.Fatal("cert changed after failed renewal")
	}
}

func TestRejectsWrongCN(t *testing.T) {
	f := newFixture(t)
	wrong := common.HexToAddress("0x01").Hex()
	f.iss.set(wrong, f.clk.now().Add(720*time.Hour), nil)
	if _, err := NewRenewer(context.Background(), f.cfg); err == nil {
		t.Fatal("expected start error for wrong CN")
	}

	f.iss.set(f.conn.Hex(), f.clk.now().Add(720*time.Hour), nil)
	r := f.renewer(t)
	before := serialOf(t, r)
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(wrong, f.clk.now().Add(720*time.Hour), nil)
	if err := r.renewIfDue(context.Background()); err == nil {
		t.Fatal("expected renewal error for wrong CN")
	}
	if serialOf(t, r) != before {
		t.Fatal("wrong-CN cert was swapped in")
	}
}

func TestRejectsExpiredIssuedCert(t *testing.T) {
	f := newFixture(t)
	f.iss.set(f.conn.Hex(), f.clk.now(), nil)
	if _, err := NewRenewer(context.Background(), f.cfg); err == nil {
		t.Fatal("expected error for cert expiring now")
	}
}

func TestJitterBounds(t *testing.T) {
	if got := jitter(time.Hour, func() float64 { return 0 }); got != 54*time.Minute {
		t.Fatalf("low %v", got)
	}
	if got := jitter(time.Hour, func() float64 { return 1 }); got != 66*time.Minute {
		t.Fatalf("high %v", got)
	}
}

func TestGetClientCertificateConcurrentWithRenew(t *testing.T) {
	f := newFixture(t)
	r := f.renewer(t)
	// Every issued cert expires within RenewBefore of the clock, so every
	// renewIfDue call renews.
	f.clk.set(f.clk.now().Add(481 * time.Hour))
	f.iss.set(f.conn.Hex(), f.clk.now().Add(100*time.Hour), nil)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				c, err := r.GetClientCertificate(nil)
				if err != nil || c == nil || c.Leaf == nil {
					t.Error("bad certificate from reader")
					return
				}
				_ = r.NotAfter()
				runtime.Gosched()
			}
		}()
	}
	for range 20 {
		if err := r.renewIfDue(context.Background()); err != nil {
			t.Error(err)
		}
		f.clk.set(f.clk.now().Add(time.Hour))
		f.iss.set(f.conn.Hex(), f.clk.now().Add(100*time.Hour), nil)
	}
	close(stop)
	wg.Wait()
	if got := f.iss.calls.Load(); got != 21 {
		t.Fatalf("issuer calls %d, want 21 (initial + 20 renewals)", got)
	}
}
