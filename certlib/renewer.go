package certlib

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/rs/zerolog"
)

// Issuer performs one certificate issuance. *CertLib implements it.
type Issuer interface {
	RequestCertificates(ethAddress *common.Address, privateKey *ecdsa.PrivateKey, clientSecret, oauthURL, stepCAUrl, fingerprint, connectionAddr string) (certPEM string, keyPEM string, err error)
}

var _ Issuer = (*CertLib)(nil)

const (
	// DefaultRenewBefore is how long before expiry a renewal is attempted.
	DefaultRenewBefore = 240 * time.Hour
	// DefaultCheckInterval is the base interval between renewal checks.
	DefaultCheckInterval = time.Hour
)

// RenewerConfig configures a Renewer.
type RenewerConfig struct {
	WalletKey         *ecdsa.PrivateKey
	ConnectionAddress common.Address
	DexURL            string
	StepCAURL         string
	CAConfigURL       string
	RenewBefore       time.Duration // 0 -> DefaultRenewBefore
	CheckInterval     time.Duration // 0 -> DefaultCheckInterval
	Issuer            Issuer        // nil -> NewCertLib(NewDefaultConfig()) with Logger and HTTPClient set
	HTTPClient        *http.Client  // nil -> &http.Client{Timeout: 30 * time.Second}
	Logger            zerolog.Logger
	Now               func() time.Time // nil -> time.Now
}

// Renewer issues a client certificate and keeps it fresh. A failed renewal
// keeps serving the previous certificate.
type Renewer struct {
	cfg    RenewerConfig
	wallet common.Address
	cur    atomic.Pointer[tls.Certificate]
	mu     sync.Mutex // serializes issuance
}

// NewRenewer issues the first certificate synchronously.
func NewRenewer(ctx context.Context, cfg RenewerConfig) (*Renewer, error) {
	if cfg.WalletKey == nil {
		return nil, errors.New("wallet key is required")
	}
	if cfg.RenewBefore == 0 {
		cfg.RenewBefore = DefaultRenewBefore
	}
	if cfg.CheckInterval == 0 {
		cfg.CheckInterval = DefaultCheckInterval
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Issuer == nil {
		cl := NewDefaultConfig()
		cl.Logger = cfg.Logger
		cl.HTTPClient = cfg.HTTPClient
		cfg.Issuer = NewCertLib(cl)
	}
	r := &Renewer{cfg: cfg, wallet: crypto.PubkeyToAddress(cfg.WalletKey.PublicKey)}
	cert, err := r.issue(ctx)
	if err != nil {
		return nil, fmt.Errorf("initial certificate issuance: %w", err)
	}
	r.cur.Store(cert)
	r.logIssued("certificate issued", cert)
	return r, nil
}

// GetClientCertificate is a tls.Config.GetClientCertificate callback.
func (r *Renewer) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return r.cur.Load(), nil
}

// NotAfter returns the expiry of the certificate currently served.
func (r *Renewer) NotAfter() time.Time {
	return r.cur.Load().Leaf.NotAfter
}

// Run checks for renewal until ctx is done.
func (r *Renewer) Run(ctx context.Context) {
	for {
		t := time.NewTimer(jitter(r.cfg.CheckInterval, rand.Float64))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		_ = r.renewIfDue(ctx) // failures are logged inside
	}
}

func jitter(d time.Duration, rnd func() float64) time.Duration {
	return time.Duration(float64(d) * (0.9 + 0.2*rnd()))
}

func (r *Renewer) renewIfDue(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.cfg.Now()
	notAfter := r.NotAfter()
	if now.Add(r.cfg.RenewBefore).Before(notAfter) {
		return nil
	}
	cert, err := r.issue(ctx)
	if err != nil {
		r.cfg.Logger.Error().Err(err).Float64("hoursLeft", notAfter.Sub(now).Hours()).Msg("certificate renewal failed, keeping current certificate")
		return fmt.Errorf("certificate renewal: %w", err)
	}
	r.cur.Store(cert)
	r.logIssued("certificate renewed", cert)
	return nil
}

func (r *Renewer) issue(ctx context.Context) (*tls.Certificate, error) {
	caCfg, err := FetchCAConfig(ctx, r.cfg.HTTPClient, r.cfg.CAConfigURL)
	if err != nil {
		return nil, err
	}
	certPEM, keyPEM, err := r.cfg.Issuer.RequestCertificates(&r.wallet, r.cfg.WalletKey, caCfg.ClientSecret, r.cfg.DexURL, r.cfg.StepCAURL, caCfg.Fingerprint, r.cfg.ConnectionAddress.Hex())
	if err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, errors.New("issued certificate and key do not form a valid pair")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("parse issued certificate: %w", err)
	}
	cert.Leaf = leaf
	cn := leaf.Subject.CommonName
	if !common.IsHexAddress(cn) || common.HexToAddress(cn) != r.cfg.ConnectionAddress {
		return nil, fmt.Errorf("issued certificate CN %q does not match connection address %s", cn, r.cfg.ConnectionAddress.Hex())
	}
	if !leaf.NotAfter.After(r.cfg.Now()) {
		return nil, fmt.Errorf("issued certificate already expired at %s", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return &cert, nil
}

func (r *Renewer) logIssued(msg string, c *tls.Certificate) {
	r.cfg.Logger.Info().
		Str("cn", c.Leaf.Subject.CommonName).
		Str("ou", r.wallet.Hex()).
		Time("notAfter", c.Leaf.NotAfter).
		Str("serial", c.Leaf.SerialNumber.String()).
		Msg(msg)
}
