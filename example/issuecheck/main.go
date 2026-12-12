// Command issuecheck issues a connection certificate with a wallet key from the
// WALLET_PK environment variable and optionally probes a URL over mTLS.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DIMO-Network/oracle-certs/certlib"
	"github.com/ethereum/go-ethereum/common"
	"github.com/rs/zerolog"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	connection := flag.String("connection", "", "connection address (certificate CN), required")
	dex := flag.String("dex", "https://auth.dimo.zone", "dex OIDC URL")
	stepca := flag.String("stepca", "https://cae.dimo.zone", "step-ca URL")
	caconfig := flag.String("caconfig", "https://device-config.dimo.xyz", "CA config URL")
	probe := flag.String("probe", "", "optional URL to GET with the issued client certificate")
	flag.Parse()

	if !common.IsHexAddress(*connection) {
		return errors.New("--connection must be a hex address")
	}
	key, err := certlib.ParseWalletKey(os.Getenv("WALLET_PK"))
	if err != nil {
		return fmt.Errorf("WALLET_PK: %w", err)
	}
	ctx := context.Background()
	r, err := certlib.NewRenewer(ctx, certlib.RenewerConfig{
		WalletKey:         key,
		ConnectionAddress: common.HexToAddress(*connection),
		DexURL:            strings.TrimRight(*dex, "/"),
		StepCAURL:         strings.TrimRight(*stepca, "/"),
		CAConfigURL:       *caconfig,
		Logger:            zerolog.New(os.Stderr).With().Timestamp().Logger(),
	})
	if err != nil {
		return err
	}
	cert, _ := r.GetClientCertificate(nil)
	fmt.Println("cn:      ", cert.Leaf.Subject.CommonName)
	fmt.Println("ou:      ", strings.Join(cert.Leaf.Subject.OrganizationalUnit, ","))
	fmt.Println("notAfter:", r.NotAfter().UTC().Format(time.RFC3339))
	fmt.Println("issuer:  ", cert.Leaf.Issuer.String())

	if *probe == "" {
		return nil
	}
	cfg, err := certlib.FetchCAConfig(ctx, nil, *caconfig)
	if err != nil {
		return err
	}
	pool, err := fetchRoot(ctx, strings.TrimRight(*stepca, "/"), cfg.Fingerprint)
	if err != nil {
		return err
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:              pool,
			GetClientCertificate: r.GetClientCertificate,
			MinVersion:           tls.VersionTLS12,
		}},
	}
	var lastErr error
	for i := 0; i < 25; i++ {
		resp, err := client.Get(*probe)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			fmt.Println("probe status:", resp.Status)
			return nil
		}
		var hostErr x509.HostnameError
		if !errors.As(err, &hostErr) {
			return fmt.Errorf("probe: %w", err)
		}
		lastErr = err
		time.Sleep(time.Second)
	}
	return fmt.Errorf("probe: hostname verification kept failing: %w", lastErr)
}

// fetchRoot downloads the step-ca root and trusts it only if its SHA-256 equals fingerprint.
func fetchRoot(ctx context.Context, stepca, fingerprint string) (*x509.CertPool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, stepca+"/root/"+fingerprint, nil)
	if err != nil {
		return nil, err
	}
	// The root endpoint is served by the CA itself, whose chain the system trust
	// store does not know. Trust comes only from the sha256 check below, as in
	// smallstep's own bootstrap. This insecure client is local to this fetch.
	insecure := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec
		},
	}
	resp, err := insecure.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch root: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch root: unexpected status %s", resp.Status)
	}
	var body struct {
		Ca string `json:"ca"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("fetch root: %w", err)
	}
	block, _ := pem.Decode([]byte(body.Ca))
	if block == nil {
		return nil, errors.New("fetch root: no PEM block in response")
	}
	sum := sha256.Sum256(block.Bytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), fingerprint) {
		return nil, errors.New("fetch root: root fingerprint mismatch, refusing to trust it")
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("fetch root: %w", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pool, nil
}
