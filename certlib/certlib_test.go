package certlib

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/rs/zerolog"
)

func TestRequestCertificatesDoesNotLogToken(t *testing.T) {
	const token = "tok-SECRET-123"
	dex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "generate_challenge"):
			_, _ = w.Write([]byte(`{"state":"s","challenge":"c"}`))
		case strings.HasSuffix(r.URL.Path, "submit_challenge"):
			_, _ = w.Write([]byte(`{"access_token":"` + token + `"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer dex.Close()

	var buf bytes.Buffer
	cfg := NewDefaultConfig()
	cfg.Logger = zerolog.New(&buf).Level(zerolog.TraceLevel)
	cfg.HTTPClient = dex.Client()

	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := crypto.PubkeyToAddress(key.PublicKey)
	_, _, err = NewCertLib(cfg).RequestCertificates(&addr, key, "secret", dex.URL, "http://127.0.0.1:1", "fp", common.Address{1}.Hex())
	if err == nil {
		t.Fatal("expected error: token is not a JWT and step-ca is unreachable")
	}
	if strings.Contains(buf.String(), token) {
		t.Fatalf("token leaked into logs: %s", buf.String())
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("token leaked into error: %v", err)
	}
}
