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

func TestDexErrorBodyRedactsTokens(t *testing.T) {
	const jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIweDEyMyJ9.c2lnbmF0dXJl"
	dex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "generate_challenge"):
			_, _ = w.Write([]byte(`{"state":"s","challenge":"c"}`))
		case strings.HasSuffix(r.URL.Path, "submit_challenge"):
			// What dex sent on 2026-12-18: an error, then a full token response.
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"status":500,"message":"Login failure."}` + "\n" +
				`{"access_token":"` + jwt + `","token_type":"bearer","refresh_token":"opaque-refresh-SECRET","id_token":"` + jwt + `"}`))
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
		t.Fatal("expected error for a 500 from submit_challenge")
	}
	for _, secret := range []string{jwt, "eyJ", "opaque-refresh-SECRET"} {
		if strings.Contains(err.Error(), secret) || strings.Contains(buf.String(), secret) {
			t.Fatalf("secret %q leaked: err=%v log=%s", secret, err, buf.String())
		}
	}
	if !strings.Contains(err.Error(), "Login failure.") || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("error lost its diagnostic text: %v", err)
	}
}

func TestErrBodyRedactsBareJWT(t *testing.T) {
	got := errBody([]byte(`upstream said eyJabc.eyJdef.ghi and more`))
	if strings.Contains(got, "eyJ") || !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("bare JWT not redacted: %q", got)
	}
	if errBody([]byte(`{"error":"invalid_grant"}`)) != `{"error":"invalid_grant"}` {
		t.Fatal("body without tokens altered")
	}
}
