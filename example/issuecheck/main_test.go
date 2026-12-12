package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFetchRootChecksFingerprintOverUntrustedTLS(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		der := srv.Certificate().Raw
		_ = json.NewEncoder(w).Encode(map[string]string{
			"ca": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		})
	}))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	fp := hex.EncodeToString(sum[:])

	if _, err := fetchRoot(context.Background(), srv.URL, fp); err != nil {
		t.Fatalf("matching fingerprint rejected: %v", err)
	}
	if _, err := fetchRoot(context.Background(), srv.URL, hex.EncodeToString(make([]byte, 32))); err == nil {
		t.Fatal("mismatched fingerprint accepted")
	}
}
