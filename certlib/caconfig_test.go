package certlib

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func caServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

const goodCAConfig = `{"services":{"auth":{"clientSecret":"cs"},"ca":{"caFingerprint":"fp"}}}`

func TestFetchCAConfig(t *testing.T) {
	srv := caServer(t, http.StatusOK, goodCAConfig)
	got, err := FetchCAConfig(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if got != (CAConfig{ClientSecret: "cs", Fingerprint: "fp"}) {
		t.Fatalf("got %+v", got)
	}
}

func TestFetchCAConfigNon200(t *testing.T) {
	srv := caServer(t, http.StatusServiceUnavailable, goodCAConfig)
	if _, err := FetchCAConfig(context.Background(), srv.Client(), srv.URL); err == nil {
		t.Fatal("expected error")
	}
}

func TestFetchCAConfigMissingFields(t *testing.T) {
	for _, body := range []string{`{"services":{}}`, `not json`, `{"services":{"auth":{"clientSecret":"cs"}}}`} {
		srv := caServer(t, http.StatusOK, body)
		if _, err := FetchCAConfig(context.Background(), srv.Client(), srv.URL); err == nil {
			t.Fatalf("expected error for %q", body)
		}
	}
}
