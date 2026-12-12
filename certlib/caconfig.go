package certlib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

// CAConfig holds the values the CA config endpoint provides for issuance.
type CAConfig struct {
	ClientSecret string
	Fingerprint  string
}

type caConfigResponse struct {
	Services struct {
		Auth struct {
			ClientSecret string `json:"clientSecret"`
		} `json:"auth"`
		CA struct {
			CAFingerprint string `json:"caFingerprint"`
		} `json:"ca"`
	} `json:"services"`
}

// FetchCAConfig GETs the CA config JSON from url and extracts the OAuth client
// secret and step-ca root fingerprint. Error text never includes the body.
func FetchCAConfig(ctx context.Context, c *http.Client, url string) (CAConfig, error) {
	if c == nil {
		c = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return CAConfig{}, fmt.Errorf("error building CA config request: %w", err)
	}
	resp, err := c.Do(req)
	if err != nil {
		return CAConfig{}, fmt.Errorf("error fetching CA config: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	if resp.StatusCode != http.StatusOK {
		return CAConfig{}, fmt.Errorf("error fetching CA config: unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return CAConfig{}, fmt.Errorf("error reading CA config: %w", err)
	}
	var parsed caConfigResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return CAConfig{}, errors.New("error parsing CA config: invalid JSON")
	}
	out := CAConfig{
		ClientSecret: parsed.Services.Auth.ClientSecret,
		Fingerprint:  parsed.Services.CA.CAFingerprint,
	}
	if out.ClientSecret == "" || out.Fingerprint == "" {
		return CAConfig{}, errors.New("CA config is missing services.auth.clientSecret or services.ca.caFingerprint")
	}
	return out, nil
}
