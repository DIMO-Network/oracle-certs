package certlib

import (
	"crypto/ecdsa"
	"errors"
	"fmt"
	"strings"

	"github.com/ethereum/go-ethereum/crypto"
)

// ParseWalletKey parses a hex secp256k1 private key. Surrounding whitespace and
// an optional 0x prefix are accepted. Error text never includes the input.
func ParseWalletKey(s string) (*ecdsa.PrivateKey, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "0x")
	if len(s) != 64 {
		return nil, fmt.Errorf("wallet key must be 64 hex characters, got %d", len(s))
	}
	key, err := crypto.HexToECDSA(s)
	if err != nil {
		return nil, errors.New("wallet key is not a valid hex secp256k1 key")
	}
	return key, nil
}
