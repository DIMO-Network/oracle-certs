package certlib

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

func TestParseWalletKey(t *testing.T) {
	key, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hexKey := crypto.FromECDSA(key)
	h := hex.EncodeToString(hexKey)
	want := crypto.PubkeyToAddress(key.PublicKey)
	for _, in := range []string{"0x" + h, h + "\n", "  " + h + " ", h} {
		got, err := ParseWalletKey(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if crypto.PubkeyToAddress(got.PublicKey) != want {
			t.Fatalf("address mismatch for %q", in)
		}
	}
	for _, bad := range []string{"abc", "", h + "00", strings.Repeat("zz", 32)} {
		_, err := ParseWalletKey(bad)
		if err == nil {
			t.Fatalf("expected error for %q", bad)
		}
		if bad != "" && strings.Contains(err.Error(), bad) {
			t.Fatalf("error echoes input: %v", err)
		}
	}
}
