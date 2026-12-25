// Package sv2 implements the Stratum V2 upstream transport (owned by Codex Task A).
// deps.go pins the vetted crypto dependencies; do not delete.
package sv2

import (
	_ "github.com/btcsuite/btcd/btcec/v2"
	_ "github.com/btcsuite/btcd/btcec/v2/ellswift"
	_ "github.com/btcsuite/btcd/btcec/v2/schnorr"
	_ "golang.org/x/crypto/chacha20poly1305"
)
