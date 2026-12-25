//go:build interop

package sv2

import "github.com/btcsuite/btcd/btcec/v2"

// EncodeAuthoritySecret is only for provisioning the disposable SRI fixture.
func EncodeAuthoritySecret(key *btcec.PrivateKey) string { return base58Check(key.Serialize()) }
