package sv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NRGdigital/nrg-asic-proxy/internal/transport"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var errAuthority = errors.New("sv2: invalid authority key")

// EncodeAuthorityKey encodes a pool's x-only public key with the v1 LE prefix.
func EncodeAuthorityKey(pub *btcec.PublicKey) string {
	return base58Check(append([]byte{1, 0}, schnorr.SerializePubKey(pub)...))
}

func base58Check(body []byte) string {
	checksum := transport.DoubleSHA256(body)
	b := append(body, checksum[:4]...)
	n := new(big.Int).SetBytes(b)
	base, rem := big.NewInt(58), new(big.Int)
	var digits []byte
	for n.Sign() != 0 {
		n.QuoRem(n, base, rem)
		digits = append(digits, alphabet[rem.Int64()])
	}
	for _, v := range b {
		if v != 0 {
			break
		}
		digits = append(digits, alphabet[0])
	}
	slices.Reverse(digits)
	return string(digits)
}

// DecodeAuthorityKey verifies SV2 Base58Check and parses the BIP-340 key.
func DecodeAuthorityKey(key string) (*btcec.PublicKey, error) {
	if len(key) != 51 || key[0] == '1' {
		return nil, errAuthority
	}
	n, base := new(big.Int), big.NewInt(58)
	for i := range len(key) {
		d := strings.IndexByte(alphabet, key[i])
		if d < 0 {
			return nil, errAuthority
		}
		n.Mul(n, base).Add(n, big.NewInt(int64(d)))
	}
	b := n.Bytes()
	if len(b) != 38 || binary.LittleEndian.Uint16(b) != 1 {
		return nil, errAuthority
	}
	sum := transport.DoubleSHA256(b[:34])
	if !bytes.Equal(sum[:4], b[34:]) {
		return nil, errAuthority
	}
	pub, err := schnorr.ParsePubKey(b[2:34])
	if err != nil {
		return nil, errAuthority
	}
	return pub, nil
}

type endpoint struct {
	addr, host string
	port       uint16
	authority  *btcec.PublicKey
}

func parseEndpoint(raw string) (endpoint, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "stratum2+tcp" || u.Hostname() == "" || len(u.Hostname()) > 255 ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" {
		return endpoint{}, errors.New("sv2: expected stratum2+tcp://host:port/authority")
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 {
		return endpoint{}, errors.New("sv2: invalid port")
	}
	pub, err := DecodeAuthorityKey(strings.TrimPrefix(u.Path, "/"))
	if err != nil {
		return endpoint{}, err
	}
	return endpoint{u.Host, u.Hostname(), uint16(port), pub}, nil
}

// v0 certifies only a responder static key. There is no additional usage
// byte on the wire. The key encoding version (1) is unrelated to this version.
func verifyCertificate(authority *btcec.PublicKey, static [64]byte, cert []byte, now time.Time) error {
	if len(cert) != 74 || binary.LittleEndian.Uint16(cert) != 0 {
		return errors.New("sv2: unsupported certificate format")
	}
	from := int64(binary.LittleEndian.Uint32(cert[2:]))
	until := int64(binary.LittleEndian.Uint32(cert[6:]))
	if now.Unix() < from || now.Unix() > until {
		return errors.New("sv2: certificate outside validity window")
	}
	var u, t btcec.FieldVal
	u.SetByteSlice(static[:32])
	t.SetByteSlice(static[32:])
	x, err := ellswift.XSwiftEC(u.Normalize(), t.Normalize())
	if err != nil {
		return err
	}
	var signed [42]byte
	copy(signed[:10], cert[:10])
	x.PutBytesUnchecked(signed[10:])
	digest := sha256.Sum256(signed[:])
	sig, err := schnorr.ParseSignature(cert[10:])
	if err != nil || !sig.Verify(digest[:], authority) {
		return errors.New("sv2: invalid certificate signature")
	}
	return nil
}
