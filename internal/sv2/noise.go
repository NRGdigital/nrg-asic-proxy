package sv2

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	protocolName = "Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256"
	macSize      = chacha20poly1305.Overhead
	maxChunk     = 65535 - macSize
)

// SV2 section 4.4.2 binds BOTH encodings in initiator-first order to
// the shared X coordinate. Use the digest bytes directly, without reversal.
func sharedSecret(priv *btcec.PrivateKey, remote, local [64]byte, initiating bool) ([32]byte, error) {
	secret, err := ellswift.V2Ecdh(priv, remote, local, initiating)
	if err != nil {
		return [32]byte{}, err
	}
	return *secret, nil
}

type handshake struct {
	ck, h [32]byte
}

func (hs *handshake) mixHash(data []byte) {
	hs.h = sha256.Sum256(append(hs.h[:], data...))
}

// MixKey installs a fresh handshake key with nonce zero for each DH token.
func (hs *handshake) decrypt(secret [32]byte, ciphertext []byte) ([]byte, error) {
	keys, err := hkdf.Key(sha256.New, secret[:], hs.ck[:], "", 64)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	copy(hs.ck[:], keys)
	aead, err := chacha20poly1305.New(keys[32:])
	if err != nil {
		return nil, err
	}
	var nonce [12]byte
	plain, err := aead.Open(nil, nonce[:], ciphertext, hs.h[:])
	if err != nil {
		return nil, err
	}
	hs.mixHash(ciphertext)
	return plain, nil
}

// initiate performs -> e, <- e ee s es. Only the NX exchanges have fixed
// lengths. No SetupConnection data may leave until the certificate verifies.
func initiate(rw io.ReadWriter, authority *btcec.PublicKey, now func() time.Time) (*noiseConn, error) {
	priv, local, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	defer priv.Zero()
	hs := handshake{ck: sha256.Sum256([]byte(protocolName))}
	defer clear(hs.ck[:])
	hs.h = sha256.Sum256(hs.ck[:]) // empty prologue
	hs.mixHash(local[:])
	hs.mixHash(nil) // empty first payload
	if err = writeAll(rw, local[:]); err != nil {
		return nil, err
	}
	var reply [234]byte
	if _, err = io.ReadFull(rw, reply[:]); err != nil {
		return nil, err
	}
	hs.mixHash(reply[:64])
	ee, err := sharedSecret(priv, [64]byte(reply[:64]), local, true)
	if err != nil {
		return nil, err
	}
	static, err := hs.decrypt(ee, reply[64:144])
	if err != nil {
		return nil, fmt.Errorf("sv2: Noise static key: %w", err)
	}
	es, err := sharedSecret(priv, [64]byte(static), local, true)
	if err != nil {
		return nil, err
	}
	cert, err := hs.decrypt(es, reply[144:])
	if err != nil {
		return nil, fmt.Errorf("sv2: Noise certificate: %w", err)
	}
	if err = verifyCertificate(authority, [64]byte(static), cert, now()); err != nil {
		return nil, err
	}
	keys, err := hkdf.Key(sha256.New, nil, hs.ck[:], "", 64)
	if err != nil {
		return nil, err
	}
	defer clear(keys)
	tx, err := chacha20poly1305.New(keys[:32])
	if err != nil {
		return nil, err
	}
	rx, err := chacha20poly1305.New(keys[32:])
	if err != nil {
		return nil, err
	}
	return &noiseConn{rw: rw, tx: direction{aead: tx}, rx: direction{aead: rx}}, nil
}

// Each direction has a single owner. SV2 defines no periodic transport
// rekey. Reserve the final Noise nonce and require a fresh handshake before
// wraparound, as SRI does.
type direction struct {
	aead    cipher.AEAD
	counter uint64
}

var errExhausted = errors.New("sv2: Noise nonce exhausted")

func (d *direction) nonce() [12]byte {
	var n [12]byte
	binary.LittleEndian.PutUint64(n[4:], d.counter)
	return n
}

func (d *direction) seal(dst, plain []byte) ([]byte, error) {
	if d.counter == math.MaxUint64 {
		return nil, errExhausted
	}
	nonce := d.nonce()
	d.counter++
	return d.aead.Seal(dst, nonce[:], plain, nil), nil
}

func (d *direction) open(ciphertext []byte) ([]byte, error) {
	if d.counter == math.MaxUint64 {
		return nil, errExhausted
	}
	nonce := d.nonce()
	plain, err := d.aead.Open(ciphertext[:0], nonce[:], ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("sv2: Noise frame: %w", err)
	}
	d.counter++
	return plain, nil
}

type noiseConn struct {
	rw     io.ReadWriter
	tx, rx direction
}

func writeAll(w io.Writer, b []byte) error {
	n, err := w.Write(b)
	if err == nil && n != len(b) {
		return io.ErrShortWrite
	}
	return err
}

// The encrypted header is the length prefix. The U24 describes plaintext,
// excluding both the header tag and the tag on each 65519-byte chunk.
func (nc *noiseConn) writeFrame(frame []byte) error {
	buf := make([]byte, 0, len(frame)+2*macSize)
	buf, err := nc.tx.seal(buf, frame[:HeaderSize])
	if err != nil {
		return err
	}
	for p := frame[HeaderSize:]; len(p) > 0; {
		n := min(len(p), maxChunk)
		buf, err = nc.tx.seal(buf, p[:n])
		if err != nil {
			return err
		}
		p = p[n:]
	}
	return writeAll(nc.rw, buf)
}

func (nc *noiseConn) readFrame() ([]byte, error) {
	var header [HeaderSize + macSize]byte
	if _, err := io.ReadFull(nc.rw, header[:]); err != nil {
		return nil, err
	}
	h, err := nc.rx.open(header[:])
	if err != nil {
		return nil, err
	}
	size := int(h[3]) | int(h[4])<<8 | int(h[5])<<16
	frame := make([]byte, HeaderSize+size+macSize)
	copy(frame, h)
	for offset := HeaderSize; size > 0; {
		n := min(size, maxChunk)
		b := frame[offset : offset+n+macSize]
		if _, err = io.ReadFull(nc.rw, b); err != nil {
			return nil, err
		}
		if _, err = nc.rx.open(b); err != nil {
			return nil, err
		}
		offset += n
		size -= n
	}
	return frame[:len(frame)-macSize], nil
}
