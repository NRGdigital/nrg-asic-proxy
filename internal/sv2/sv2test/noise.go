package sv2test

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"sync"

	"github.com/NRGdigital/nrg-asic-proxy/internal/sv2"
	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ellswift"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"golang.org/x/crypto/chacha20poly1305"
)

// Keep the responder independent of the client's handshake and record layer
// so the in-process pool can catch transcript, key order and nonce mistakes.
func respond(rw io.ReadWriter, authority *btcec.PrivateKey, from, until uint32, badSignature bool) (*wire, error) {
	var remote [64]byte
	if _, err := io.ReadFull(rw, remote[:]); err != nil {
		return nil, err
	}
	e, ephemeral, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	defer e.Zero()
	s, static, err := ellswift.EllswiftCreate()
	if err != nil {
		return nil, err
	}
	defer s.Zero()

	// Certificate v0 signs the 10-byte header and the static x-only key.
	var cert [74]byte
	binary.LittleEndian.PutUint32(cert[2:6], from)
	binary.LittleEndian.PutUint32(cert[6:10], until)
	digest := sha256.Sum256(append(cert[:10:10], schnorr.SerializePubKey(s.PubKey())...))
	var aux [32]byte
	if _, err := rand.Read(aux[:]); err != nil {
		return nil, err
	}
	sig, err := schnorr.Sign(authority, digest[:], schnorr.CustomNonce(aux))
	if err != nil {
		return nil, err
	}
	copy(cert[10:], sig.Serialize())
	if badSignature {
		cert[10] ^= 1
	}

	ck := sha256.Sum256([]byte("Noise_NX_Secp256k1+EllSwift_ChaChaPoly_SHA256"))
	h := sha256.Sum256(ck[:])
	mix := func(data []byte) { h = sha256.Sum256(append(h[:], data...)) }
	mix(remote[:])
	mix(nil) // first message has an empty payload
	mix(ephemeral[:])

	// Each DH mixes a new key and resets the handshake nonce to zero.
	reply := append([]byte(nil), ephemeral[:]...)
	seal := func(priv *btcec.PrivateKey, local [64]byte, payload []byte) error {
		secret, err := ellswift.V2Ecdh(priv, remote, local, false)
		if err != nil {
			return err
		}
		keys, err := hkdf.Key(sha256.New, secret[:], ck[:], "", 64)
		if err != nil {
			return err
		}
		copy(ck[:], keys[:32])
		aead, err := chacha20poly1305.New(keys[32:])
		if err != nil {
			return err
		}
		ct := aead.Seal(nil, make([]byte, aead.NonceSize()), payload, h[:])
		mix(ct)
		reply = append(reply, ct...)
		return nil
	}
	if err := seal(e, ephemeral, static[:]); err != nil {
		return nil, err
	}
	if err := seal(s, static, cert[:]); err != nil {
		return nil, err
	}
	if err := writeFull(rw, reply); err != nil {
		return nil, err
	}
	keys, err := hkdf.Key(sha256.New, nil, ck[:], "", 64)
	if err != nil {
		return nil, err
	}
	in, err := chacha20poly1305.New(keys[:32])
	if err != nil {
		return nil, err
	}
	out, err := chacha20poly1305.New(keys[32:])
	if err != nil {
		return nil, err
	}
	return &wire{rw: rw, in: in, out: out}, nil
}

func writeFull(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

const maxChunk = 65535 - chacha20poly1305.Overhead

// One reader per connection. The pool and tests can send concurrently.
type wire struct {
	rw      io.ReadWriter
	writeMu sync.Mutex
	in, out cipher.AEAD
	rx, tx  uint64
}

func nonce(seq uint64) []byte {
	var n [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(n[4:], seq)
	return n[:]
}

func (w *wire) read() (sv2.Message, error) {
	var frame []byte
	readChunk := func(size int) error {
		if w.rx == math.MaxUint64 {
			return errors.New("sv2test: read nonce exhausted")
		}
		ct := make([]byte, size+w.in.Overhead())
		if _, err := io.ReadFull(w.rw, ct); err != nil {
			return err
		}
		var err error
		frame, err = w.in.Open(frame, nonce(w.rx), ct, nil)
		if err == nil {
			w.rx++
		}
		return err
	}
	if err := readChunk(6); err != nil {
		return nil, err
	}
	length := int(frame[3]) | int(frame[4])<<8 | int(frame[5])<<16
	for length > 0 {
		size := min(length, maxChunk)
		if err := readChunk(size); err != nil {
			return nil, err
		}
		length -= size
	}
	return sv2.UnmarshalFrame(frame)
}

func (w *wire) write(msg sv2.Message) error {
	frame, err := sv2.MarshalFrame(msg)
	if err != nil {
		return err
	}
	w.writeMu.Lock()
	defer w.writeMu.Unlock()
	var ct []byte
	// The 6-byte header is always encrypted separately from payload chunks.
	for size := 6; len(frame) > 0; size = min(len(frame), maxChunk) {
		if w.tx == math.MaxUint64 {
			return errors.New("sv2test: write nonce exhausted")
		}
		ct = w.out.Seal(ct, nonce(w.tx), frame[:size], nil)
		w.tx++
		frame = frame[size:]
	}
	return writeFull(w.rw, ct)
}
