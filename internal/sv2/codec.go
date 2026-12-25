package sv2

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"reflect"
)

// HeaderSize is the size of the plaintext SV2 frame header (U16, U8, U24).
const HeaderSize = 6

// ErrUnknownExtension distinguishes messages to discard at the connection
// endpoint (§3.4.2) from protocol errors in the core message set.
var ErrUnknownExtension = errors.New("sv2: unknown extension")

// MarshalFrame returns one complete, unencrypted frame.
func MarshalFrame(m Message) ([]byte, error) {
	if m == nil || reflect.ValueOf(m).IsNil() {
		return nil, errors.New("sv2: nil message")
	}
	c := codec{buf: make([]byte, HeaderSize, 64)}
	id := m.fields(&c)
	if c.err != nil {
		return nil, fmt.Errorf("sv2: encode %T: %w", m, c.err)
	}
	n := len(c.buf) - HeaderSize
	if n > 0xffffff {
		return nil, errors.New("sv2: payload exceeds U24")
	}
	binary.LittleEndian.PutUint16(c.buf, frameExtension(id))
	c.buf[2] = id
	c.buf[3], c.buf[4], c.buf[5] = byte(n), byte(n>>8), byte(n>>16)
	return c.buf, nil
}

// UnmarshalFrame consumes exactly one unencrypted core frame. No extension
// TLVs are negotiated. The decoded message owns its variable-length data.
func UnmarshalFrame(frame []byte) (Message, error) {
	if len(frame) < HeaderSize {
		return nil, io.ErrUnexpectedEOF
	}
	n := int(frame[3]) | int(frame[4])<<8 | int(frame[5])<<16
	if n != len(frame)-HeaderSize {
		return nil, errors.New("sv2: incorrect frame length")
	}
	ext, id := binary.LittleEndian.Uint16(frame), frame[2]
	if ext&0x7fff != 0 {
		return nil, ErrUnknownExtension
	}
	m := newMessage(id)
	if m == nil {
		return nil, fmt.Errorf("sv2: unknown message type %#02x", id)
	}
	if ext != frameExtension(id) {
		return nil, fmt.Errorf("sv2: invalid channel bit for %T", m)
	}
	c := codec{buf: frame[HeaderSize:], reading: true}
	m.fields(&c)
	if c.err != nil {
		return nil, fmt.Errorf("sv2: decode %T: %w", m, c.err)
	}
	if len(c.buf) != 0 {
		return nil, fmt.Errorf("sv2: trailing bytes in %T", m)
	}
	return m, nil
}

// codec appends to buf for writes or consumes its prefix for reads. It
// records errors while the message walks its fields in specification order.
type codec struct {
	buf     []byte
	reading bool
	err     error
}

func (c *codec) take(n int) []byte {
	if c.err != nil {
		return nil
	}
	if n > len(c.buf) {
		c.err = io.ErrUnexpectedEOF
		return nil
	}
	p := c.buf[:n]
	c.buf = c.buf[n:]
	return p
}

func (c *codec) u8(v *byte) {
	if !c.reading {
		c.buf = append(c.buf, *v)
	} else if p := c.take(1); p != nil {
		*v = p[0]
	}
}

func (c *codec) u16(v *uint16) {
	if !c.reading {
		c.buf = binary.LittleEndian.AppendUint16(c.buf, *v)
	} else if p := c.take(2); p != nil {
		*v = binary.LittleEndian.Uint16(p)
	}
}

func (c *codec) u32(v *uint32) {
	if !c.reading {
		c.buf = binary.LittleEndian.AppendUint32(c.buf, *v)
	} else if p := c.take(4); p != nil {
		*v = binary.LittleEndian.Uint32(p)
	}
}

func (c *codec) u64(v *uint64) {
	if !c.reading {
		c.buf = binary.LittleEndian.AppendUint64(c.buf, *v)
	} else if p := c.take(8); p != nil {
		*v = binary.LittleEndian.Uint64(p)
	}
}

func (c *codec) f32(v *float32) {
	bits := math.Float32bits(*v)
	c.u32(&bits)
	// Positive infinity, NaNs and all encodings with the sign bit set
	// (including negative zero) are invalid SV2 hash rates.
	if bits >= 0x7f800000 {
		c.err = errors.New("invalid F32")
	} else if c.reading {
		*v = math.Float32frombits(bits)
	}
}

func (c *codec) hash(v *[32]byte) {
	if !c.reading {
		c.buf = append(c.buf, v[:]...)
	} else {
		copy(v[:], c.take(32))
	}
}

func (c *codec) flag(v *bool) {
	var b byte
	if *v {
		b = 1
	}
	c.u8(&b)
	if c.reading {
		*v = b&1 != 0
	} // §3.1 reserves the other seven bits.
}

// count enforces the declared bound before narrowing a length or allocating
// a slice. Only U8 and U16 length prefixes occur in these messages.
func (c *codec) count(n, max int) int {
	if n > max {
		c.err = fmt.Errorf("length %d exceeds %d", n, max)
		return 0
	}
	if max <= 255 {
		b := byte(n)
		c.u8(&b)
		n = int(b)
	} else {
		s := uint16(n)
		c.u16(&s)
		n = int(s)
	}
	if n > max {
		c.err = fmt.Errorf("length %d exceeds %d", n, max)
		return 0
	}
	return n
}

func (c *codec) blob(v *[]byte, max int) {
	n := c.count(len(*v), max)
	if n == 0 {
		return
	}
	if c.reading {
		*v = bytes.Clone(c.take(n))
	} else {
		c.buf = append(c.buf, (*v)...)
	}
}

func (c *codec) str(v *string) {
	n := c.count(len(*v), 255)
	if n == 0 {
		return
	}
	if c.reading {
		*v = string(c.take(n))
	} else {
		c.buf = append(c.buf, (*v)...)
	}
	for i := 0; i < len(*v); i++ {
		if (*v)[i] < 0x20 || (*v)[i] > 0x7e {
			c.err = errors.New("STR0_255 requires printable ASCII")
			return
		}
	}
}

func (c *codec) option(v **uint32) {
	n := 0
	if *v != nil {
		n = 1
	}
	if c.count(n, 1) == 1 {
		if c.reading {
			*v = new(uint32)
		}
		c.u32(*v)
	}
}

func (c *codec) hashes(v *[][32]byte) {
	n := c.count(len(*v), 255)
	if n == 0 {
		return
	}
	if c.reading {
		if n > len(c.buf)/32 {
			c.err = io.ErrUnexpectedEOF
			return
		}
		*v = make([][32]byte, n)
	}
	for i := range *v {
		c.hash(&(*v)[i])
	}
}

func (c *codec) ids(v *[]uint32) {
	n := c.count(len(*v), 65535)
	if n == 0 {
		return
	}
	if c.reading {
		if n > len(c.buf)/4 {
			c.err = io.ErrUnexpectedEOF
			return
		}
		*v = make([]uint32, n)
	}
	for i := range *v {
		c.u32(&(*v)[i])
	}
}
