package ber

import (
	"fmt"
	"io"
)

const (
	TagBoolean     byte = 0x01
	TagInteger     byte = 0x02
	TagOctetString byte = 0x04
	TagEnumerated  byte = 0x0a
	TagSequence    byte = 0x30
	TagSet         byte = 0x31

	ClassApplication byte = 0x40
	ClassContext     byte = 0x80
	Constructed      byte = 0x20
)

const maxMessageSize = 1 << 24

func Encode(tag byte, content []byte) []byte {
	out := make([]byte, 0, len(content)+5)
	out = append(out, tag)
	out = append(out, lengthBytes(len(content))...)
	out = append(out, content...)
	return out
}

func lengthBytes(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf [8]byte
	i := len(buf)
	for v := n; v > 0; v >>= 8 {
		i--
		buf[i] = byte(v)
	}
	out := make([]byte, 0, len(buf)-i+1)
	out = append(out, byte(0x80|(len(buf)-i)))
	return append(out, buf[i:]...)
}

func EncodeInt(tag byte, value int64) []byte {
	if value == 0 {
		return Encode(tag, []byte{0x00})
	}
	negative := value < 0
	v := value
	var tmp [8]byte
	i := len(tmp)
	for v != 0 && v != -1 {
		i--
		tmp[i] = byte(v)
		v >>= 8
	}
	body := tmp[i:]
	if negative {
		if len(body) == 0 || body[0]&0x80 == 0 {
			body = append([]byte{0xff}, body...)
		}
	} else if body[0]&0x80 != 0 {
		body = append([]byte{0x00}, body...)
	}
	return Encode(tag, body)
}

func DecodeInt(content []byte) (int64, error) {
	if len(content) == 0 || len(content) > 8 {
		return 0, fmt.Errorf("ber: invalid integer content of %d bytes", len(content))
	}
	var v int64
	if content[0]&0x80 != 0 {
		v = -1
	}
	for _, b := range content {
		v = v<<8 | int64(b)
	}
	return v, nil
}

func Split(data []byte) (byte, []byte, error) {
	tag, content, consumed, err := splitAt(data)
	if err != nil {
		return 0, nil, err
	}
	if consumed != len(data) {
		return 0, nil, fmt.Errorf("ber: %d trailing bytes after element", len(data)-consumed)
	}
	return tag, content, nil
}

func splitAt(data []byte) (byte, []byte, int, error) {
	if len(data) < 2 {
		return 0, nil, 0, fmt.Errorf("ber: short encoding of %d bytes", len(data))
	}
	tag := data[0]
	length, header, err := decodeLength(data[1:])
	if err != nil {
		return 0, nil, 0, err
	}
	total := 1 + header + length
	if total > len(data) {
		return 0, nil, 0, fmt.Errorf("ber: declared length %d exceeds %d available bytes", length, len(data)-1-header)
	}
	return tag, data[1+header : 1+header+length], total, nil
}

func decodeLength(data []byte) (int, int, error) {
	if len(data) == 0 {
		return 0, 0, fmt.Errorf("ber: missing length octet")
	}
	first := data[0]
	if first < 0x80 {
		return int(first), 1, nil
	}
	count := int(first & 0x7f)
	if count == 0 {
		return 0, 0, fmt.Errorf("ber: indefinite length is not supported")
	}
	if count > 4 {
		return 0, 0, fmt.Errorf("ber: length of %d octets is too large", count)
	}
	if count >= len(data) {
		return 0, 0, fmt.Errorf("ber: truncated long-form length")
	}
	v := 0
	for _, b := range data[1 : 1+count] {
		v = v<<8 | int(b)
	}
	return v, count + 1, nil
}

type Reader struct {
	r io.Reader
}

func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

func (r *Reader) Read() (byte, []byte, error) {
	var one [1]byte
	if _, err := io.ReadFull(r.r, one[:]); err != nil {
		return 0, nil, err
	}
	tag := one[0]
	length, header, err := readLength(r.r)
	if err != nil {
		return 0, nil, err
	}
	if header+length > maxMessageSize {
		return 0, nil, fmt.Errorf("ber: element of %d bytes exceeds the %d byte limit", header+length, maxMessageSize)
	}
	value := make([]byte, length)
	if _, err := io.ReadFull(r.r, value); err != nil {
		return 0, nil, err
	}
	return tag, value, nil
}

func readLength(r io.Reader) (int, int, error) {
	var one [1]byte
	if _, err := io.ReadFull(r, one[:]); err != nil {
		return 0, 0, err
	}
	first := one[0]
	if first < 0x80 {
		return int(first), 1, nil
	}
	count := int(first & 0x7f)
	if count == 0 {
		return 0, 0, fmt.Errorf("ber: indefinite length is not supported")
	}
	if count > 4 {
		return 0, 0, fmt.Errorf("ber: length of %d octets is too large", count)
	}
	buf := make([]byte, count)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, 0, err
	}
	v := 0
	for _, b := range buf {
		v = v<<8 | int(b)
	}
	return v, count + 1, nil
}

type Walker struct {
	data []byte
	pos  int
}

func NewWalker(data []byte) *Walker {
	return &Walker{data: data}
}

func (w *Walker) Done() bool {
	return w.pos >= len(w.data)
}

func (w *Walker) Next() (byte, []byte, error) {
	tag, content, consumed, err := splitAt(w.data[w.pos:])
	if err != nil {
		return 0, nil, err
	}
	w.pos += consumed
	return tag, content, nil
}

func (w *Walker) Integer() (int64, error) {
	tag, content, err := w.Next()
	if err != nil {
		return 0, err
	}
	if tag != TagInteger && tag != TagEnumerated {
		return 0, fmt.Errorf("ber: expected integer or enumerated, got tag 0x%02x", tag)
	}
	return DecodeInt(content)
}

func (w *Walker) OctetString() (string, error) {
	tag, content, err := w.Next()
	if err != nil {
		return "", err
	}
	if tag != TagOctetString {
		return "", fmt.Errorf("ber: expected octet string, got tag 0x%02x", tag)
	}
	return string(content), nil
}
