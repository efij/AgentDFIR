package endpoint

import (
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"strings"
)

// mmh3x86_32 is MurmurHash3 x86 32-bit, written from the algorithm that
// Austin Appleby placed in the public domain (smhasher MurmurHash3.cpp).
func mmh3x86_32(data []byte, seed uint32) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	h := seed
	n := len(data) &^ 3
	for i := 0; i < n; i += 4 {
		k := binary.LittleEndian.Uint32(data[i:])
		k = bits.RotateLeft32(k*c1, 15) * c2
		h = bits.RotateLeft32(h^k, 13)*5 + 0xe6546b64
	}
	var k uint32
	switch len(data) & 3 {
	case 3:
		k ^= uint32(data[n+2]) << 16
		fallthrough
	case 2:
		k ^= uint32(data[n+1]) << 8
		fallthrough
	case 1:
		k ^= uint32(data[n])
		h ^= bits.RotateLeft32(k*c1, 15) * c2
	}
	h ^= uint32(len(data))
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	return h ^ h>>16
}

// faviconHash is Shodan's http.favicon.hash: the signed MurmurHash3 x86
// 32-bit (seed 0) of the body's base64 in Python's base64.encodebytes
// layout, a newline after every 76 characters and after the last line.
func faviconHash(body []byte) int32 {
	enc := base64.StdEncoding.EncodeToString(body)
	var b strings.Builder
	for len(enc) > 76 {
		b.WriteString(enc[:76])
		b.WriteByte('\n')
		enc = enc[76:]
	}
	if enc != "" {
		b.WriteString(enc)
		b.WriteByte('\n')
	}
	return int32(mmh3x86_32([]byte(b.String()), 0))
}
