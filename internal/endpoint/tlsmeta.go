package endpoint

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// TLS handshake metadata from a reassembled TCP stream: the ClientHello's
// SNI and JA4, and the subject and issuer of the server's first
// certificate. A TLS 1.3 server encrypts its Certificate message, so the
// subject is known only for TLS 1.2 and older; a TLS 1.3 handshake gets
// none (it is never guessed).
//
// JA4 (TLS client fingerprinting) is implemented from the FoxIO
// specification technical_details/JA4.md, which is BSD 3-Clause; see
// THIRD_PARTY_NOTICES. JA4 is a trademark of FoxIO. Only JA4 is computed
// here: the other JA4+ methods are under a different licence and are out
// of scope for AgentDFIR.

// tlsCur reads TLS vectors; any read past the end sets bad and yields zero.
type tlsCur struct {
	b   []byte
	bad bool
}

func (c *tlsCur) bytes(n int) []byte {
	if n < 0 || n > len(c.b) {
		c.bad, c.b = true, nil
		return nil
	}
	v := c.b[:n]
	c.b = c.b[n:]
	return v
}

func (c *tlsCur) uint(n int) int {
	v := 0
	for _, x := range c.bytes(n) {
		v = v<<8 | int(x)
	}
	return v
}

func (c *tlsCur) vec(lenBytes int) *tlsCur { return &tlsCur{b: c.bytes(c.uint(lenBytes))} }

func (c *tlsCur) u16s() []uint16 {
	var out []uint16
	for len(c.b) >= 2 {
		out = append(out, uint16(c.uint(2)))
	}
	return out
}

// tlsHandshakes walks the TLS records at the start of a stream direction
// and calls fn for each complete handshake message, until fn returns false
// or a non-handshake record starts. done is false while more bytes could
// still complete a message.
func tlsHandshakes(data []byte, fn func(typ byte, body []byte) bool) (done bool) {
	var hs []byte
	for {
		for len(hs) >= 4 {
			n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if len(hs) < 4+n {
				break
			}
			if !fn(hs[0], hs[4:4+n]) {
				return true
			}
			hs = hs[4+n:]
		}
		if len(data) < 5 {
			return false
		}
		if data[0] != 0x16 {
			return true
		}
		n := int(data[3])<<8 | int(data[4])
		if len(data) < 5+n {
			return false
		}
		hs = append(hs, data[5:5+n]...)
		data = data[5+n:]
	}
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// parseClientHello returns the SNI and the JA4 of a ClientHello body.
func parseClientHello(body []byte) (sni, ja4 string, ok bool) {
	c := &tlsCur{b: body}
	legacy := uint16(c.uint(2))
	c.bytes(32)
	c.vec(1)
	ciphers := c.vec(2).u16s()
	c.vec(1)
	var exts, sigs, versions []uint16
	var alpn []byte
	if len(c.b) > 0 {
		ec := c.vec(2)
		for len(ec.b) > 0 && !ec.bad {
			typ, data := uint16(ec.uint(2)), ec.vec(2)
			exts = append(exts, typ)
			switch typ {
			case 0: // server_name: list of (type, name)
				l := data.vec(2)
				if l.uint(1) == 0 {
					sni = string(l.vec(2).b)
				}
			case 13: // signature_algorithms
				sigs = data.vec(2).u16s()
			case 16: // ALPN: list of 8-bit-length names; the first one counts
				alpn = data.vec(2).vec(1).b
			case 43: // supported_versions
				versions = data.vec(1).u16s()
			}
		}
		c.bad = c.bad || ec.bad
	}
	if c.bad {
		return "", "", false
	}
	return sni, ja4String('t', legacy, ciphers, exts, sigs, versions, alpn), true
}

// ja4String builds JA4_a _ JA4_b _ JA4_c per JA4.md: GREASE ignored
// everywhere; version from supported_versions when present; ciphers and
// extensions sorted, SNI (0000) and ALPN (0010) left out of the extension
// hash; signature algorithms in their original order.
func ja4String(proto byte, legacy uint16, ciphers, exts, sigs, versions []uint16, alpn []byte) string {
	drop := func(l []uint16, skip ...uint16) []string {
		var out []string
	next:
		for _, v := range l {
			if isGREASE(v) {
				continue
			}
			for _, s := range skip {
				if v == s {
					continue next
				}
			}
			out = append(out, fmt.Sprintf("%04x", v))
		}
		return out
	}
	ver := legacy
	if vs := drop(versions); len(vs) > 0 {
		sort.Strings(vs)
		fmt.Sscanf(vs[len(vs)-1], "%x", &ver)
	}
	vname := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2",
		0xfeff: "d1", 0xfefd: "d2", 0xfefc: "d3"}[ver]
	if vname == "" {
		vname = "00"
	}
	sniFlag := byte('i')
	for _, e := range exts {
		if e == 0 {
			sniFlag = 'd'
		}
	}
	alnum := func(b byte) bool { return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' }
	a := "00"
	if n := len(alpn); n > 0 {
		if alnum(alpn[0]) && alnum(alpn[n-1]) {
			a = string([]byte{alpn[0], alpn[n-1]})
		} else {
			h := hex.EncodeToString(alpn)
			a = h[:1] + h[len(h)-1:]
		}
	}
	cs, es := drop(ciphers), drop(exts)
	hash := func(s string, empty bool) string {
		if empty {
			return "000000000000"
		}
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])[:12]
	}
	sort.Strings(cs)
	sortedExts := drop(exts, 0, 16)
	sort.Strings(sortedExts)
	cText := strings.Join(sortedExts, ",")
	if sg := drop(sigs); len(sg) > 0 {
		cText += "_" + strings.Join(sg, ",")
	}
	return fmt.Sprintf("%c%s%c%02d%02d%s_%s_%s", proto, vname, sniFlag, min(len(cs), 99), min(len(es), 99), a,
		hash(strings.Join(cs, ","), len(cs) == 0), hash(cText, len(sortedExts) == 0))
}

// serverHelloIsTLS13 reports a ServerHello that selected TLS 1.3 through
// supported_versions.
func serverHelloIsTLS13(body []byte) bool {
	c := &tlsCur{b: body}
	c.bytes(2 + 32)
	c.vec(1)
	c.bytes(3)
	ec := c.vec(2)
	for len(ec.b) > 0 && !ec.bad {
		typ, data := ec.uint(2), ec.vec(2)
		if typ == 43 && data.uint(2) == 0x0304 {
			return true
		}
	}
	return false
}

// certificateNames parses the first certificate of a TLS 1.2 Certificate
// message with crypto/x509 and returns its subject and issuer in the
// Suricata EVE layout ("C=US, O=Example, CN=host"), RDNs in encoded order.
func certificateNames(body []byte) (subject, issuer string, ok bool) {
	c := &tlsCur{b: body}
	first := c.vec(3).vec(3).b
	if c.bad || len(first) == 0 {
		return "", "", false
	}
	cert, err := x509.ParseCertificate(first)
	if err != nil {
		return "", "", false
	}
	return dnString(cert.RawSubject), dnString(cert.RawIssuer), true
}

var dnShort = map[string]string{"2.5.4.6": "C", "2.5.4.8": "ST", "2.5.4.7": "L", "2.5.4.10": "O", "2.5.4.11": "OU",
	"2.5.4.3": "CN", "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}

func dnString(raw []byte) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return ""
	}
	var parts []string
	for _, rdn := range seq {
		for _, atv := range rdn {
			k := dnShort[atv.Type.String()]
			if k == "" {
				k = atv.Type.String()
			}
			parts = append(parts, k+"="+fmt.Sprint(atv.Value))
		}
	}
	return strings.Join(parts, ", ")
}

// emitTLS emits the stream's handshake record.
func (a *pcapAsm) emitTLS(s *tcpStream) {
	r := a.streamRecord(s, s.pkt, s.time)
	r.Operation, r.DestHost = "TLS", normName(s.sni)
	alias(&r, "tls.sni", s.sni)
	alias(&r, "tls.ja4", s.ja4)
	if !s.tls13 {
		alias(&r, "tls.subject", s.subject)
		alias(&r, "tls.issuerdn", s.issuer)
	}
	r.SetRaw("app_proto", "tls")
	a.tcpFields(&r, s)
	a.emit(r)
}

func (a *pcapAsm) parseTLS(s *tcpStream, dir int) {
	h := &s.half[dir]
	if len(h.data) < h.retry {
		return
	}
	done := tlsHandshakes(h.data, func(typ byte, body []byte) bool {
		switch {
		case dir == 0 && typ == 1:
			var ok bool
			if s.sni, s.ja4, ok = parseClientHello(body); !ok {
				a.notes["malformed TLS ClientHellos"]++
			}
			return false
		case dir == 1 && typ == 2:
			s.tls13 = serverHelloIsTLS13(body)
			return !s.tls13 // TLS 1.3 encrypts the certificate
		case dir == 1 && typ == 11:
			s.subject, s.issuer, _ = certificateNames(body)
			return false
		}
		return true
	})
	if !done && len(h.data) > pcapMaxMessage {
		a.capHit("message")
		done = true
	}
	if done {
		s.tlsDone[dir], h.data = true, nil
	} else {
		h.retry = len(h.data) + len(h.data)/8 + 1 // walk again after 1/8 more bytes, not on every segment
	}
}
