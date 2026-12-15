package rulepack

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const (
	nativePcapFixtures = "../../testdata/upstream/threatdefence/network/native-pcap.jsonl"
	portPcapFixtures   = "../../testdata/upstream/threatdefence/network/ports-pcap.jsonl"
)

// pcapStream is one generated TCP stream: the client's and the server's
// bytes, and optionally the length of each side's first segment.
type pcapStream struct {
	Fixture, Src, Dst, Client, Server string
	ClientFirst                       int `json:"client_first"`
	ServerFirst                       int `json:"server_first"`
}

// writeStreamPcap writes the stream as an Ethernet pcap: handshake, the
// client's segments, the server's, then both FINs.
func writeStreamPcap(t *testing.T, dir string, n int, s pcapStream) string {
	t.Helper()
	cli, srv := netip.MustParseAddrPort(s.Src), netip.MustParseAddrPort(s.Dst)
	var b bytes.Buffer
	b.Write([]byte{0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0})
	pkt := 0
	put := func(from, to netip.AddrPort, seq uint32, flags byte, data string) {
		tcp := make([]byte, 20, 20+len(data))
		binary.BigEndian.PutUint16(tcp, from.Port())
		binary.BigEndian.PutUint16(tcp[2:], to.Port())
		binary.BigEndian.PutUint32(tcp[4:], seq)
		tcp[12], tcp[13] = 5<<4, flags
		ip := make([]byte, 20, 40+len(data))
		ip[0], ip[8], ip[9] = 0x45, 64, 6
		binary.BigEndian.PutUint16(ip[2:], uint16(40+len(data)))
		copy(ip[12:], from.Addr().AsSlice())
		copy(ip[16:], to.Addr().AsSlice())
		frame := append(append(append(make([]byte, 12), 8, 0), ip...), append(tcp, data...)...)
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec, uint32(1797148800+pkt))
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(frame)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(frame)))
		b.Write(append(rec, frame...))
		pkt++
	}
	const syn, ack, fin = 0x02, 0x10, 0x01
	put(cli, srv, 1000, syn, "")
	put(srv, cli, 5000, syn|ack, "")
	send := func(from, to netip.AddrPort, seq uint32, data string, first int) uint32 {
		for len(data) > 0 {
			n := min(len(data), 60000)
			if first > 0 {
				n, first = first, 0
			}
			put(from, to, seq, ack, data[:n])
			seq, data = seq+uint32(n), data[n:]
		}
		return seq
	}
	cseq := send(cli, srv, 1001, s.Client, s.ClientFirst)
	sseq := send(srv, cli, 5001, s.Server, s.ServerFirst)
	put(cli, srv, cseq, fin|ack, "")
	put(srv, cli, sseq, fin|ack, "")
	p := filepath.Join(dir, fmt.Sprintf("%d.pcap", n))
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestNetworkPackPcapFixtures: every network rule on pcap records (native
// Suricata rules on bodies, payloads and first segment sizes; the Zeek body
// ports; the passive exposure checks) fires on a record of each positive
// stream and on no record of each negative one (one character of one
// matched value changed). The streams are written as pcaps and read by the
// real pcap reader. Relabelled as Suricata EVE or Zeek records, or as
// imported alerts, the positive records reach no such rule: those logs
// carry no bodies.
func TestNetworkPackPcapFixtures(t *testing.T) {
	_, native := networkPack(t)
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	rules, pcapRules := map[string]Rule{}, map[string]bool{}
	for _, p := range packs {
		for _, r := range p.Rules {
			rules[r.ID] = r
			// The host pack's body rule has its own fixtures (correlate.TestHostPackFixtures).
			if p.Pack == "threatdefence-network" && r.Match.Logsource != nil && r.Match.Logsource.Product == "pcap" {
				pcapRules[r.ID] = true
			}
		}
	}
	dir, seen, n := t.TempDir(), map[string]int{}, 0
	for _, file := range []string{nativePcapFixtures, portPcapFixtures} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			n++
			var s pcapStream
			if err := json.Unmarshal([]byte(line), &s); err != nil {
				t.Fatal(err)
			}
			id, kind, _ := strings.Cut(s.Fixture, ":")
			r := rules[id]
			if !pcapRules[id] {
				t.Fatalf("%s: not a rule on pcap records", s.Fixture)
			}
			seen[s.Fixture]++
			res, err := endpoint.Load(writeStreamPcap(t, dir, n, s), endpoint.FormatPcap)
			if err != nil || len(res.Records) == 0 {
				t.Fatalf("%s: %v, %d records, problems %v", s.Fixture, err, len(res.Records), res.Problems)
			}
			hit := false
			for _, rec := range res.Records {
				if ok, _ := r.MatchRecord(rec); !ok {
					continue
				}
				hit = true
				for _, src := range []string{"suricata", "zeek-http"} {
					o := rec
					o.Source = src
					if ok, _ := r.MatchRecord(o); ok {
						t.Errorf("%s matched a %s record", id, src)
					}
				}
				o := rec
				o.Kind = endpoint.KindExternalAlert
				if ok, _ := r.MatchRecord(o); ok {
					t.Errorf("%s matched an imported alert record", id)
				}
			}
			if hit != (kind == "match") {
				var raws []map[string][]string
				for _, rec := range res.Records {
					raws = append(raws, rec.Raw)
				}
				t.Errorf("%s: matched %v (records %v)", s.Fixture, hit, raws)
			}
		}
	}
	natives := 0
	for id := range pcapRules {
		_, isNative := native[id]
		if isNative {
			natives++
		}
		if pos, neg := seen[id+":match"], seen[id+":nomatch"]; pos == 0 || neg == 0 || (isNative && (pos != 1 || neg != 1)) {
			t.Errorf("%s: %d positive and %d negative streams", id, pos, neg)
		}
	}
	if natives != 372 || len(pcapRules) != 372+21 {
		t.Errorf("%d native and %d other rules on pcap records, want 372 and 21", natives, len(pcapRules)-natives)
	}
}

// TestNetworkPortsOnUpstreamSamples: over the vendored upstream sample
// pcaps, each Zeek body port fires for the clients and servers where the
// upstream Zeek test expects its notice, and stays quiet on the near
// misses it lists (the "ref" of each line is that test's line).
func TestNetworkPortsOnUpstreamSamples(t *testing.T) {
	packs, _, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]Rule{}
	for _, p := range packs {
		for _, r := range p.Rules {
			rules[r.ID] = r
		}
	}
	data, err := os.ReadFile("../../testdata/upstream/threatdefence/network/samples.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	loaded := map[string][]endpoint.Record{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var c struct {
			Pcap, Rule, Addr, Ref string
			HomeNet               string `json:"home_net"`
			Fires                 bool
		}
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatal(err)
		}
		recs, ok := loaded[c.Pcap]
		if !ok {
			res, err := endpoint.Load(filepath.Join("..", "endpoint", "testdata", "pcap", c.Pcap), endpoint.FormatPcap)
			if err != nil {
				t.Fatal(err)
			}
			recs, loaded[c.Pcap] = res.Records, res.Records
		}
		r := rules[c.Rule]
		if c.HomeNet != "" {
			if r, err = r.WithPlaceholders(map[string][]string{"home_net": {c.HomeNet}}); err != nil {
				t.Fatal(err)
			}
		}
		fired := false
		for _, rec := range recs {
			ip, port, _ := strings.Cut(c.Addr, ":")
			on := c.Addr == "" || (port == "" && (rec.SourceIP == ip || rec.DestIP == ip)) || (rec.DestIP == ip && fmt.Sprint(rec.DestPort) == port)
			if ok, _ := r.MatchRecord(rec); ok && on {
				fired = true
			}
		}
		if fired != c.Fires {
			t.Errorf("%s %s on %q: fired %v, want %v (%s)", c.Pcap, c.Rule, c.Addr, fired, c.Fires, c.Ref)
		}
	}
}
