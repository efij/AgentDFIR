package endpoint

import "testing"

// Event shapes follow the Suricata 8.0.8 EVE JSON format docs (ssh,
// tls regular and extended logging, flow).

func TestSuricataSSHSoftware(t *testing.T) {
	res := load(t, "eve.json", `{"timestamp":"2026-12-06T10:00:00.000000+0000","flow_id":9,"event_type":"ssh","src_ip":"10.0.0.50","src_port":51000,"dest_ip":"198.51.100.22","dest_port":22,"proto":"TCP","ssh":{"client":{"proto_version":"2.0","software_version":"AsyncSSH_2.14"},"server":{"proto_version":"2.0","software_version":"OpenSSH_6.7"}}}`+"\n", FormatSuricata)
	if len(res.Records) != 1 || len(res.Problems) != 0 {
		t.Fatalf("%+v", res)
	}
	r := res.Records[0]
	if r.Kind != "network" || r.Operation != "SSH" || r.Source != "suricata" || r.DestIP != "198.51.100.22" || r.DestPort != 22 {
		t.Fatalf("%+v", r)
	}
	rawIs(t, r, "ssh.client.software_version", "AsyncSSH_2.14", "ssh.server.software_version", "OpenSSH_6.7")
}

func TestSuricataTLSNoSNIKeepsCert(t *testing.T) {
	const pre = `{"timestamp":"2026-12-06T10:00:01.000000+0000","flow_id":3,"event_type":"tls","src_ip":"10.0.0.50","src_port":51000,"dest_ip":"198.51.100.7","dest_port":443,"proto":"TCP","tls":`
	res := load(t, "eve.json", pre+`{"subject":"CN=CyberStrikeAI","issuerdn":"CN=CyberStrikeAI","version":"TLS 1.2"}}`+"\n"+
		pre+`{"version":"TLS 1.3"}}`+"\n"+
		pre+`{"session_resumed":true}}`+"\n"+
		// The 8.0.8 field list names the key "issuer"; its examples print "issuerdn".
		pre+`{"issuer":"CN=Example Issuer"}}`+"\n"+
		pre+`{"fingerprint":"8f:51:12:06:a0:cc:4e:cd:e8:a3:8b:38:f8:87:59:e5:af:95:ca:cd"}}`+"\n", FormatSuricata)
	if len(res.Records) != 3 || res.Skipped != 2 || len(res.Problems) != 0 {
		t.Fatalf("records=%d skipped=%d problems=%v", len(res.Records), res.Skipped, res.Problems)
	}
	r := res.Records[0]
	if r.Kind != "network" || r.Operation != "TLS" || r.DestHost != "" || r.DestIP != "198.51.100.7" {
		t.Fatalf("%+v", r)
	}
	rawIs(t, r, "tls.subject", "CN=CyberStrikeAI", "tls.issuerdn", "CN=CyberStrikeAI")
	if v := r.Raw["tls.issuerdn"]; len(v) != 1 {
		t.Fatalf("issuerdn doubled: %q", v)
	}
	// "issuer" is also readable as tls.issuerdn, the name the examples use.
	rawIs(t, res.Records[1], "tls.issuer", "CN=Example Issuer", "tls.issuerdn", "CN=Example Issuer")
	rawIs(t, res.Records[2], "tls.fingerprint", "8f:51:12:06:a0:cc:4e:cd:e8:a3:8b:38:f8:87:59:e5:af:95:ca:cd")
}

// JA3 and JA4 are passed through as Suricata logged them (extended
// logging with ja3-fingerprints / ja4-fingerprints on); AgentDFIR
// computes neither.
func TestSuricataJA4Field(t *testing.T) {
	const pre = `{"timestamp":"2026-12-06T10:00:02.000000+0000","flow_id":4,"event_type":"tls","src_ip":"10.0.0.50","src_port":51001,"dest_ip":"198.51.100.8","dest_port":443,"proto":"TCP","tls":`
	res := load(t, "eve.json", pre+`{"ja4":"t13d1516h2_8daaf6152771_02713d6af862"}}`+"\n"+
		pre+`{"ja3":{"hash":"e7d705a3286e19ea42f587b344ee6865","string":"771,4865-4866-4867,0-23-65281,29-23-24,0"}}}`+"\n"+
		pre+`{"sni":"api.example.test","ja4":"t13d1516h2_8daaf6152771_02713d6af862"}}`+"\n", FormatSuricata)
	if len(res.Records) != 3 || res.Skipped != 0 {
		t.Fatalf("records=%d skipped=%d problems=%v", len(res.Records), res.Skipped, res.Problems)
	}
	rawIs(t, res.Records[0], "tls.ja4", "t13d1516h2_8daaf6152771_02713d6af862")
	rawIs(t, res.Records[1], "tls.ja3.hash", "e7d705a3286e19ea42f587b344ee6865", "tls.ja3.string", "771,4865-4866-4867,0-23-65281,29-23-24,0")
	if r := res.Records[2]; r.DestHost != "api.example.test" || r.Raw["tls.ja4"][0] != "t13d1516h2_8daaf6152771_02713d6af862" {
		t.Fatalf("%+v", r)
	}
}

func TestSuricataFlowBytes(t *testing.T) {
	res := load(t, "eve.json", `{"timestamp":"2026-12-06T10:00:03.000000+0000","flow_id":5,"event_type":"flow","src_ip":"10.0.0.50","src_port":51002,"dest_ip":"198.51.100.9","dest_port":4444,"proto":"TCP","flow":{"pkts_toserver":23,"pkts_toclient":21,"bytes_toserver":4884,"bytes_toclient":7392,"state":"closed"}}`+"\n", FormatSuricata)
	if len(res.Records) != 1 {
		t.Fatalf("%+v", res)
	}
	rawIs(t, res.Records[0], "flow.bytes_toserver", "4884", "flow.bytes_toclient", "7392")
}
