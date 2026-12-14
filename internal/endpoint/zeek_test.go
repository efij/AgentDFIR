package endpoint

import (
	"os"
	"strings"
	"testing"
)

// The fixtures in testdata/zeek are written by hand from the Zeek 9.0
// documentation: the JSON lines of the "Logs" pages and the &log fields
// of the script reference. kerberos.log has no example in the docs.
const zeekDir = "testdata/zeek/"

// zeekBoth loads the TSV and the JSON fixture of one log and returns the
// first record of each, after checking the source, kind and record count.
func zeekBoth(t *testing.T, log, source, kind string, n int) [2]Record {
	t.Helper()
	var out [2]Record
	for i, name := range []string{log + ".log", log + ".json"} {
		body, err := os.ReadFile(zeekDir + name)
		if err != nil {
			t.Fatal(err)
		}
		res := load(t, name, string(body), FormatZeek)
		if len(res.Records) != n || len(res.Problems) != 0 || res.Skipped != 0 {
			t.Fatalf("%s: records=%d skipped=%d problems=%v", name, len(res.Records), res.Skipped, res.Problems)
		}
		for _, r := range res.Records {
			if r.Source != source || r.Kind != kind || r.Time.IsZero() || !IsSighting(r) {
				t.Fatalf("%s: %+v", name, r)
			}
		}
		out[i] = res.Records[0]
	}
	return out
}

func rawIs(t *testing.T, r Record, kv ...string) {
	t.Helper()
	for i := 0; i < len(kv); i += 2 {
		if v := r.Raw[kv[i]]; len(v) == 0 || v[0] != kv[i+1] {
			t.Errorf("%s Raw[%s] = %q, want %q", r.Ref, kv[i], v, kv[i+1])
		}
	}
}

func TestZeekConn(t *testing.T) {
	for _, r := range zeekBoth(t, "conn", "zeek-conn", "network", 2) {
		if r.SourceIP != "192.168.4.76" || r.DestIP != "192.168.4.1" || r.DestPort != 53 || r.Operation != "udp" {
			t.Fatalf("%+v", r)
		}
		rawIs(t, r, "id.orig_h", "192.168.4.76", "id.resp_h", "192.168.4.1", "id.resp_p", "53", "proto", "udp",
			"conn_state", "SF", "orig_bytes", "62", "resp_bytes", "141")
	}
	r := zeekBoth(t, "conn", "zeek-conn", "network", 2)[0]
	rawIs(t, r, "local_orig", "T", "local_resp", "T")
}

func TestZeekNotice(t *testing.T) {
	for _, r := range zeekBoth(t, "notice", "zeek-notice", KindExternalAlert, 1) {
		if r.Operation != "SSL::Invalid_Server_Cert" || r.SourceIP != "192.168.4.129" || r.DestIP != "40.71.25.43" || r.DestPort != 8080 ||
			!strings.Contains(r.Detection, "SSL::Invalid_Server_Cert") || !strings.Contains(r.Detection, "third-party detection") {
			t.Fatalf("%+v", r)
		}
		rawIs(t, r, "note", "SSL::Invalid_Server_Cert", "msg", "SSL certificate validation failed with (unable to get local issuer certificate)",
			"src", "192.168.4.129", "dst", "40.71.25.43")
		if !strings.HasPrefix(r.Raw["sub"][0], "CN=*.cloudapp.net,OU=Smart Controller Development") {
			t.Fatalf("sub %q", r.Raw["sub"])
		}
	}
}

func TestZeekKerberos(t *testing.T) {
	for _, name := range []string{"kerberos.log", "kerberos.json"} {
		body, _ := os.ReadFile(zeekDir + name)
		res := load(t, name, string(body), FormatZeek)
		if len(res.Records) != 2 {
			t.Fatalf("%s: %+v", name, res)
		}
		ok, bad := res.Records[0], res.Records[1]
		if ok.Source != "zeek-kerberos" || ok.Kind != "auth" || ok.Operation != "AS" || ok.User != "alice/EXAMPLE.TEST" ||
			ok.Resource != "krbtgt/EXAMPLE.TEST" || ok.Failed != "" || ok.SourceIP != "10.0.0.21" || ok.DestIP != "10.0.0.2" || ok.DestPort != 88 {
			t.Fatalf("%s success: %+v", name, ok)
		}
		rawIs(t, ok, "client", "alice/EXAMPLE.TEST", "service", "krbtgt/EXAMPLE.TEST", "request_type", "AS", "cipher", "aes256-cts-hmac-sha1-96")
		if bad.Operation != "TGS" || bad.Failed != "KDC_ERR_S_PRINCIPAL_UNKNOWN" {
			t.Fatalf("%s failure: %+v", name, bad)
		}
		rawIs(t, bad, "error_msg", "KDC_ERR_S_PRINCIPAL_UNKNOWN")
	}
}

func TestZeekX509(t *testing.T) {
	for _, r := range zeekBoth(t, "x509", "zeek-x509", "network", 1) {
		if r.Operation != "X509" {
			t.Fatalf("%+v", r)
		}
		rawIs(t, r, "certificate.subject", "CN=www.taosecurity.com", "certificate.issuer", "CN=Amazon,OU=Server CA 1B,O=Amazon,C=US",
			"certificate.serial", "0B58BC3898391F36592BA1BE1F6B03EF", "san.dns", "www.taosecurity.com")
	}
}

func TestZeekFiles(t *testing.T) {
	for _, r := range zeekBoth(t, "files", "zeek-files", "file", 1) {
		if r.FilePath != "" || r.Operation != "HTTP" || r.SourceIP != "192.168.4.37" || r.DestIP != "23.195.64.241" {
			t.Fatalf("%+v", r)
		}
		rawIs(t, r, "md5", "d12dd433ebe434ff3e83936913babb3a", "sha1", "a6d56bf179f7cd07a6bb8cefa1ab22b6aa708c2b",
			"sha256", "b28bc5bb9cc5f3fca1751c40d62cf3c06d909aa1e260d70dac0789d69f233065",
			"mime_type", "application/x-dosexec", "filename", "wfetch.exe")
		if a := r.Raw["analyzers"]; len(a) != 2 || a[0] != "EXTRACT" || a[1] != "PE" {
			t.Fatalf("analyzers %q", a)
		}
	}
}

func TestZeekSSH(t *testing.T) {
	for _, r := range zeekBoth(t, "ssh", "zeek-ssh", "network", 1) {
		if r.Operation != "SSH" || r.Failed != "" || r.SourceIP != "192.168.4.142" || r.DestIP != "192.168.4.1" || r.DestPort != 22 {
			t.Fatalf("%+v", r)
		}
		rawIs(t, r, "client", "SSH-2.0-SecureBlackbox", "server", "SSH-2.0-OpenSSH_6.6.1p1 Debian-4~bpo70+1")
	}
	res := load(t, "ssh.json", `{"ts":1600263558,"uid":"C1","id.orig_h":"10.0.0.9","id.resp_h":"10.0.0.1","id.resp_p":22,"auth_success":false,"auth_attempts":3,"client":"SSH-2.0-libssh2_1.10.0","server":"SSH-2.0-OpenSSH_9.6"}`+"\n", FormatZeek)
	if len(res.Records) != 1 || res.Records[0].Failed != "auth failed" {
		t.Fatalf("%+v", res)
	}
}

// Logs other than the nine read above stay unsupported and are counted.
func TestZeekUnknownLogUnsupported(t *testing.T) {
	res := load(t, "weird.log", "#separator \\x09\n#path\tweird\n#fields\tts\tuid\tname\n1609736361.582639\tC1\tbad_HTTP_request\n", FormatZeek)
	if len(res.Records) != 0 || res.Skipped == 0 || len(res.Problems) == 0 || !strings.Contains(res.Problems[0], "UNSUPPORTED: Zeek weird.log") {
		t.Fatalf("weird.log: %+v", res)
	}
}
