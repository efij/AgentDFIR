package rulepack

import (
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// TestSuricataURI: the http.uri buffer for request targets, traced by hand
// through libhtp's parse_uri, path_decode_uri, normalize_uri_path_inplace
// and generate_normalized_uri (Suricata 8.0.8 rust/htp) with Suricata's
// default configuration.
func TestSuricataURI(t *testing.T) {
	for raw, want := range map[string]string{
		"/index.html?a=1":         "/index.html?a=1",
		"//a//b///c":              "/a/b/c",
		`/a\b%5cc`:                "/a/b/c",
		"/a%2fb%2F%2f/c":          "/a/b/c",
		"/%41%42?x=%41%2B+y#f%41": "/AB?x=A++y#fA",
		"/%u0041%U0062/%uFF0F":    "/Ab/?",
		"/%zz%4/%u12/%u12zz":      "/%zz%4/%u12/%u12zz",
		"/a/./b/../c":             "/a/c",
		"/a/b/../":                "/a",
		"/a/./":                   "/a",
		"/a/b/..":                 "/a",
		"/a/.":                    "/a",
		"/../../x":                "/x",
		"./x/../y":                "/y",
		"/a/b/":                   "/a/b/",
		"/a/.b/..c":               "/a/.b/..c",
		"/%2e%2e/etc/passwd":      "/etc/passwd",
		"http://user:pw@Host.test:8080/a/../b?q=%2f": "/b?q=/",
		"http://host.test":                           "",
		"http://host.test?x":                         "?x",
		"http:///a//b":                               "/a/b",
		"https://[::1]:443/x":                        "/x",
		"*":                                          "*",
		"?q":                                         "?q",
	} {
		got, ok := suricataURI(raw)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v, want %q", raw, got, ok, want)
		}
	}
	rec := endpointRecordWithURL("/same", "//x/./y")
	if got := derivedFields["http.uri"](rec); len(got) != 2 || got[0] != "/same" || got[1] != "/x/y" {
		t.Errorf("derived http.uri = %q", got)
	}
}

func endpointRecordWithURL(urls ...string) endpoint.Record {
	r := endpoint.Record{Kind: "network", Source: "suricata"}
	r.SetRaw("http.url", urls...)
	return r
}
