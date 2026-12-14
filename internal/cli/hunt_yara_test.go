package cli

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// hunt --yara scans a tree with the vendored rules and names the TD_YARA
// rule; the exit code is hunt --endpoint's (1 on findings, 0 without).
func TestHuntYaraFlag(t *testing.T) {
	dir := t.TempDir()
	hit := filepath.Join(dir, "hit")
	if err := os.MkdirAll(filepath.Join(hit, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Virga_Config_Files: filesize < 1MB and all of ($s*).
	_ = os.WriteFile(filepath.Join(hit, "cfg", "server.yaml"), []byte("sse_base_path: /s\nstreamable_port: 1\nuri_path: /u\nanti_etw: true\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "benign.txt"), []byte("sse_base_path: /s\n"), 0o600)

	code, out := capture(t, "hunt", "--yara", hit, "--json")
	if code != 1 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	var got struct {
		Endpoint correlate.ExternalResult `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	ids := map[string]int{}
	for _, f := range got.Endpoint.Findings {
		ids[f.RuleID]++
	}
	if ids["TD_YARA_VIRGA_CONFIG_FILES"] != 1 || ids["EXTERNAL_ALERT"] != 1 || len(got.Endpoint.Findings) != 2 {
		t.Fatalf("findings %v", ids)
	}
	if f := got.Endpoint.Findings[0]; !strings.Contains(strings.Join(f.EvidenceRefs, ","), filepath.Join(hit)+"/cfg/server.yaml") {
		t.Errorf("evidence %v", f.EvidenceRefs)
	}
	benign := filepath.Join(t.TempDir(), "b")
	_ = os.MkdirAll(benign, 0o755)
	_ = os.WriteFile(filepath.Join(benign, "x.txt"), []byte("sse_base_path: /s\n"), 0o600)
	if code, out := capture(t, "hunt", "--yara", benign); code != 0 || !strings.Contains(out, "0 finding(s)") {
		t.Fatalf("benign exit %d:\n%s", code, out)
	}
	// A clean scan evaluated the TD_YARA rules: none is listed as not evaluated.
	_, out = capture(t, "hunt", "--yara", benign, "--json")
	var clean struct {
		Endpoint correlate.ExternalResult `json:"endpoint"`
	}
	if err := json.Unmarshal([]byte(out), &clean); err != nil {
		t.Fatal(err)
	}
	for _, c := range clean.Endpoint.Coverage {
		if strings.HasPrefix(c.Rule, "TD_YARA_") {
			t.Fatalf("clean scan lists %s as not evaluated: %s", c.Rule, c.Missing)
		}
	}
	if len(clean.Endpoint.Coverage) == 0 {
		t.Fatal("other rules (no log loaded) should still be listed as not evaluated")
	}
	if code, _ := capture(t, "hunt", "--yara", filepath.Join(dir, "missing")); code != 2 {
		t.Fatalf("missing root exit %d", code)
	}
}

// A disk image is opened the way agentdfir image opens it, and every
// readable filesystem in it is scanned: the record names image, volume
// and path.
func TestHuntYaraImage(t *testing.T) {
	gz, err := os.ReadFile("../diskimage/ext4/testdata/ext4.img.gz")
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(zr)
	img := filepath.Join(t.TempDir(), "disk.img")
	if err := os.WriteFile(img, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	rs, err := yarasub.Parse("t.yar", []byte(`rule Image_Hit { strings: $a = "agentdfir known content line" condition: $a }`))
	if err != nil {
		t.Fatal(err)
	}
	recs, err := huntYara([]string{img}, rs)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !strings.HasPrefix(recs[0].FilePath, img+"#vol") || !strings.HasSuffix(recs[0].FilePath, ":/known.bin") {
		t.Fatalf("records %+v", recs)
	}
}
