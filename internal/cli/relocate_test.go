package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/collector"
	"github.com/efij/AgentDFIR/v5/internal/products"
)

func plant(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const relocSession = `{"type":"user","sessionId":"s1","timestamp":"2026-01-01T00:00:00Z","message":{"role":"user","content":"hi"}}` + "\n"

// relocationEvents returns the relocation_hint entries of collection.jsonl.
func relocationEvents(t *testing.T, pkg string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(pkg, "collection.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["event"] == "relocation_hint" {
			out = append(out, m)
		}
	}
	return out
}

func sourcesUnder(t *testing.T, pkg, frag string) []casepkg.ArtifactRecord {
	t.Helper()
	m, err := casepkg.ReadManifest(pkg)
	if err != nil {
		t.Fatal(err)
	}
	var out []casepkg.ArtifactRecord
	for _, a := range m.Current() {
		if strings.Contains(filepath.ToSlash(a.SourcePath), frag) && a.ArtifactID != "" {
			out = append(out, a)
		}
	}
	return out
}

// Issue #79, row 4: alice's ~/.claude is gone and her .bashrc names the
// moved directory. The shell value is never evaluated, so the directory
// is not collected, but the hint is logged and printed.
func TestImportReportsShellRelocationHint(t *testing.T) {
	tree := t.TempDir()
	plant(t, tree, "home/alice/.bashrc", "export CLAUDE_CONFIG_DIR=/srv/claude-alice\n")
	plant(t, tree, "srv/claude-alice/projects/p/s1.jsonl", relocSession)
	plant(t, tree, "home/bob/.claude/projects/p/s2.jsonl", relocSession)
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	code, out := capture(t, "collect", "--import", tree, "--out", pkg, "--no-sign")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	want := "agent directory may be relocated: CLAUDE_CONFIG_DIR set in /home/alice/.bashrc:1 (claude-code); not collected"
	if !strings.Contains(out, want) {
		t.Errorf("summary lacks %q:\n%s", want, out)
	}
	ev := relocationEvents(t, pkg)
	if len(ev) != 1 || ev[0]["file"] != "/home/alice/.bashrc" || ev[0]["line"] != float64(1) || ev[0]["variable"] != "CLAUDE_CONFIG_DIR" || ev[0]["product"] != "claude-code" || ev[0]["status"] != "not_collected" {
		t.Fatalf("collection.jsonl relocation_hint: %v", ev)
	}
	if got := sourcesUnder(t, pkg, "srv/claude-alice"); len(got) != 0 {
		t.Errorf("a shell value was evaluated and collected: %v", got)
	}
}

// /etc/environment holds a plain assignment: the moved directory is
// collected as an extra Claude config root, and a $HOME value is not.
func TestImportCollectsPlainEnvironmentRelocation(t *testing.T) {
	tree := t.TempDir()
	plant(t, tree, "etc/environment", "CLAUDE_CONFIG_DIR=/srv/claude-alice\nCODEX_HOME=$HOME/codex\n")
	plant(t, tree, "srv/claude-alice/projects/p/s1.jsonl", relocSession)
	plant(t, tree, "home/alice/.profile", "true\n")
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	code, out := capture(t, "collect", "--import", tree, "--out", pkg, "--no-sign")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	got := sourcesUnder(t, pkg, "srv/claude-alice/projects/p/s1.jsonl")
	if len(got) != 1 || got[0].Product != "claude-code" || got[0].CollectorRule == "" {
		t.Fatalf("relocated session not collected: %+v\n%s", got, out)
	}
	ev := relocationEvents(t, pkg)
	if len(ev) != 2 {
		t.Fatalf("relocation_hint events: %v", ev)
	}
	for _, e := range ev {
		switch e["variable"] {
		case "CLAUDE_CONFIG_DIR":
			if e["status"] != "collected" || e["plain_path"] != "/srv/claude-alice" {
				t.Errorf("claude hint: %v", e)
			}
		case "CODEX_HOME":
			if e["status"] != "not_collected" || e["plain_path"] != nil {
				t.Errorf("$HOME hint: %v", e)
			}
		}
	}
	if !strings.Contains(out, "/srv/claude-alice collected for claude-code (found through relocation hint /etc/environment:1)") {
		t.Errorf("summary lacks the collected root:\n%s", out)
	}
	if !strings.Contains(out, "CODEX_HOME set in /etc/environment:2 (codex-cli); not collected") {
		t.Errorf("summary lacks the $HOME warning:\n%s", out)
	}
}

// Issue #79, rows 1-2: --path of a home with no ~/.claude whose .bashrc
// moves it. The collection still seals, and the summary says why it may
// be missing the transcripts.
func TestOfflinePathReportsRelocationHint(t *testing.T) {
	home := t.TempDir()
	plant(t, home, ".bashrc", "export CLAUDE_CONFIG_DIR=/srv/claude\n")
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	code, out := capture(t, "collect", "--product", "claude", "--path", home, "--out", pkg, "--no-sign")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "agent directory may be relocated: CLAUDE_CONFIG_DIR set in /.bashrc:1 (claude-code); not collected") {
		t.Errorf("summary:\n%s", out)
	}
	if ev := relocationEvents(t, pkg); len(ev) != 1 {
		t.Errorf("relocation_hint events: %v", ev)
	}
}

// --image stages each volume under vol<N>/; a volume holding only
// /etc/environment and the moved directory (no home) is still searched.
func TestImportSearchesNestedSystemRoots(t *testing.T) {
	tree := t.TempDir()
	plant(t, tree, "vol0/etc/environment", "CLAUDE_CONFIG_DIR=/srv/claude-alice\n")
	plant(t, tree, "vol0/srv/claude-alice/projects/p/s1.jsonl", relocSession)
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	code, out := capture(t, "collect", "--import", tree, "--out", pkg, "--no-sign")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if got := sourcesUnder(t, pkg, "vol0/srv/claude-alice/projects/p/s1.jsonl"); len(got) != 1 {
		t.Fatalf("relocated session in vol0 not collected:\n%s", out)
	}
}

// Live run: the variable a shell file sets is also in the collector's own
// environment and that directory was collected, so the hint says so
// instead of warning "not collected".
func TestRelocationHintCollectedViaEnvironment(t *testing.T) {
	tree := t.TempDir()
	plant(t, tree, "home/alice/.bashrc", "export CLAUDE_CONFIG_DIR=$HOME/moved\n")
	moved := filepath.Join(tree, "home/alice/moved")
	r := findRelocations(tree, []string{filepath.Join(tree, "home/alice")})
	if len(r.hints) != 1 {
		t.Fatalf("hints: %v", r.hints)
	}
	r.env = func(name string) string {
		if name == "CLAUDE_CONFIG_DIR" {
			return moved
		}
		return ""
	}
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	b, err := casepkg.New(pkg, "RELOC-ENV", casepkg.CaseInfo{OperatorOSUser: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	_, lines, err := r.collect(b, collector.Options{}, func(string) *products.CollectorManifest { return nil }, map[string]bool{moved: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	b.Close()
	for _, l := range lines {
		if strings.Contains(l, "not collected") {
			t.Errorf("warning for a collected directory: %s", l)
		}
	}
	ev := relocationEvents(t, pkg)
	if len(ev) != 1 || ev[0]["status"] != "collected_via_environment" || ev[0]["config_root"] != moved {
		t.Fatalf("relocation_hint: %v", ev)
	}
	// Not set in the collector's environment: the warning stays.
	r.env = func(string) string { return "" }
	b2, _ := casepkg.New(filepath.Join(t.TempDir(), "c2.adfir"), "RELOC-ENV2", casepkg.CaseInfo{OperatorOSUser: "tester"})
	defer b2.Close()
	if _, lines, _ := r.collect(b2, collector.Options{}, func(string) *products.CollectorManifest { return nil }, map[string]bool{moved: true}); len(lines) != 1 || !strings.Contains(lines[0], "not collected: shell value not evaluated") {
		t.Errorf("lines without env: %v", lines)
	}
}
