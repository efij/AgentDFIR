package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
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
