package envhint

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/products"
)

var testProds = []products.Product{
	{ID: "claude-code", ConfigEnv: products.EnvVars{"CLAUDE_CONFIG_DIR"}},
	{ID: "codex-cli", ConfigEnv: products.EnvVars{"CODEX_HOME"}},
	{ID: "no-env"},
}

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func hintAt(hints []Hint, file string, line int) *Hint {
	for i := range hints {
		if hints[i].File == file && hints[i].Line == line {
			return &hints[i]
		}
	}
	return nil
}

func TestScanReportsShellAndReadsPlainEnvironmentValues(t *testing.T) {
	root := t.TempDir()
	write(t, root, "home/alice/.bashrc", "# shell\nexport CLAUDE_CONFIG_DIR=/srv/claude-alice\necho $CLAUDE_CONFIG_DIR ${CLAUDE_CONFIG_DIR}\n")
	write(t, root, "home/alice/.config/environment.d/10-agent.conf", "CODEX_HOME=/data/codex\n")
	write(t, root, "home/alice/.config/fish/config.fish", "set -gx CODEX_HOME /fish/codex\n")
	write(t, root, "etc/environment", "PATH=/usr/bin\nCLAUDE_CONFIG_DIR=\"/srv/claude-env\"\nCODEX_HOME=$HOME/codex\n# CLAUDE_CONFIG_DIR=/commented\nCLAUDE_CONFIG_DIR=relative/dir\nCLAUDE_CONFIG_DIR=/srv/../etc\n")

	hints, problems := Scan(os.DirFS(root), Scopes([]string{"home/alice"}), testProds)
	if len(problems) != 0 {
		t.Errorf("problems: %v", problems)
	}
	if len(hints) != 7 {
		t.Fatalf("got %d hints, want 7: %+v", len(hints), hints)
	}
	sh := hintAt(hints, "/home/alice/.bashrc", 2)
	if sh == nil || sh.Variable != "CLAUDE_CONFIG_DIR" || sh.Product != "claude-code" || sh.Path != "" || sh.Text != "export CLAUDE_CONFIG_DIR=/srv/claude-alice" {
		t.Fatalf("shell hint: %+v", sh)
	}
	if hintAt(hints, "/home/alice/.bashrc", 3) != nil {
		t.Error("a variable reference ($VAR) was reported as an assignment")
	}
	if h := hintAt(hints, "/home/alice/.config/fish/config.fish", 1); h == nil || h.Path != "" {
		t.Errorf("fish hint: %+v", h)
	}
	if h := hintAt(hints, "/home/alice/.config/environment.d/10-agent.conf", 1); h == nil || h.Path != "/data/codex" || h.Dir() != "data/codex" {
		t.Errorf("environment.d hint: %+v", h)
	}
	if h := hintAt(hints, "/etc/environment", 2); h == nil || h.Path != "/srv/claude-env" || h.Dir() != "srv/claude-env" {
		t.Errorf("/etc/environment hint: %+v", h)
	}
	for _, line := range []int{3, 5, 6} { // $HOME, relative, ".." are reported only
		if h := hintAt(hints, "/etc/environment", line); h == nil || h.Path != "" || h.Dir() != "" {
			t.Errorf("/etc/environment line %d: %+v", line, h)
		}
	}
	if hintAt(hints, "/etc/environment", 4) != nil {
		t.Error("a commented line was reported")
	}
}

func TestScanNeverFollowsSymlinks(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	write(t, outside, "rc", "export CLAUDE_CONFIG_DIR=/outside\n")
	write(t, root, "home/bob/.profile", "true\n")
	if err := os.Symlink(filepath.Join(outside, "rc"), filepath.Join(root, "home/bob/.bashrc")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "etc")); err != nil {
		t.Fatal(err)
	}
	hints, problems := Scan(os.DirFS(root), Scopes([]string{"home/bob"}), testProds)
	if len(hints) != 0 {
		t.Fatalf("followed a symlink: %+v", hints)
	}
	if !strings.Contains(strings.Join(problems, "\n"), "home/bob/.bashrc: symbolic link, not followed") {
		t.Errorf("problems: %v", problems)
	}
	write(t, outside, "data/x", "")
	if err := os.Symlink(outside, filepath.Join(root, "srv")); err != nil {
		t.Fatal(err)
	}
	if RealDir(os.DirFS(root), "srv/data") {
		t.Error("RealDir went through a symlinked component")
	}
	if !RealDir(os.DirFS(root), "home/bob") {
		t.Error("RealDir rejected a plain directory")
	}
}

func TestScanIsBounded(t *testing.T) {
	root := t.TempDir()
	big := strings.Repeat("# filler line\n", (maxFileBytes/14)+10) + "export CLAUDE_CONFIG_DIR=/late\n"
	write(t, root, "home/carol/.zshrc", big)
	for i := 0; i < maxFiles+5; i++ {
		write(t, root, fmt.Sprintf("etc/profile.d/%04d.sh", i), "true\n")
	}
	hints, problems := Scan(os.DirFS(root), Scopes([]string{"home/carol"}), testProds)
	if len(hints) != 0 {
		t.Fatalf("read past the size cap: %+v", hints)
	}
	all := strings.Join(problems, "\n")
	if !strings.Contains(all, "home/carol/.zshrc: only the first") || !strings.Contains(all, "file limit") {
		t.Errorf("problems: %v", problems)
	}
}

func TestScopesGroupHomesUnderTheirSystemRoot(t *testing.T) {
	got := Scopes([]string{"vol0/home/alice", "vol0/root", "home/bob", "Users/eve", "."})
	want := map[string][]string{"vol0": {"vol0/home/alice", "vol0/root"}, ".": {"home/bob", "Users/eve", "."}}
	if len(got) != len(want) {
		t.Fatalf("scopes: %+v", got)
	}
	for _, s := range got {
		if fmt.Sprint(s.Homes) != fmt.Sprint(want[s.System]) {
			t.Errorf("scope %s: %v, want %v", s.System, s.Homes, want[s.System])
		}
	}
}
