package collector

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/products"
)

// plantFile writes content at root/rel, creating parents.
func plantFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// plantDirLink makes root/rel a symlink to target, or skips the test.
func plantDirLink(t *testing.T, target, root, rel string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
}

// collectWith runs man over root and returns the sealed package's records
// keyed by logical path, and the run's stats.
func collectWith(t *testing.T, man *products.CollectorManifest, root, configRoot string) (map[string]casepkg.ArtifactRecord, *Stats) {
	t.Helper()
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	b, err := casepkg.New(pkg, "TEST-LINK", casepkg.CaseInfo{OperatorOSUser: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := Run(b, man, Options{ProfileRoot: root, ConfigRoot: configRoot, SystemRoot: root, Product: man.Product})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	mf, err := casepkg.ReadManifest(pkg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]casepkg.ArtifactRecord{}
	for _, a := range mf.Artifacts {
		if _, dup := got[a.LogicalPath]; dup && a.Status == casepkg.StatusSymlink {
			t.Errorf("symlink %s recorded more than once", a.LogicalPath)
		}
		got[a.LogicalPath] = a
	}
	return got, st
}

// assertNotThrough checks that nothing was acquired below link, that link
// itself is recorded as a symlink to target, and that the run counted it.
func assertNotThrough(t *testing.T, got map[string]casepkg.ArtifactRecord, st *Stats, link, target string) {
	t.Helper()
	for lp, a := range got {
		if strings.HasPrefix(lp, link+"/") && a.Status == casepkg.StatusOK {
			t.Errorf("%s acquired through the symlinked directory %s", lp, link)
		}
	}
	rec, ok := got[link]
	if !ok || rec.Status != casepkg.StatusSymlink || rec.SymlinkTarget != target {
		t.Errorf("%s: record %+v, want status %s with target %s", link, rec, casepkg.StatusSymlink, target)
	}
	if st.Symlinks != 1 {
		t.Errorf("Symlinks = %d, want 1", st.Symlinks)
	}
}

// A symlink at <antigravity profile>/plugin_data/evil pointing outside the
// home used to seal the outside token.json under the in-profile path.
func TestGlobDoesNotFollowSymlinkedDirAntigravity(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	plantFile(t, outside, "token.json", "OUTSIDE SECRET")
	plantFile(t, root, ".gemini/antigravity/plugin_data/gdocs/token.json", "in-profile token")
	plantDirLink(t, outside, root, ".gemini/antigravity/plugin_data/evil")

	man, err := products.Manifest("antigravity")
	if err != nil || man == nil {
		t.Fatalf("Manifest(antigravity) = %v, %v", man, err)
	}
	got, st := collectWith(t, man, root, filepath.Join(root, ".gemini", "antigravity"))
	assertNotThrough(t, got, st, ".gemini/antigravity/plugin_data/evil", outside)
	if a := got[".gemini/antigravity/plugin_data/gdocs/token.json"]; a.Status != casepkg.StatusOK {
		t.Errorf("regular plugin token not collected: %+v", a)
	}
}

// The same bug in released builds: Windsurf workspaceStorage/*/state.vscdb.
func TestGlobDoesNotFollowSymlinkedDirWindsurf(t *testing.T) {
	user := map[string]string{"darwin": "Library/Application Support/Windsurf/User", "windows": "AppData/Roaming/Windsurf/User"}[runtime.GOOS]
	if user == "" {
		user = ".config/Windsurf/User"
	}
	root, outside := t.TempDir(), t.TempDir()
	plantFile(t, outside, "state.vscdb", "OUTSIDE DB")
	plantFile(t, root, user+"/workspaceStorage/w1/state.vscdb", "real workspace db")
	plantDirLink(t, outside, root, user+"/workspaceStorage/evil")

	man, err := products.Manifest("windsurf")
	if err != nil || man == nil {
		t.Fatalf("Manifest(windsurf) = %v, %v", man, err)
	}
	got, st := collectWith(t, man, root, filepath.Join(root, ".codeium", "windsurf"))
	assertNotThrough(t, got, st, user+"/workspaceStorage/evil", outside)
	if a := got[user+"/workspaceStorage/w1/state.vscdb"]; a.Status != casepkg.StatusOK {
		t.Errorf("regular workspace db not collected: %+v", a)
	}
}

// Regular nested directories matched by a mid-path glob, for both a file
// glob and a glob/** tree, are still collected; a symlinked sibling is not.
func TestGlobCollectsRegularNestedDirs(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	plantFile(t, outside, "sub/f.txt", "OUTSIDE")
	plantFile(t, outside, "f.txt", "OUTSIDE")
	plantFile(t, root, "a/real/f.txt", "file glob")
	plantFile(t, root, "a/real/sub/deep/g.txt", "tree glob")
	plantDirLink(t, outside, root, "a/evil")

	man := &products.CollectorManifest{Product: "test", Entries: []products.ManifestEntry{{
		ID: "test.nested", Category: "agent_session", Sensitivity: "high",
		Paths: []string{"${PROFILE_ROOT}/a/*/f.txt", "${PROFILE_ROOT}/a/*/sub/**"},
	}}}
	got, st := collectWith(t, man, root, root)
	for _, lp := range []string{"a/real/f.txt", "a/real/sub/deep/g.txt"} {
		if got[lp].Status != casepkg.StatusOK {
			t.Errorf("%s not collected: %+v", lp, got[lp])
		}
	}
	assertNotThrough(t, got, st, "a/evil", outside)
	// The pre-run survey counts the same files the run takes.
	if sv := SurveyRun(man, Options{ProfileRoot: root, ConfigRoot: root, SystemRoot: root}); sv.Files != 2 {
		t.Errorf("SurveyRun counted %d files, want 2 (nothing through a/evil)", sv.Files)
	}
}

// A symlink in a segment after the wildcard (a/*/x where x is a link) is
// caught too, not only the segment the wildcard matched.
func TestGlobDoesNotFollowSymlinkAfterWildcard(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	plantFile(t, outside, "f.txt", "OUTSIDE")
	plantFile(t, root, "a/real/y/f.txt", "regular")
	plantDirLink(t, outside, root, "a/real/x")

	man := &products.CollectorManifest{Product: "test", Entries: []products.ManifestEntry{{
		ID: "test.after", Category: "agent_session", Sensitivity: "high",
		Paths: []string{"${PROFILE_ROOT}/a/*/x/f.txt", "${PROFILE_ROOT}/a/*/y/f.txt"},
	}}}
	got, st := collectWith(t, man, root, root)
	if got["a/real/y/f.txt"].Status != casepkg.StatusOK {
		t.Errorf("a/real/y/f.txt not collected: %+v", got["a/real/y/f.txt"])
	}
	assertNotThrough(t, got, st, "a/real/x", outside)
}

// An NTFS junction (mklink /J, no privilege needed) is reported by Lstat as
// irregular, not as a symlink, and filepath.Glob follows it. It must stop
// the glob and be recorded as an irregular entry, not counted as a symlink.
func TestGlobDoesNotFollowWindowsJunction(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("NTFS junctions exist only on Windows")
	}
	root, outside := t.TempDir(), t.TempDir()
	plantFile(t, outside, "token.json", "OUTSIDE SECRET")
	plantFile(t, root, ".gemini/antigravity/plugin_data/gdocs/token.json", "in-profile token")
	link := filepath.Join(root, ".gemini", "antigravity", "plugin_data", "evil")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v: %s", err, out)
	}

	man, err := products.Manifest("antigravity")
	if err != nil || man == nil {
		t.Fatalf("Manifest(antigravity) = %v, %v", man, err)
	}
	got, st := collectWith(t, man, root, filepath.Join(root, ".gemini", "antigravity"))
	const junction = ".gemini/antigravity/plugin_data/evil"
	for lp, a := range got {
		if strings.HasPrefix(lp, junction+"/") && a.Status == casepkg.StatusOK {
			t.Errorf("%s acquired through the junction", lp)
		}
	}
	if a := got[junction]; a.Status != casepkg.StatusSkippedType {
		t.Errorf("junction record %+v, want status %s", a, casepkg.StatusSkippedType)
	}
	if st.Symlinks != 0 {
		t.Errorf("Symlinks = %d, want 0 (a junction is not counted as a symlink)", st.Symlinks)
	}
	if a := got[".gemini/antigravity/plugin_data/gdocs/token.json"]; a.Status != casepkg.StatusOK {
		t.Errorf("regular plugin token not collected: %+v", a)
	}
}
