package products

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Kiro (dev.kiro.desktop) is a VS Code fork whose agent surface is its
// instruction, MCP and extension state rather than a transcript store, so
// the manifest must route those files to the categories the rules read.
func TestKiroIsAKnownProductWithACollector(t *testing.T) {
	p, err := ByID("kiro")
	if err != nil {
		t.Fatalf("ByID(kiro): %v", err)
	}
	if p.Name != "Kiro" || len(p.ConfigDirs) != 1 || p.ConfigDirs[0] != ".kiro" || !contains(p.Binaries, "kiro") {
		t.Fatalf("unexpected product definition: %+v", *p)
	}
	m, err := ManifestAllPlatforms("kiro")
	if err != nil || m == nil {
		t.Fatalf("ManifestAllPlatforms(kiro) = %v, %v; want a manifest", m, err)
	}
	want := map[string]string{
		"kiro.steering":    "agent_instructions",
		"kiro.mcp":         "product_config",
		"kiro.skills":      "agent_definitions",
		"kiro.powers":      "agent_definitions",
		"kiro.auth":        "credentials",
		"kiro.state_macos": "agent_session",
	}
	got := map[string]string{}
	for _, e := range m.Entries {
		got[e.ID] = e.Category
		for _, pth := range e.Paths {
			if !strings.HasPrefix(pth, "${PROFILE_ROOT}") && !strings.HasPrefix(pth, "${CONFIG_ROOT}") && !strings.HasPrefix(pth, "${SYSTEM_ROOT}") {
				t.Errorf("%s: path %q has no root token", e.ID, pth)
			}
		}
	}
	for id, cat := range want {
		if got[id] != cat {
			t.Errorf("entry %s category = %q, want %q", id, got[id], cat)
		}
	}
}

func TestArtexIsAKnownProductWithACollector(t *testing.T) {
	p, err := ByID("artex")
	if err != nil {
		t.Fatalf("ByID(artex): %v", err)
	}
	if p.Name != "ARTEX" || len(p.ConfigDirs) != 0 || len(p.ConfigFiles) != 2 ||
		p.ConfigFiles[0] != "Dockerfile.egress-proxy" || p.ConfigFiles[1] != "artex" || len(p.Binaries) != 0 {
		t.Fatalf("unexpected product definition: %+v", *p)
	}
	m, err := ManifestAllPlatforms("artex")
	if err != nil || m == nil {
		t.Fatalf("ManifestAllPlatforms(artex) = %v, %v; want a manifest", m, err)
	}
	got := map[string]string{}
	for _, e := range m.Entries {
		got[e.ID] = e.Category
		for _, pth := range e.Paths {
			if !strings.HasPrefix(pth, "${PROFILE_ROOT}") || strings.Contains(pth, "key") {
				t.Errorf("%s: path %q is not a PROFILE_ROOT data path", e.ID, pth)
			}
		}
	}
	if got["artex.sessions"] != "agent_session" || got["artex.task_egress"] != "debug_logs" || len(got) != 2 {
		t.Fatalf("artex entries = %v", got)
	}
}

func TestKiroManifestIsFilteredToTheRunningOS(t *testing.T) {
	m, err := Manifest("kiro")
	if err != nil || m == nil {
		t.Fatalf("Manifest(kiro) = %v, %v", m, err)
	}
	for _, e := range m.Entries {
		if len(e.Platforms) > 0 && !contains(e.Platforms, runtime.GOOS) {
			t.Errorf("entry %s for %v survived the %s filter", e.ID, e.Platforms, runtime.GOOS)
		}
	}
}

// A profile with only ~/.kiro/settings/mcp.json and no binary on PATH is
// still a Kiro install: detection is presence-based and never executes.
func TestKiroDetectedFromConfigDirAlone(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".kiro", "settings"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".kiro", "settings", "mcp.json"), []byte(`{"mcpServers":{}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home) // nothing executable here
	dets, err := DetectAll(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dets {
		if d.Product.ID != "kiro" {
			continue
		}
		if !d.Detected || len(d.ConfigPaths) != 1 || d.BinaryPath != "" {
			t.Fatalf("kiro detection = %+v; want Detected via config dir only", d)
		}
		return
	}
	t.Fatal("kiro missing from DetectAll")
}

// Claude Cowork is the desktop app's agent mode. It has no binary of its
// own to hash (it is the Claude.app Electron bundle) and no dotfile: it is
// detected by its session store under the app's support directory, and its
// manifest must route the audit log, the in-VM transcripts and the
// per-session sidecars to agent_session so the Claude parser reads them.
func TestCoworkIsAKnownProductWithACollector(t *testing.T) {
	p, err := ByID("claude-cowork")
	if err != nil {
		t.Fatalf("ByID(claude-cowork): %v", err)
	}
	if p.Name != "Claude Cowork" || len(p.Binaries) != 0 || len(p.ConfigDirs) < 3 {
		t.Fatalf("product = %+v", p)
	}
	m, err := ManifestAllPlatforms("claude-cowork")
	if err != nil || m == nil {
		t.Fatalf("ManifestAllPlatforms(claude-cowork) = %v, %v; want a manifest", m, err)
	}
	want := map[string]string{
		"cowork.sessions_macos":            "agent_session",
		"cowork.audit_macos":               "agent_session",
		"cowork.audit_key_macos":           "credentials",
		"cowork.session_meta_macos":        "agent_session",
		"cowork.session_credentials_macos": "credentials",
		"cowork.desktop_sessions_macos":    "agent_session",
		"cowork.desktop_config_macos":      "product_config",
		"cowork.plugins_macos":             "agent_definitions",
		"cowork.logs_macos":                "debug_logs",
		"cowork.sessions_linux":            "agent_session",
		"cowork.sessions_windows":          "agent_session",
	}
	got := map[string]string{}
	for _, e := range m.Entries {
		got[e.ID] = e.Category
		if len(e.Platforms) != 1 {
			t.Errorf("%s: every Cowork entry is platform-specific; got platforms %v", e.ID, e.Platforms)
		}
		for _, path := range e.Paths {
			if !strings.HasPrefix(path, "${PROFILE_ROOT}/") {
				t.Errorf("%s: path %q must be profile-relative (no CONFIG_ROOT: the product has three roots)", e.ID, path)
			}
		}
	}
	for id, cat := range want {
		if got[id] != cat {
			t.Errorf("entry %s category = %q; want %q", id, got[id], cat)
		}
	}
}

func TestCoworkDetectedFromSessionStoreAlone(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, "Library", "Application Support", "Claude", "local-agent-mode-sessions", "acct", "org")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dets, err := DetectAll(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dets {
		if d.Product.ID != "claude-cowork" {
			continue
		}
		if !d.Detected || len(d.ConfigPaths) != 1 || d.BinaryPath != "" {
			t.Fatalf("cowork detection = %+v; want Detected via the session store only", d)
		}
		return
	}
	t.Fatal("claude-cowork missing from DetectAll")
}

// The Codex desktop app moved the transcript into SQLite beside the rollout
// files. The manifest has to collect the stores and their write-ahead logs
// together, or the parser reads a checkpoint-stale database.
func TestCodexManifestCollectsTheSQLiteStoresWithTheirWAL(t *testing.T) {
	m, err := ManifestAllPlatforms("codex-cli")
	if err != nil || m == nil {
		t.Fatalf("Manifest(codex-cli) = %v, %v", m, err)
	}
	byID := map[string]ManifestEntry{}
	for _, e := range m.Entries {
		byID[e.ID] = e
	}
	for id, cat := range map[string]string{
		"codex.state_db": "agent_session", "codex.thread_history_db": "agent_session",
		"codex.logs_db": "debug_logs", "codex.session_index": "agent_session",
		"codex.app_state": "product_state", "codex.plugins": "agent_definitions",
		"codex.browser": "agent_session", "codex.desktop_app_macos": "product_state",
		"codex.chatgpt_app_macos": "agent_session",
	} {
		e, ok := byID[id]
		if !ok || e.Category != cat {
			t.Errorf("entry %s = %+v; want category %s", id, e, cat)
		}
	}
	for _, id := range []string{"codex.state_db", "codex.thread_history_db", "codex.logs_db"} {
		var db, wal bool
		for _, p := range byID[id].Paths {
			db = db || strings.HasSuffix(p, ".sqlite")
			wal = wal || strings.HasSuffix(p, ".sqlite-wal")
		}
		if !db || !wal {
			t.Errorf("%s paths %v: want both the database and its -wal", id, byID[id].Paths)
		}
	}
	for _, p := range byID["codex.computer_use"].Paths {
		if strings.HasSuffix(p, "/**") {
			t.Errorf("codex.computer_use %q would collect the bundled .app; only its config belongs in evidence", p)
		}
	}
}

// Antigravity is three surfaces under one product: the agy CLI, the desktop
// app and the IDE. Their conversation stores are SQLite files
// holding protobuf, so the manifest only routes them to agent_session and
// seals them; the ids name the surface so an investigator can tell which
// one wrote a file.
func TestAntigravityIsAKnownProductWithACollector(t *testing.T) {
	p, err := ByID("antigravity")
	if err != nil {
		t.Fatalf("ByID(antigravity): %v", err)
	}
	if p.Name != "Antigravity" || !contains(p.Binaries, "agy") || !contains(p.Binaries, "antigravity") {
		t.Fatalf("unexpected product definition: %+v", *p)
	}
	// ${CONFIG_ROOT} is the desktop app's data directory; ~/.gemini itself
	// belongs to Gemini CLI and must never detect Antigravity.
	if p.ConfigDirs[0] != ".gemini/antigravity" {
		t.Errorf("config_dirs[0] = %q; want the desktop app's data directory", p.ConfigDirs[0])
	}
	for _, dir := range []string{".gemini/antigravity-cli", ".gemini/antigravity-ide", "Library/Application Support/Antigravity IDE", ".config/Antigravity IDE", "AppData/Roaming/Antigravity IDE"} {
		if !contains(p.ConfigDirs, dir) {
			t.Errorf("config_dirs lacks %q: %v", dir, p.ConfigDirs)
		}
	}
	if contains(p.ConfigDirs, ".gemini") {
		t.Error("config_dirs lists .gemini, which is Gemini CLI's directory")
	}
	m, err := ManifestAllPlatforms("antigravity")
	if err != nil || m == nil {
		t.Fatalf("ManifestAllPlatforms(antigravity) = %v, %v; want a manifest", m, err)
	}
	want := map[string]string{
		"antigravity.app_conversations":        "agent_session",
		"antigravity.app_summaries":            "agent_session",
		"antigravity.app_brain":                "agent_session",
		"antigravity.app_plugin_credentials":   "credentials",
		"antigravity.app_state_linux":          "product_state",
		"antigravity.app_logs_macos":           "debug_logs",
		"antigravity.cli_conversations":        "agent_session",
		"antigravity.cli_history":              "prompt_history",
		"antigravity.cli_settings":             "product_config",
		"antigravity.cli_oauth_token":          "credentials",
		"antigravity.cli_logs":                 "debug_logs",
		"antigravity.cli_plugin_secrets_linux": "credentials",
		"antigravity.config_mcp":               "product_config",
		"antigravity.config_projects":          "product_config",
		"antigravity.ide_conversations":        "agent_session",
		"antigravity.ide_brain":                "agent_session",
		"antigravity.ide_backup":               "agent_session",
		"antigravity.ide_history_macos":        "file_checkpoints",
		"antigravity.ide_state_windows":        "product_state",
		"antigravity.ide_logs_linux":           "debug_logs",
	}
	got := map[string]ManifestEntry{}
	for _, e := range m.Entries {
		got[e.ID] = e
		if !strings.HasPrefix(e.ID, "antigravity.app_") && !strings.HasPrefix(e.ID, "antigravity.cli_") &&
			!strings.HasPrefix(e.ID, "antigravity.ide_") && !strings.HasPrefix(e.ID, "antigravity.config_") {
			t.Errorf("entry id %q does not name a surface (app_, cli_, ide_, config_)", e.ID)
		}
		for _, pth := range e.Paths {
			if !strings.HasPrefix(pth, "${PROFILE_ROOT}/") && !strings.HasPrefix(pth, "${CONFIG_ROOT}/") {
				t.Errorf("%s: path %q has no root token", e.ID, pth)
			}
			// Shipped binaries, libraries and caches are not evidence.
			for _, shipped := range []string{"/bin/", "/lib/", "node_modules", "Cache", "/cache/marketplaces"} {
				if strings.Contains(pth, shipped) {
					t.Errorf("%s: path %q reaches shipped or cache content (%s)", e.ID, pth, shipped)
				}
			}
		}
		for suffix, goos := range map[string]string{"_macos": "darwin", "_linux": "linux", "_windows": "windows"} {
			if strings.HasSuffix(e.ID, suffix) && (len(e.Platforms) != 1 || e.Platforms[0] != goos) {
				t.Errorf("%s: platforms = %v, want [%s]", e.ID, e.Platforms, goos)
			}
		}
	}
	for id, cat := range want {
		if got[id].Category != cat {
			t.Errorf("entry %s category = %q, want %q", id, got[id].Category, cat)
		}
	}
	// Every file the research documents as holding a token or key is in the
	// credentials category at critical sensitivity, and nothing else is: the
	// exact set is pinned so that moving one rule out is a test failure.
	wantCredentials := []string{
		"antigravity.app_plugin_credentials",
		"antigravity.cli_oauth_token", "antigravity.cli_plugin_credentials",
		"antigravity.cli_plugin_secrets_macos", "antigravity.cli_plugin_secrets_linux", "antigravity.cli_plugin_secrets_windows",
	}
	for _, id := range wantCredentials {
		if e, ok := got[id]; !ok || e.Category != "credentials" || e.Sensitivity != "critical" {
			t.Errorf("%s = %+v; want credentials / critical", id, e)
		}
	}
	for id, e := range got {
		if e.Category == "credentials" && !contains(wantCredentials, id) {
			t.Errorf("entry %s is credentials but not in the pinned set", id)
		}
	}
	// The shared MCP file can embed server environment variables and headers.
	if e := got["antigravity.config_mcp"]; e.Sensitivity != "high" {
		t.Errorf("antigravity.config_mcp sensitivity = %q, want high", e.Sensitivity)
	}
}

func TestAntigravityManifestIsFilteredToTheRunningOS(t *testing.T) {
	all, err := ManifestAllPlatforms("antigravity")
	if err != nil || all == nil {
		t.Fatalf("ManifestAllPlatforms(antigravity) = %v, %v", all, err)
	}
	perOS := map[string]int{}
	for _, e := range all.Entries {
		for _, goos := range e.Platforms {
			perOS[goos]++
		}
	}
	for _, goos := range []string{"darwin", "linux", "windows"} {
		if perOS[goos] == 0 {
			t.Errorf("no antigravity entry for %s", goos)
		}
	}
	m, err := Manifest("antigravity")
	if err != nil || m == nil {
		t.Fatalf("Manifest(antigravity) = %v, %v", m, err)
	}
	if len(m.Entries) >= len(all.Entries) {
		t.Errorf("filtered manifest has %d entries, unfiltered %d: nothing was dropped", len(m.Entries), len(all.Entries))
	}
	for _, e := range m.Entries {
		if len(e.Platforms) > 0 && !contains(e.Platforms, runtime.GOOS) {
			t.Errorf("entry %s for %v survived the %s filter", e.ID, e.Platforms, runtime.GOOS)
		}
	}
}

// Any one surface alone is an Antigravity install, with no binary on PATH.
func TestAntigravityDetectedFromEachSurfaceAlone(t *testing.T) {
	for _, dir := range []string{
		".gemini/antigravity",
		".gemini/antigravity-cli",
		".gemini/antigravity-ide",
		"Library/Application Support/Antigravity IDE",
		".config/Antigravity IDE",
		"AppData/Roaming/Antigravity IDE",
	} {
		t.Run(dir, func(t *testing.T) {
			home := t.TempDir()
			if err := os.MkdirAll(filepath.Join(home, filepath.FromSlash(dir)), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", home) // nothing executable here
			d := detectionFor(t, home, "antigravity")
			if !d.Detected || len(d.ConfigPaths) != 1 || d.BinaryPath != "" {
				t.Fatalf("antigravity detection = %+v; want Detected via %s only", d, dir)
			}
		})
	}
}

// ~/.gemini holds Gemini CLI's own state; a host with only that is not an
// Antigravity host.
func TestGeminiCLIAloneDoesNotDetectAntigravity(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "tmp", "abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", home)
	if d := detectionFor(t, home, "antigravity"); d.Detected {
		t.Fatalf("antigravity detected from Gemini CLI's ~/.gemini/tmp alone: %+v", d)
	}
	if d := detectionFor(t, home, "gemini-cli"); !d.Detected {
		t.Fatalf("gemini-cli not detected from ~/.gemini/tmp: %+v", d)
	}
}

func detectionFor(t *testing.T, home, id string) Detection {
	t.Helper()
	dets, err := DetectAll(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dets {
		if d.Product.ID == id {
			return d
		}
	}
	t.Fatalf("%s missing from DetectAll", id)
	return Detection{}
}

// A config file marker counts only as a regular file, the same rule
// discover.go applies: a ~/artex source checkout (a directory) must not
// make DetectAll report ARTEX, while the built ~/artex binary still does.
func TestConfigFileMarkerMustBeARegularFile(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "artex", "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if d := detectionFor(t, home, "artex"); d.Detected {
		t.Fatalf("artex detected from a ~/artex directory: %+v", d)
	}
	home = t.TempDir()
	if err := os.WriteFile(filepath.Join(home, "artex"), []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if d := detectionFor(t, home, "artex"); !d.Detected {
		t.Fatalf("artex not detected from a regular ~/artex file: %+v", d)
	}
}
