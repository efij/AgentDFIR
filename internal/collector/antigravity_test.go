package collector

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/products"
)

// antigravityProfile lays out a synthetic Antigravity home with the shape of
// a real install of the desktop app and the agy CLI: the evidence files, and
// beside them the shipped binaries, libraries and caches that must stay
// behind. It returns the profile root, the logical path of each file the
// manifest must take with the rule that takes it, and the logical paths of
// the files it must not take. Every byte is made up.
func antigravityProfile(t *testing.T) (root string, taken map[string]string, left []string) {
	t.Helper()
	root = t.TempDir()
	taken = map[string]string{}
	write := func(rel, rule string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("synthetic "+rel), 0o644); err != nil {
			t.Fatal(err)
		}
		if rule == "" {
			left = append(left, rel)
		} else {
			taken[rel] = "antigravity." + rule
		}
	}

	app := ".gemini/antigravity/"
	write(app+"conversations/c1.db", "app_conversations")
	write(app+"conversations/c1.db-wal", "app_conversations")
	write(app+"conversations/c1.db-shm", "app_conversations")
	write(app+"conversation_summaries.db", "app_summaries")
	write(app+"conversation_summaries.db-wal", "app_summaries")
	write(app+"conversation_summaries.db-shm", "app_summaries")
	write(app+"brain/c1/.system_generated/logs/transcript.jsonl", "app_brain")
	write(app+"brain/c1/.system_generated/steps/1/content.md", "app_brain")
	write(app+"brain/c1/.system_generated/worktrees/w1/main.go", "app_brain")
	write(app+"brain/c1/.system_generated/worktrees/w1/node_modules/dep/index.js", "")
	write(app+"annotations/c1.pbtxt", "app_annotations")
	write(app+"antigravity_state.pbtxt", "app_state")
	write(app+"agyhub_summaries_proto.pb", "app_state")
	write(app+"installation_id", "app_state")
	write(app+"daemon/hub_1.json", "app_daemon")
	write(app+"presence/c1.lock", "app_daemon")
	write(app+"sidecar_data/swarm/swarm_board/events/e1.json", "app_sidecar_data")
	write(app+"scratch/notes.md", "app_scratch")
	write(app+"builtin/skills/demo/SKILL.md", "app_builtin")
	write(app+"crashes/crash_1_c1.log", "app_crashes")
	write(app+"plugin_data/gdocs/token.json", "app_plugin_credentials")
	// Shipped or regenerable content, never evidence.
	write(app+"bin/agentapi", "")
	write(app+"lib/node_modules/sidecar_sdk/index.mjs", "")
	write(app+"cache/marketplaces/official/marketplace.json", "")
	write(app+"plugin_data/gdocs/bin/gdocs-1", "")

	cli := ".gemini/antigravity-cli/"
	write(cli+"conversations/c2.db", "cli_conversations")
	write(cli+"conversations/c2.db-wal", "cli_conversations")
	write(cli+"conversation_summaries.db", "cli_summaries")
	write(cli+"conversation_summaries.db-shm", "cli_summaries")
	write(cli+"brain/c2/.system_generated/steps/1/content.md", "cli_brain")
	write(cli+"annotations/c2.pbtxt", "cli_annotations")
	write(cli+"history.jsonl", "cli_history")
	write(cli+"settings.json", "cli_settings")
	write(cli+"jetski_state.pbtxt", "cli_state")
	write(cli+"jetbox_summaries_proto.pb", "cli_state")
	write(cli+"installation_id", "cli_state")
	write(cli+"implicit/c2.pb", "cli_implicit")
	write(cli+"cache/last_conversations.json", "cli_cache")
	write(cli+"cache/default_project_id.txt", "cli_cache")
	write(cli+"daemon/d1.json", "cli_daemon")
	write(cli+"presence/c2.lock", "cli_daemon")
	write(cli+"builtin/skills/demo/SKILL.md", "cli_builtin")
	write(cli+"log/cli-20261130_145659.log", "cli_logs")
	write(cli+"crashes/crash_2_c2.log", "cli_crashes")
	write(cli+"antigravity-oauth-token", "cli_oauth_token")
	write(cli+"plugin_data/gdocs/token.json", "cli_plugin_credentials")
	write(cli+"bin/agentapi", "")
	write(cli+"cache/marketplaces/official/marketplace.json", "")
	write(cli+"cache/onboarding.json", "cli_cache")
	write(cli+"cache/conversation_metadata.json", "cli_cache")
	write(cli+"cache/projects.json", "cli_cache")
	write(cli+"hooks.json", "cli_hooks")
	write(cli+"updater/update_status.json", "cli_updater")
	write(cli+"updater/update.lock", "cli_updater")
	write(cli+"last_check.timestamp", "cli_updater")
	// cli.log is a link to the newest log; a link is recorded, never followed.
	if err := os.Symlink("log/cli-20261130_145659.log", filepath.Join(root, filepath.FromSlash(cli+"cli.log"))); err != nil {
		write(cli+"cli.log", "cli_logs")
	} else {
		taken[cli+"cli.log"] = "antigravity.cli_logs"
	}

	cfg := ".gemini/config/"
	write(cfg+"config.json", "config_settings")
	write(cfg+"mcp_config.json", "config_mcp")
	write(cfg+"projects/p1.json", "config_projects")
	write(cfg+"plugins/gdocs/plugin.json", "config_plugins")
	write(cfg+"sidecars/nightly/sidecar.json", "config_sidecars")
	write(cfg+"skills.json", "config_skills")
	write(cfg+"rules.json", "config_instructions")
	write(cfg+"workflows.json", "config_instructions")
	write(cfg+"plugins.json", "config_plugins")
	write(cfg+"agents.json", "config_agents")
	write(cfg+"config.json.bak", "")
	write(cfg+".migrated", "config_state")
	write(cfg+"node_modules/sidecar_sdk/index.mjs", "")

	ide := ".gemini/antigravity-ide/"
	write(ide+"conversations/c3.db", "ide_conversations")
	write(ide+"conversation_summaries.db", "ide_conversations")
	write(ide+"conversation_summaries.db-wal", "ide_conversations")
	write(ide+"annotations/c3.pbtxt", "ide_annotations")
	write(ide+"brain/c3/.system_generated/logs/transcript.jsonl", "ide_brain")
	write(ide+"knowledge/k1/metadata.json", "ide_knowledge")
	write(ide+"knowledge.lock", "ide_knowledge")

	// The IDE upgrade backup holds conversation data and is evidence; its
	// shipped binaries are not.
	bk := ".gemini/antigravity-backup/"
	write(bk+"conversations/b1.db", "ide_backup")
	write(bk+"brain/b1/.system_generated/logs/transcript.jsonl", "ide_backup")
	write(bk+"bin/webm_encoder", "")

	// Gemini CLI's own files sit in the same ~/.gemini and are not Antigravity's.
	write(".gemini/tmp/h1/chats/session.json", "")
	write(".gemini/oauth_creds.json", "")

	// The per-platform directories: the Electron profile of the desktop app,
	// its log directory, and the IDE's VS Code-fork profile.
	var electron, ideApp, logs, suffix, scope, secrets string
	// writeFolded writes a file under a lower-case "antigravity" directory
	// and records it under the spelling the collector will report: the
	// directory's real name, which on a case-insensitive volume is whichever
	// spelling created it first, here the lower-case one.
	writeFolded := func(rel, rule string) {
		t.Helper()
		write(rel, "")
		delete(taken, rel)
		left = left[:len(left)-1]
		// rel is slash-separated, like the logical paths it is compared with.
		parent, base := path.Dir(path.Dir(rel)), path.Base(rel)
		entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(parent)))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !strings.EqualFold(e.Name(), "antigravity") {
				continue
			}
			if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(parent), e.Name(), base)); err == nil {
				taken[parent+"/"+e.Name()+"/"+base] = "antigravity." + rule
			}
		}
	}
	switch runtime.GOOS {
	case "darwin":
		electron, ideApp, logs, suffix = "Library/Application Support/Antigravity/", "Library/Application Support/Antigravity IDE/", "Library/Logs/Antigravity/", "macos"
		scope = "Library/Application Support/antigravity/credential-user-scope"
		secrets = "Library/Application Support/antigravity/plugin-secrets.json"
	case "windows":
		electron, ideApp, logs, suffix = "AppData/Roaming/Antigravity/", "AppData/Roaming/Antigravity IDE/", "AppData/Roaming/Antigravity/logs/", "windows"
		scope = "AppData/Roaming/antigravity/credential-user-scope"
		secrets = "AppData/Roaming/antigravity/plugin-secrets.json"
	default:
		electron, ideApp, logs, suffix = ".config/Antigravity/", ".config/Antigravity IDE/", ".config/Antigravity/logs/", "linux"
		scope = ".config/antigravity/credential-user-scope"
		secrets = ".config/antigravity/plugin-secrets.json"
	}
	// The profile directory and the lower-case directory are one directory on
	// a case-insensitive volume, and two on Linux. These are written first and
	// in lower case, so that on a case-insensitive volume the directory's real
	// name is the lower-case one; the macOS and Windows rules match either
	// spelling by pattern and must report that real name, once. A literal
	// "Antigravity" in the manifest would report the other spelling.
	writeFolded(scope, "app_credential_scope_"+suffix)
	writeFolded(secrets, "cli_plugin_secrets_"+suffix)
	// Cookies, and on Linux and Windows the Local State that holds their
	// key, are browser data: only --include-browser takes them.
	write(electron+"Cookies", "")
	write(electron+"Cookies-journal", "")
	write(electron+"Partitions/anon/Cookies", "")
	if runtime.GOOS == "darwin" {
		write(electron+"Local State", "app_state_"+suffix)
	} else {
		write(electron+"Local State", "")
	}
	write(electron+"Preferences", "app_state_"+suffix)
	write(electron+"Network Persistent State", "app_state_"+suffix)
	write(electron+"app_storage.json", "app_state_"+suffix)
	write(electron+"window_state.json", "app_state_"+suffix)
	write(electron+".updaterId", "app_chromium_state_"+suffix)
	write(electron+"DIPS", "app_chromium_state_"+suffix)
	write(electron+"DIPS-wal", "app_chromium_state_"+suffix)
	write(electron+"TransportSecurity", "app_chromium_state_"+suffix)
	if runtime.GOOS == "windows" {
		// Windows keeps the cookie and Trust Tokens stores under Network/;
		// only a Windows runner exercises these lines.
		write(electron+"Network/Cookies", "")
		write(electron+"Network/Cookies-journal", "")
		write(electron+"Network/Trust Tokens", "app_chromium_state_"+suffix)
		write(electron+"Network/Trust Tokens-journal", "app_chromium_state_"+suffix)
		write(electron+"Network/Network Persistent State", "app_state_"+suffix)
		write(electron+"Network/TransportSecurity", "app_chromium_state_"+suffix)
		write(electron+"Partitions/anon/Network/Network Persistent State", "app_state_"+suffix)
		write(electron+"Partitions/anon/Network/Trust Tokens", "app_chromium_state_"+suffix)
		write(electron+"Partitions/anon/Network/Trust Tokens-journal", "app_chromium_state_"+suffix)
		write(electron+"Trust Tokens", "")
		// Not evidence: the lock file, a migration marker, shader caches and
		// the app's Node wrapper.
		write(electron+"lockfile", "")
		write(electron+"Network/NetworkDataMigrated", "")
		write(electron+"GrShaderCache/data_0", "")
		write(electron+"ShaderCache/data_0", "")
		write(electron+"bin/agy-node.cmd", "")
	} else {
		write(electron+"Trust Tokens", "app_chromium_state_"+suffix)
		write(electron+"Trust Tokens-journal", "app_chromium_state_"+suffix)
	}
	write(electron+"Partitions/anon/Trust Tokens", "app_chromium_state_"+suffix)
	write(electron+"Local Storage/leveldb/000003.log", "app_state_"+suffix)
	write(electron+"Session Storage/000003.log", "app_state_"+suffix)
	write(electron+"Partitions/anon/Local Storage/leveldb/000003.log", "app_state_"+suffix)
	write(electron+"Partitions/anon/Preferences", "app_state_"+suffix)
	write(logs+"main.log", "app_logs_"+suffix)
	write(logs+"language_server.log", "app_logs_"+suffix)
	write(ideApp+"User/globalStorage/state.vscdb", "ide_state_"+suffix)
	write(ideApp+"User/globalStorage/state.vscdb-wal", "ide_state_"+suffix)
	write(ideApp+"User/workspaceStorage/w1/state.vscdb", "ide_state_"+suffix)
	write(ideApp+"User/settings.json", "ide_settings_"+suffix)
	write(ideApp+"logs/main.log", "ide_logs_"+suffix)
	// Chromium's caches and the app's own helper script.
	write(electron+"Cache/Cache_Data/f_000001", "")
	write(electron+"Code Cache/js/index", "")
	write(electron+"GPUCache/data_0", "")
	write(electron+"DawnGraphiteCache/data_0", "")
	write(electron+"Shared Dictionary/db", "")
	write(electron+"declarative_performance_observer.db", "")
	write(electron+"SingletonLock", "")
	write(electron+"Crashpad/client_id", "")
	write(electron+"Dictionaries/en-US-10-1.bdic", "")
	write(electron+"bin/agy-node", "")
	write(electron+"DevToolsActivePort", "")
	write(app+"bin/agentapi.bat", "")
	write(ideApp+"User/History/h1/entries.json", "ide_history_"+suffix)
	return root, taken, left
}

// TestAntigravityEvidenceIsTakenUnderTheRightRuleAndCachesAreNot runs the
// built-in manifest over a synthetic profile and checks both directions:
// each evidence file is acquired under the rule that names its surface, and
// nothing else (shipped binaries, libraries, caches, Gemini CLI's files) is.
func TestAntigravityEvidenceIsTakenUnderTheRightRuleAndCachesAreNot(t *testing.T) {
	root, taken, left := antigravityProfile(t)
	man, err := products.Manifest("antigravity")
	if err != nil || man == nil {
		t.Fatalf("Manifest(antigravity) = %v, %v", man, err)
	}
	pkg := filepath.Join(t.TempDir(), "case.adfir")
	b, err := casepkg.New(pkg, "TEST-AGY", casepkg.CaseInfo{OperatorOSUser: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	st, err := Run(b, man, Options{
		ProfileRoot: root,
		ConfigRoot:  filepath.Join(root, ".gemini", "antigravity"),
		SystemRoot:  root,
		Product:     "antigravity",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	if st.Failed != 0 {
		t.Errorf("collection recorded %d failures", st.Failed)
	}
	if res, err := casepkg.Verify(pkg); err != nil || len(res.Problems) != 0 {
		t.Fatalf("package does not verify: %v %v", err, res.Problems)
	}
	mf, err := casepkg.ReadManifest(pkg)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, a := range mf.Artifacts {
		// An absent literal path, and a subtree the collector's standing
		// policy skipped (recorded as one row for the directory), are not
		// acquisitions.
		if a.Status == casepkg.StatusNotPresent || a.Status == casepkg.StatusSkippedPolicy {
			continue
		}
		if _, dup := got[a.LogicalPath]; dup {
			t.Errorf("%s recorded more than once", a.LogicalPath)
		}
		got[a.LogicalPath] = a.CollectorRule
		if a.Product != "antigravity" {
			t.Errorf("%s attributed to product %q", a.LogicalPath, a.Product)
		}
	}
	for path, rule := range taken {
		if got[path] != rule {
			t.Errorf("%s: taken by rule %q, want %q", path, got[path], rule)
		}
	}
	for _, path := range left {
		if rule, ok := got[path]; ok {
			t.Errorf("%s was taken by rule %s; shipped, cache and other products' files stay behind", path, rule)
		}
	}
	var extra []string
	for path := range got {
		if _, ok := taken[path]; !ok {
			extra = append(extra, path)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("files taken that the profile layout does not list as evidence:\n%s", strings.Join(extra, "\n"))
	}
	// The collected credential files carry the credentials type and the
	// critical sensitivity of the other products' token files.
	for _, a := range mf.Artifacts {
		if a.Status == casepkg.StatusNotPresent {
			continue
		}
		if strings.HasSuffix(a.LogicalPath, "antigravity-oauth-token") && (a.ArtifactType != "credentials" || a.Sensitivity != "critical") {
			t.Errorf("oauth token fallback file recorded as %s/%s", a.ArtifactType, a.Sensitivity)
		}
	}
}
