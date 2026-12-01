package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/collector"
	"github.com/efij/AgentDFIR/v5/internal/envhint"
	"github.com/efij/AgentDFIR/v5/internal/products"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

// relocation is the issue #79 search of one collection root: lines in
// startup and environment files that set a variable moving an agent's
// config directory (see internal/envhint).
type relocation struct {
	root     string // OS path the hints' fs paths are relative to
	hints    []envhint.Hint
	problems []string
	// env reads the collector's own environment; set only for a live
	// root, where a hint's variable may already be in effect.
	env func(string) string
}

// findRelocations searches root ("/" live, or an offline tree) for the
// given homes (OS paths), the system files under their system roots, and
// those under the extra system roots (fs paths inside root).
func findRelocations(root string, homes []string, systems ...string) relocation {
	prods, err := products.All()
	if err != nil {
		return relocation{root: root}
	}
	var rel []string
	for _, h := range homes {
		if r, err := filepath.Rel(root, h); err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator)) {
			rel = append(rel, filepath.ToSlash(r))
		}
	}
	scopes := envhint.Scopes(rel)
	for _, sys := range systems {
		if !slices.ContainsFunc(scopes, func(s envhint.Scope) bool { return s.System == sys }) {
			scopes = append(scopes, envhint.Scope{System: sys})
		}
	}
	h, p := envhint.Scan(os.DirFS(root), scopes, prods)
	r := relocation{root: root, hints: h, problems: p}
	if root == "/" {
		r.env = os.Getenv
	}
	return r
}

// nestedSystemRoots lists root's direct subdirectories holding an etc
// directory: image volumes staged as vol<N>/, triage trees with one
// folder per drive.
func nestedSystemRoots(root string) []string {
	ents, _ := os.ReadDir(root)
	fsys := os.DirFS(root)
	var out []string
	for _, e := range ents {
		if e.IsDir() && (envhint.RealDir(fsys, e.Name()+"/etc") || envhint.RealDir(fsys, e.Name()+"/private/etc")) {
			out = append(out, e.Name())
		}
	}
	return out
}

// collectable reports whether any hint names a plain directory present in
// the tree.
func (r relocation) collectable() bool {
	for _, h := range r.hints {
		if d := h.Dir(); d != "" && envhint.RealDir(os.DirFS(r.root), d) {
			return true
		}
	}
	return false
}

// collect logs every hint to collection.jsonl and collects each plain
// path as an extra config root of its product when manifest returns one
// (only the ${CONFIG_ROOT} entries, so the profile and system entries are
// not read twice). done holds config roots already collected this round.
// It returns the summary lines to print.
func (r relocation) collect(b *casepkg.Builder, base collector.Options, manifest func(pid string) *products.CollectorManifest, done map[string]bool) (*collector.Stats, []string, error) {
	total := &collector.Stats{}
	var lines []string
	var firstErr error
	fsys := os.DirFS(r.root)
	for _, h := range r.hints {
		fields := map[string]any{"file": h.File, "line": h.Line, "variable": h.Variable, "product": h.Product, "text": h.Text}
		status, reason, dir := "not_collected", "shell value not evaluated", ""
		if h.Path != "" {
			fields["plain_path"] = h.Path
			reason = "directory not present"
			if d := h.Dir(); d != "" && envhint.RealDir(fsys, d) {
				dir = filepath.Join(r.root, filepath.FromSlash(d))
				reason = "not a product collected in this run"
			}
		}
		if dir == "" && r.env != nil {
			// The variable is set for this collector too and its value was
			// collected as the config root (the shell file may agree or not).
			if v := r.env(h.Variable); v != "" && done[v] && (h.Path == "" || h.Path == v) {
				status, reason = "collected_via_environment", ""
				fields["config_root"] = v
			}
		}
		if dir != "" {
			if done[dir] {
				status, reason = "collected", "already collected as a config root"
			} else if man := manifest(h.Product); man != nil {
				opts := base
				opts.ProfileRoot, opts.ConfigRoot, opts.SystemRoot, opts.Product, opts.User = "", dir, r.root, h.Product, ""
				_ = b.Log("collection_run_started", map[string]any{"product": h.Product, "config_root": dir, "relocation_hint": fmt.Sprintf("%s:%d", h.File, h.Line)})
				st, err := collector.Run(b, configOnly(man), opts)
				_ = b.Log("collection_run_finished", map[string]any{"product": h.Product, "acquired": st.Acquired, "symlinks": st.Symlinks, "skipped": st.Skipped, "failed": st.Failed, "bytes": st.TotalBytes})
				addStats(total, st)
				if err != nil && firstErr == nil {
					firstErr = err
				}
				done[dir] = true
				status, reason = "collected", ""
				lines = append(lines, fmt.Sprintf("Relocated: %s collected for %s (found through relocation hint %s:%d)", sanitize.Terminal(h.Path), h.Product, sanitize.Terminal(h.File), h.Line))
			}
		}
		fields["status"] = status
		if reason != "" {
			fields["reason"] = reason
		}
		if dir != "" {
			fields["config_root"] = dir
		}
		_ = b.Log("relocation_hint", fields)
		if status == "not_collected" {
			lines = append(lines, "Warning:   "+hintWarning(h, reason))
		}
	}
	for _, p := range r.problems {
		_ = b.Log("relocation_search_limited", map[string]any{"problem": p})
		lines = append(lines, "Warning:   relocation search: "+sanitize.Terminal(p))
	}
	return total, lines, firstErr
}

func hintWarning(h envhint.Hint, reason string) string {
	return fmt.Sprintf("agent directory may be relocated: %s set in %s:%d (%s); not collected: %s", h.Variable, sanitize.Terminal(h.File), h.Line, h.Product, reason)
}

// configOnly keeps the manifest paths under ${CONFIG_ROOT}.
func configOnly(m *products.CollectorManifest) *products.CollectorManifest {
	out := &products.CollectorManifest{Product: m.Product}
	for _, e := range m.Entries {
		var paths []string
		for _, p := range e.Paths {
			if strings.HasPrefix(p, "${CONFIG_ROOT}") {
				paths = append(paths, p)
			}
		}
		if len(paths) > 0 {
			e.Paths = paths
			out.Entries = append(out.Entries, e)
		}
	}
	return out
}
