package rulepack

import (
	"path"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

// derivedFields are field names a rule may use that no adapter stores;
// each is computed from what the record does hold. compileCond binds one
// only for a rule that names it, and condProg.eval calls it only when Raw
// lacks the field, so other rules pay nothing. The record is passed by
// value: a pointer through this indirect call would move every evaluated
// record to the heap (TestMatchRecordDoesNotAllocate).
var derivedFields = map[string]func(endpoint.Record) []string{
	"TargetDirectory": func(r endpoint.Record) []string { return dirs(r, "TargetFilename") },
	"ImageDirectory":  func(r endpoint.Record) []string { return dirs(r, "Image") },
	// QueryParent drops the first label; no public-suffix logic.
	"QueryParent": func(r endpoint.Record) []string {
		var out []string
		for _, q := range r.Raw["QueryName"] {
			if _, p, ok := strings.Cut(q, "."); ok && p != "" {
				out = append(out, p)
			}
		}
		return out
	},
	// FileOp is the normalized create/modify/delete/open, which Linux and
	// macOS adapters hold only on the record (U31 file deletion).
	"FileOp": func(r endpoint.Record) []string {
		if r.FileOp == "" {
			return nil
		}
		return []string{r.FileOp}
	},
}

// dirs is the directory of each value of field: Windows rules for a
// Windows source or a drive-letter or UNC path, else POSIX. A bare name
// has no directory.
func dirs(r endpoint.Record, field string) []string {
	win := contains([]string{"sysmon", "security", "eventlog"}, osSource(r)) // Windows sources less export
	var out []string
	for _, v := range r.Raw[field] {
		if win || (len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/')) || strings.HasPrefix(v, `\\`) {
			i := strings.LastIndexAny(v, `\/`)
			if i < 0 {
				continue
			}
			d := v[:i]
			if i == 0 { // a root-level file: the root itself
				d = v[:1]
			} else if len(d) == 2 && d[1] == ':' {
				d += `\`
			}
			out = append(out, d)
		} else if strings.Contains(v, "/") {
			out = append(out, path.Dir(v))
		}
	}
	return out
}
