// Package envhint finds agent directories that an environment variable
// may have moved (issue #79). It text-searches the files that set a
// user's or the system's environment for the variables in products.json
// config_env. Nothing is executed or evaluated: a shell file's assignment
// is reported only. A plain NAME=/absolute/path line in /etc/environment
// or an environment.d *.conf file (no shell involved) also yields the
// path, which the caller may collect as an extra config root.
//
// Reads are bounded (maxFileBytes per file, maxFiles per scan) and never
// go through a symbolic link: every path component is checked against its
// parent's directory listing, so a tree can not point the search outside
// itself. launchd property lists and the Windows registry are not read.
package envhint

import (
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/efij/AgentDFIR/v5/internal/products"
)

const (
	maxFileBytes = 1 << 20 // per file; the rest of a larger file is not searched
	maxFiles     = 256     // per scan
	maxText      = 256     // bytes of the matching line kept in a hint
)

// HomeMarkers are the per-user startup files, relative to a home. A
// directory holding one of them is treated as a home.
var HomeMarkers = []string{
	".bashrc", ".bash_profile", ".bash_login", ".profile",
	".zshrc", ".zprofile", ".zshenv", ".zlogin",
	".pam_environment", ".config/fish/config.fish",
}

// userGlobs and systemFiles: "dir/*" and "dir/*.conf" list one directory.
var userGlobs = []string{".config/environment.d/*.conf"}

var systemFiles = []string{
	"environment", "environment.d/*.conf",
	"profile", "profile.d/*", "bash.bashrc",
	"zsh/*", "zshenv", "zprofile", "zshrc", "zlogin",
}

// systemDirs: macOS keeps /etc as a link to private/etc, which is never
// followed, so both are searched.
var systemDirs = []string{"etc", "private/etc"}

// Marker is a pseudo-product whose config files are HomeMarkers, for
// collector.DiscoverProfiles-style home discovery.
func Marker() products.Product {
	return products.Product{ID: "env-startup-files", ConfigFiles: HomeMarkers}
}

// Scope is one system root and the homes under it, as slash paths in the
// scanned fs.FS ("." is the top of the tree).
type Scope struct {
	System string
	Homes  []string
}

// Scopes groups homes under the system root they belong to:
// <root>/home/<u> and <root>/Users/<u> belong to <root>, any other home
// to its parent directory (<root>/root).
func Scopes(homes []string) []Scope {
	var out []Scope
	idx := map[string]int{}
	for _, h := range homes {
		sys := "."
		if h != "." {
			d := path.Dir(h)
			switch path.Base(d) {
			case "home", "Users", "users":
				sys = path.Dir(d)
			default:
				sys = d
			}
		}
		i, ok := idx[sys]
		if !ok {
			i = len(out)
			idx[sys] = i
			out = append(out, Scope{System: sys})
		}
		out[i].Homes = append(out[i].Homes, h)
	}
	if len(out) == 0 {
		out = append(out, Scope{System: "."})
	}
	return out
}

// Hint is one line that sets a relocation variable.
type Hint struct {
	File     string `json:"file"` // "/"-rooted path inside the scanned tree
	Line     int    `json:"line"`
	Variable string `json:"variable"`
	Product  string `json:"product"`
	Text     string `json:"text"`                 // the line, trimmed and bounded
	Path     string `json:"plain_path,omitempty"` // plain absolute value (environment files only)
	Root     string `json:"-"`                    // system root the value resolves against
}

// Dir is Path inside the scanned tree as an fs.FS path, or "".
func (h Hint) Dir() string {
	if h.Path == "" {
		return ""
	}
	p := path.Join(h.Root, strings.TrimPrefix(h.Path, "/"))
	if !fs.ValidPath(p) {
		return ""
	}
	return p
}

type scanner struct {
	fsys     fs.FS
	vars     map[string]string // variable -> product
	names    []string
	dirs     map[string]map[string]fs.DirEntry
	seen     map[string]bool
	files    int
	capped   bool
	hints    []Hint
	problems []string
}

// Scan searches every scope's homes and system files. It returns the hints
// in scan order and the reasons any file was not (fully) searched.
func Scan(fsys fs.FS, scopes []Scope, prods []products.Product) ([]Hint, []string) {
	s := &scanner{fsys: fsys, vars: map[string]string{}, dirs: map[string]map[string]fs.DirEntry{}, seen: map[string]bool{}}
	for _, p := range prods {
		for _, v := range p.ConfigEnv {
			if _, dup := s.vars[v]; !dup && v != "" {
				s.vars[v] = p.ID
				s.names = append(s.names, v)
			}
		}
	}
	sort.Strings(s.names)
	if len(s.names) == 0 {
		return nil, nil
	}
	for _, sc := range scopes {
		for _, h := range sc.Homes {
			for _, f := range HomeMarkers {
				s.file(path.Join(h, f), sc.System, false)
			}
			for _, g := range userGlobs {
				s.glob(path.Join(h, g), sc.System)
			}
		}
	}
	for _, sc := range scopes {
		for _, d := range systemDirs {
			for _, f := range systemFiles {
				p := path.Join(sc.System, d, f)
				if strings.Contains(f, "*") {
					s.glob(p, sc.System)
				} else {
					s.file(p, sc.System, f == "environment")
				}
			}
		}
	}
	return s.hints, s.problems
}

// RealDir reports whether p is a directory reached without passing
// through a symbolic link.
func RealDir(fsys fs.FS, p string) bool {
	if p == "." {
		return true
	}
	s := &scanner{fsys: fsys, dirs: map[string]map[string]fs.DirEntry{}}
	e, ok := s.entry(p)
	return ok && e.IsDir()
}

func (s *scanner) list(dir string) map[string]fs.DirEntry {
	if m, ok := s.dirs[dir]; ok {
		return m
	}
	m := map[string]fs.DirEntry{}
	ents, _ := fs.ReadDir(s.fsys, dir) // a missing directory is the common case
	for _, e := range ents {
		m[e.Name()] = e
	}
	s.dirs[dir] = m
	return m
}

// entry returns p's directory entry if every ancestor is a real directory.
func (s *scanner) entry(p string) (fs.DirEntry, bool) {
	if !fs.ValidPath(p) || p == "." {
		return nil, false
	}
	parent := path.Dir(p)
	if parent != "." {
		pe, ok := s.entry(parent)
		if !ok || !pe.IsDir() {
			return nil, false
		}
	}
	e := s.list(parent)[path.Base(p)]
	return e, e != nil
}

// glob lists the directory of a "dir/*" or "dir/*.conf" pattern.
func (s *scanner) glob(pat, root string) {
	dir, suffix := path.Dir(pat), strings.TrimPrefix(path.Base(pat), "*")
	if e, ok := s.entry(dir); !ok || !e.IsDir() {
		return
	}
	names := make([]string, 0)
	for n := range s.list(dir) {
		if strings.HasSuffix(n, suffix) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	env := strings.HasSuffix(dir, "environment.d")
	for _, n := range names {
		s.file(path.Join(dir, n), root, env)
	}
}

func (s *scanner) problem(format string, args ...any) {
	s.problems = append(s.problems, fmt.Sprintf(format, args...))
}

func (s *scanner) file(p, root string, env bool) {
	if s.seen[p] {
		return
	}
	e, ok := s.entry(p)
	if !ok {
		return
	}
	s.seen[p] = true
	if e.Type()&fs.ModeSymlink != 0 {
		s.problem("/%s: symbolic link, not followed", p)
		return
	}
	if !e.Type().IsRegular() {
		return
	}
	if s.files >= maxFiles {
		if !s.capped {
			s.problem("stopped at the %d file limit; /%s and later startup files were not searched", maxFiles, p)
		}
		s.capped = true
		return
	}
	s.files++
	f, err := s.fsys.Open(p)
	if err != nil {
		s.problem("/%s: %v", p, err)
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	f.Close()
	if err != nil {
		s.problem("/%s: %v", p, err)
		return
	}
	if len(data) > maxFileBytes {
		data = data[:maxFileBytes]
		s.problem("/%s: only the first %d bytes were searched", p, maxFileBytes)
	}
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		name := s.match(line)
		if name == "" {
			continue
		}
		h := Hint{File: "/" + p, Line: i + 1, Variable: name, Product: s.vars[name], Text: bounded(line), Root: root}
		if env {
			h.Path = plainPath(line, name)
		}
		s.hints = append(s.hints, h)
	}
}

// match returns the variable the line assigns: the name as a whole word,
// not a $NAME or ${NAME} reference, followed by "=" or a blank (export
// NAME=, fish "set -gx NAME v", pam_env "NAME DEFAULT=").
func (s *scanner) match(line string) string {
	for _, name := range s.names {
		for off := 0; ; {
			i := strings.Index(line[off:], name)
			if i < 0 {
				break
			}
			i += off
			end := i + len(name)
			off = end
			if i > 0 && (isWord(line[i-1]) || line[i-1] == '$' || line[i-1] == '{') {
				continue
			}
			if end < len(line) && (line[end] == '=' || line[end] == ' ' || line[end] == '\t') {
				return name
			}
		}
	}
	return ""
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// plainPath returns the value of an exact NAME=/abs/path line, or "" when
// anything would need a shell: $ ` \ quotes inside, a relative path, "..".
func plainPath(line, name string) string {
	v, ok := strings.CutPrefix(line, name+"=")
	if !ok {
		return ""
	}
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		v = v[1 : len(v)-1]
	}
	if !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "$`\\\"'") {
		return ""
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	for _, el := range strings.Split(v, "/") {
		if el == ".." {
			return ""
		}
	}
	return path.Clean(v)
}

func bounded(s string) string {
	if len(s) <= maxText {
		return s
	}
	s = s[:maxText]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
