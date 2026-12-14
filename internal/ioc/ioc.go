// Package ioc answers "was this machine hit by X?" for named AI-agent and
// developer-supply-chain incidents.
//
// An incident pack lists indicators copied from the incident's primary
// write-ups — package versions, domains, file names, hashes, repository
// names — and the source each came from. Matching is offline and
// read-only; nothing is resolved, fetched or executed.
//
// Evidence discipline: a hit says WHERE the indicator was seen, because
// that decides what it proves. A command the agent ran is OBSERVED; the
// same string in a tool's output was SEEN_IN_OUTPUT; in a user's question
// or the model's prose it is only MENTIONED (an analyst asking the agent
// about the incident is not the incident).
package ioc

import (
	"embed"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

// now is the clock review_by is checked against; tests replace it.
var now = time.Now

// Indicator kinds.
const (
	KindPackage      = "package"       // Ecosystem/Value, optional Versions, FromVersion or BelowVersion
	KindDomain       = "domain"        // host or parent domain; IPs too
	KindURL          = "url"           // URL prefix without scheme
	KindPath         = "path"          // file name or path fragment
	KindSHA256       = "sha256"        // file content hash
	KindRepoName     = "repo_name"     // repository or owner/repo
	KindString       = "string"        // literal, ≥ 8 characters
	KindCommandRegex = "command_regex" // RE2 over command lines, ≤ 1 KiB
	// KindVSCodeExtension is an editor extension: Value publisher.name
	// (VS Code, its forks and Open VSX share the id), optional Versions,
	// FromVersion or BelowVersion like a package.
	KindVSCodeExtension = "vscode_extension"
	// Kinds matched only against named fields of log records (hunt.go
	// scanRecord), never against free text.
	KindMD5     = "md5"          // Sysmon Hashes MD5=, Zeek files md5
	KindField   = "field"        // Value in one of Fields; short values are safe here
	KindCIDR    = "cidr"         // netip prefix over source and destination addresses
	KindGlob    = "glob"         // path.Match pattern over file paths and names
	KindFavicon = "favicon_mmh3" // Shodan http.favicon.hash, equality
	KindPort    = "port"         // destination port or range N-M; always low: context, never a HIT alone
)

// Indicator is one observable.
type Indicator struct {
	Kind        string   `json:"kind"`
	Value       string   `json:"value"`
	Ecosystem   string   `json:"ecosystem,omitempty"`
	Versions    []string `json:"versions,omitempty"`
	FromVersion string   `json:"from_version,omitempty"`
	// BelowVersion marks every version before the fixed one as affected:
	// a vulnerable-version range rather than a list of malicious releases.
	BelowVersion string `json:"below_version,omitempty"`
	Confidence   string `json:"confidence,omitempty"` // high (default) | medium | low
	Note         string `json:"note,omitempty"`
	// FileName, for a sha256 indicator, names the file the hash belongs to,
	// so a directory walk hashes only files of that name.
	FileName string `json:"file_name,omitempty"`
	// Fields names the record fields a field indicator is matched in: a
	// Raw source key, or cmdline, url, user or file_name (fieldValues).
	Fields []string `json:"fields,omitempty"`
	// Source names who reported the indicator. ReviewBy (YYYY-MM-DD) is
	// when it needs review again; past that date Parse skips it as stale.
	Source   string `json:"source,omitempty"`
	ReviewBy string `json:"review_by,omitempty"`

	re  *regexp.Regexp
	low string // Value lowercased once by Parse (path, repo_name, string, field)
	pfx netip.Prefix
	// Decoys (decoys.go): the planting run's records in the hour after
	// PlantedOn are not hits, and skip drops records the decoy's rule ignores.
	planter       string
	plantedAt     time.Time
	afterPlanting bool
	skip          func(endpoint.Record) bool
	children      bool // field: the value also matches as the parent of a path
}

// Incident is one named incident and its indicators.
type Incident struct {
	ID         string      `json:"id"`
	Title      string      `json:"title"`
	Summary    string      `json:"summary,omitempty"`
	FirstSeen  string      `json:"first_seen,omitempty"` // YYYY-MM-DD
	LastSeen   string      `json:"last_seen,omitempty"`
	Sources    []string    `json:"sources,omitempty"`
	Indicators []Indicator `json:"indicators"`
	Origin     string      `json:"-"` // embedded pack name or file path
	// Stale counts indicators Parse skipped because their review_by date
	// has passed.
	Stale int `json:"-"`
}

// Pack is a file of incidents.
type Pack struct {
	Pack      string     `json:"pack"`
	Version   string     `json:"version"`
	Note      string     `json:"note,omitempty"`
	Incidents []Incident `json:"incidents"`
}

// Limits for untrusted feeds.
const (
	MaxFileBytes  = 16 << 20
	MaxIndicators = 50000
	MaxRegexLen   = 1024
	MinStringLen  = 8
)

//go:embed packs/*.json
var embedded embed.FS

//go:embed optin/*.json
var embeddedOptIn embed.FS

// Embedded returns the incidents shipped with the binary.
func Embedded() ([]Incident, error) { return readEmbedded(embedded, "packs", "embedded:") }

// EmbeddedOptIn returns the shipped incidents that run only when named.
func EmbeddedOptIn() ([]Incident, error) {
	return readEmbedded(embeddedOptIn, "optin", "embedded-optin:")
}

func readEmbedded(fsys embed.FS, dir, origin string) ([]Incident, error) {
	entries, err := fsys.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Incident
	for _, e := range entries {
		b, err := fsys.ReadFile(dir + "/" + e.Name())
		if err != nil {
			return nil, err
		}
		inc, _, err := Parse(b, origin+e.Name())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		out = append(out, inc...)
	}
	return out, nil
}

// ForSelection returns the incidents named by ids. With no ids (or "all") it
// is the default set, embedded plus extra. Naming ids also reaches the opt-in
// pack. extra goes last so that, with a repeated id, the user's file wins.
func ForSelection(extra []Incident, ids []string) ([]Incident, error) {
	all, err := Embedded()
	if err != nil {
		return nil, err
	}
	if len(ids) > 0 && !(len(ids) == 1 && ids[0] == "all") {
		opt, err := EmbeddedOptIn()
		if err != nil {
			return nil, err
		}
		all = append(all, opt...)
	}
	return Select(append(all, extra...), ids)
}

// LoadFile reads an incident pack, a STIX 2.1 bundle or a MISP event.
// skipped counts indicators whose form is not supported.
func LoadFile(path string) ([]Incident, int, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	if fi.Size() > MaxFileBytes {
		return nil, 0, fmt.Errorf("%s: %d bytes exceeds the %d-byte limit for IOC feeds", path, fi.Size(), MaxFileBytes)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return Parse(b, path)
}

// Parse detects the format and returns validated incidents.
func Parse(b []byte, origin string) ([]Incident, int, error) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(b, &probe); err != nil {
		return nil, 0, fmt.Errorf("not JSON: %w", err)
	}
	var incs []Incident
	skipped := 0
	var err error
	switch {
	case probe["incidents"] != nil:
		var p Pack
		if err = json.Unmarshal(b, &p); err != nil {
			return nil, 0, err
		}
		incs = p.Incidents
	case string(probe["type"]) == `"bundle"`:
		incs, skipped, err = parseSTIX(b, origin)
	case probe["Event"] != nil || probe["response"] != nil:
		incs, skipped, err = parseMISP(b, origin)
	default:
		return nil, 0, fmt.Errorf("unrecognised IOC format (want an agentdfir incident pack, a STIX 2.1 bundle or a MISP event)")
	}
	if err != nil {
		return nil, 0, err
	}
	total := 0
	for i := range incs {
		inc := &incs[i]
		inc.Origin = origin
		inc.Title = sanitize.Terminal(inc.Title)
		inc.Summary = sanitize.Terminal(inc.Summary)
		if inc.ID == "" {
			return nil, 0, fmt.Errorf("incident without id")
		}
		var keep []Indicator
		today := now().UTC().Format("2006-01-02")
		for _, ind := range inc.Indicators {
			if ind.ReviewBy != "" {
				if _, err := time.Parse("2006-01-02", ind.ReviewBy); err != nil {
					return nil, 0, fmt.Errorf("incident %s: review_by %q is not YYYY-MM-DD", inc.ID, ind.ReviewBy)
				}
				if ind.ReviewBy < today {
					inc.Stale++
					skipped++
					continue
				}
			}
			ok, err := ind.validate()
			if err != nil {
				return nil, 0, fmt.Errorf("incident %s: %w", inc.ID, err)
			}
			if !ok {
				skipped++
				continue
			}
			keep = append(keep, ind)
		}
		inc.Indicators = keep
		total += len(keep)
		if total > MaxIndicators {
			return nil, 0, fmt.Errorf("more than %d indicators", MaxIndicators)
		}
	}
	return incs, skipped, nil
}

// validate normalizes the indicator; ok=false drops it (too weak to match
// safely), err rejects the whole feed (malformed).
func (ind *Indicator) validate() (bool, error) {
	ind.Kind = strings.ToLower(strings.TrimSpace(ind.Kind))
	ind.Value = strings.TrimSpace(refang(ind.Value))
	if ind.Confidence == "" {
		ind.Confidence = "high"
	}
	if ind.Value == "" {
		return false, nil
	}
	switch ind.Kind {
	case KindDomain:
		ind.Value = strings.TrimSuffix(strings.ToLower(ind.Value), ".")
		return strings.Contains(ind.Value, ".") || strings.Contains(ind.Value, ":"), nil
	case KindURL:
		v := strings.ToLower(ind.Value)
		v = strings.TrimPrefix(strings.TrimPrefix(v, "https://"), "http://")
		ind.Value = v
		return len(v) >= MinStringLen, nil
	case KindPackage:
		if ind.Ecosystem == "" {
			ind.Ecosystem = "npm"
		}
		ind.Value = strings.ToLower(ind.Value)
		return true, nil
	case KindVSCodeExtension:
		ind.Value = strings.ToLower(ind.Value)
		// publisher.name: a dot, no spaces or path syntax.
		return strings.Contains(ind.Value, ".") && !strings.ContainsAny(ind.Value, " /\\@"), nil
	case KindSHA256:
		ind.Value = strings.ToLower(ind.Value)
		if len(ind.Value) != 64 {
			return false, nil
		}
		return true, nil
	case KindMD5:
		ind.Value = strings.ToLower(ind.Value)
		return len(ind.Value) == 32 && strings.Trim(ind.Value, "0123456789abcdef") == "", nil
	case KindField:
		if len(ind.Fields) == 0 {
			return false, fmt.Errorf("field indicator %q names no fields", ind.Value)
		}
		ind.low = strings.ToLower(ind.Value)
		return true, nil
	case KindCIDR:
		p, err := netip.ParsePrefix(ind.Value)
		if err != nil {
			return false, fmt.Errorf("cidr %q: %w", ind.Value, err)
		}
		ind.pfx = p.Masked()
		return true, nil
	case KindGlob:
		ind.low = strings.ToLower(strings.ReplaceAll(ind.Value, `\`, "/"))
		if _, err := path.Match(ind.low, ""); err != nil {
			return false, fmt.Errorf("glob %q: %w", ind.Value, err)
		}
		return true, nil
	case KindFavicon:
		_, err := strconv.ParseInt(ind.Value, 10, 32)
		return err == nil, nil
	case KindPort:
		lo, hi, ok := portRange(ind.Value)
		ind.Confidence = "low" // a port is shared by unrelated software: context only
		return ok && lo <= hi, nil
	case KindPath, KindRepoName:
		ind.low = strings.ToLower(ind.Value)
		return len(ind.Value) >= 6, nil
	case KindString:
		ind.low = strings.ToLower(ind.Value)
		return len(ind.Value) >= MinStringLen, nil
	case KindCommandRegex:
		if len(ind.Value) > MaxRegexLen {
			return false, fmt.Errorf("command_regex longer than %d bytes", MaxRegexLen)
		}
		// Matched against lowercased text, so case-insensitive.
		re, err := regexp.Compile("(?i)" + ind.Value)
		if err != nil {
			return false, fmt.Errorf("command_regex %q: %w", ind.Value, err)
		}
		ind.re = re
		return true, nil
	}
	return false, nil
}

// portRange parses "N" or "N-M" (1-65535).
func portRange(v string) (int, int, bool) {
	a, b, isRange := strings.Cut(v, "-")
	lo, err1 := strconv.Atoi(a)
	hi, err2 := lo, error(nil)
	if isRange {
		hi, err2 = strconv.Atoi(b)
	}
	return lo, hi, err1 == nil && err2 == nil && lo >= 1 && hi <= 65535
}

// refang undoes the defanging threat reports use: hxxp, [.], (.), [:].
func refang(s string) string {
	r := strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "[:]", ":", "hxxps", "https", "hxxp", "http", "[at]", "@", "[@]", "@")
	return r.Replace(s)
}

// Severity is what a hit on this indicator weighs, by where it was seen.
func (ind Indicator) Severity(where string) string {
	sev := "CRITICAL"
	switch ind.Confidence {
	case "medium":
		sev = "HIGH"
	case "low":
		sev = "MEDIUM"
	}
	if where == WhereOutput {
		sev = downgrade(sev)
	}
	return sev
}

func downgrade(s string) string {
	switch s {
	case "CRITICAL":
		return "HIGH"
	case "HIGH":
		return "MEDIUM"
	}
	return "LOW"
}

// Where an indicator was seen.
const (
	WhereObserved  = "OBSERVED"       // a command the agent ran, a configured package, an installed file
	WhereOutput    = "SEEN_IN_OUTPUT" // in a tool's output
	WhereMentioned = "MENTIONED"      // in user or model prose: context, not a hit
)

// ---- matching primitives ----

// MatchPackage reports whether name@version is covered by a package
// indicator. version may be "" (unknown): then only indicators without a
// version constraint match.
func (ind Indicator) MatchPackage(eco, name, version string) bool {
	if ind.Kind != KindPackage || !strings.EqualFold(ind.Value, name) {
		return false
	}
	if eco != "" && ind.Ecosystem != "" && !strings.EqualFold(eco, ind.Ecosystem) {
		return false
	}
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if len(ind.Versions) == 0 && ind.FromVersion == "" && ind.BelowVersion == "" {
		return true
	}
	if version == "" {
		return false
	}
	for _, v := range ind.Versions {
		if v == version {
			return true
		}
	}
	if ind.BelowVersion != "" && compareVersions(version, ind.BelowVersion) < 0 {
		return true
	}
	return ind.FromVersion != "" && compareVersions(version, ind.FromVersion) >= 0
}

// MatchExtension reports whether an installed editor extension id@version
// is covered by a vscode_extension indicator, with the same version
// semantics as MatchPackage.
func (ind Indicator) MatchExtension(id, version string) bool {
	if ind.Kind != KindVSCodeExtension || !strings.EqualFold(ind.Value, id) {
		return false
	}
	pkg := ind
	pkg.Kind, pkg.Ecosystem = KindPackage, ""
	return pkg.MatchPackage("", id, version)
}

// compareVersions compares dotted numeric versions; pre-release suffixes
// sort as their base version.
func compareVersions(a, b string) int {
	pa, pb := strings.Split(cut(a), "."), strings.Split(cut(b), ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func cut(v string) string {
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		return v[:i]
	}
	return v
}

// MatchHost reports whether a destination host is the indicator domain or
// under it.
func (ind Indicator) MatchHost(host string) bool {
	if ind.Kind != KindDomain {
		return false
	}
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h, "]") && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	return h == ind.Value || strings.HasSuffix(h, "."+ind.Value)
}

// MatchText reports whether a literal-kind indicator occurs in lowered
// text (the caller lowercases once for all indicators).
func (ind Indicator) MatchText(lower string) bool {
	switch ind.Kind {
	case KindDomain:
		v := ind.Value
		for off := 0; ; {
			i := strings.Index(lower[off:], v)
			if i < 0 {
				return false
			}
			i += off
			end := i + len(v)
			before := i == 0 || !labelChar(lower[i-1]) // a subdomain's "." is a boundary
			after := end == len(lower) || (!labelChar(lower[end]) && lower[end] != '.') ||
				(lower[end] == '.' && (end+1 == len(lower) || !labelChar(lower[end+1])))
			if before && after {
				return true
			}
			off = i + 1
		}
	case KindURL, KindPath, KindRepoName, KindString:
		v := ind.low
		if v == "" { // built without Parse
			v = strings.ToLower(ind.Value)
		}
		return strings.Contains(lower, v)
	case KindCommandRegex:
		return ind.re != nil && ind.re.MatchString(lower)
	}
	return false
}

func labelChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

// Label renders the indicator for output.
func (ind Indicator) Label() string {
	switch ind.Kind {
	case KindPackage:
		v := ""
		switch {
		case len(ind.Versions) > 0:
			v = "@" + strings.Join(ind.Versions, "|")
		case ind.FromVersion != "":
			v = "@>=" + ind.FromVersion
		case ind.BelowVersion != "":
			v = "@<" + ind.BelowVersion
		}
		return ind.Ecosystem + ":" + ind.Value + v
	case KindVSCodeExtension:
		v := ""
		switch {
		case len(ind.Versions) > 0:
			v = "@" + strings.Join(ind.Versions, "|")
		case ind.FromVersion != "":
			v = "@>=" + ind.FromVersion
		case ind.BelowVersion != "":
			v = "@<" + ind.BelowVersion
		}
		return ind.Kind + ":" + ind.Value + v
	case KindField:
		return ind.Kind + ":" + strings.Join(ind.Fields, "|") + "=" + ind.Value
	}
	return ind.Kind + ":" + ind.Value
}

// Select returns the incidents with the given ids ("all" or empty = every one).
func Select(all []Incident, ids []string) ([]Incident, error) {
	if len(ids) == 0 || (len(ids) == 1 && ids[0] == "all") {
		return all, nil
	}
	by := map[string]Incident{}
	for _, i := range all {
		by[i.ID] = i
	}
	var out []Incident
	for _, id := range ids {
		i, ok := by[id]
		if !ok {
			known := make([]string, 0, len(by))
			for k := range by {
				known = append(known, k)
			}
			sort.Strings(known)
			return nil, fmt.Errorf("unknown incident %q (known: %s)", id, strings.Join(known, ", "))
		}
		out = append(out, i)
	}
	return out, nil
}
