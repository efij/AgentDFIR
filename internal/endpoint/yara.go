package endpoint

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

// YARA and YARA-X match output, imported from a real scanner. AgentDFIR
// also runs its own scanner for the subset of YARA the vendored
// ThreatDefence rules use (internal/yarasub, hunt --yara, ScanTree in
// yaranative.go): its matches are records of the same shape with Source
// yara-native, so the same TD_YARA_* rules name both. Imported shapes:
//
//	text (yara, yr scan):  [ns:]RULE [tags] [meta] PATH, then optional -s lines
//	                       0xOFF:$id: data (yara) or 0xOFF:LEN:$id: data (yr)
//	yr scan -o json:       {"version":…,"matches":[{"rule","file","meta","tags","strings"}]}
//	yr scan -o ndjson:     {"path":…,"rules":[{"identifier","namespace","meta","tags","strings"}]}
//
// Each match is a KindExternalAlert record: the scanner's claim that a
// rule matched those bytes. Rule metadata, tags and the scanner version
// are recorded as the scanner wrote them, never as proof. The output has
// no timestamps: every record carries the output file's modification time
// and a note says so.

var (
	yaraRuleRe = regexp.MustCompile(`^(?:([A-Za-z_]\w*):)?([A-Za-z_]\w*)((?: \[[^\]]*\])*) (\S.*)$`)
	yaraStrRe  = regexp.MustCompile(`^0x[0-9a-fA-F]+:(?:\d+:)?\$\w*: `)
	yaraPathRe = regexp.MustCompile(`^(?:/|\./|\.\./|~/|[A-Za-z]:\\|\\\\)`)
	yaraBrkRe  = regexp.MustCompile(`\[([^\]]*)\]`)
)

// sniffYARAText accepts text only when every head line is a match line
// naming an absolute or ./-relative path, or a -s string line.
func sniffYARAText(head []byte) bool {
	lines := headLines(head, 40)
	rules := 0
	for _, l := range lines {
		switch m := yaraRuleRe.FindStringSubmatch(l); {
		case yaraStrRe.MatchString(l):
		case m != nil && yaraPathRe.MatchString(m[4]):
			rules++
		default:
			return false
		}
	}
	return rules > 0
}

func loadYARA(path string) (*LoadResult, error) {
	res := &LoadResult{}
	when := modTime(path)
	if f, err := os.Open(path); err == nil {
		head, _ := bufio.NewReader(f).Peek(512)
		f.Close()
		if h := bytes.TrimLeft(head, "\xef\xbb\xbf \t\r\n"); len(h) > 0 && (h[0] == '{' || h[0] == '[') {
			err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
				switch {
				case doc["matches"] != nil:
					for i, m := range asList(doc["matches"]) {
						yaraJSON(res, asMap(m), leaf(asMap(m), "rule"), "", leaf(asMap(m), "file"), leaf(doc, "version"), fmt.Sprintf("%s match %d", ref, i+1))
					}
				case doc["rules"] != nil:
					for i, m := range asList(doc["rules"]) {
						yaraJSON(res, asMap(m), leaf(asMap(m), "identifier"), leaf(asMap(m), "namespace"), leaf(doc, "path"), "", fmt.Sprintf("%s rule %d", ref, i+1))
					}
				case doc["count"] != nil:
					res.problem(ref + ": count-only YARA-X output names no rules")
				default:
					res.problem(ref + ": not YARA-X json/ndjson output")
				}
			})
			res.yaraTime(when)
			return res, err
		}
	}
	base := baseName(path)
	var last *Record
	err := scanLines(path, res, func(line string, n int) {
		if strings.TrimSpace(line) == "" {
			return
		}
		at := fmt.Sprintf("%s:%d", base, n)
		if yaraStrRe.MatchString(line) {
			if last == nil {
				res.problem(at + ": string match before any rule line")
				return
			}
			last.SetRaw("strings", line)
			return
		}
		m := yaraRuleRe.FindStringSubmatch(line)
		if m == nil {
			last = nil
			res.problem(at + ": not a YARA match line")
			return
		}
		r := Record{Kind: KindExternalAlert, Source: "yara", Ref: at, Operation: m[2], FilePath: m[4]}
		alias(&r, "rule", m[2])
		alias(&r, "namespace", m[1])
		alias(&r, "file", m[4])
		// [tags] and [meta] brackets: meta entries are key=value.
		for _, b := range yaraBrkRe.FindAllStringSubmatch(m[3], -1) {
			for _, item := range splitQuoted(b[1], ',', false) {
				if k, v, ok := strings.Cut(item, "="); ok {
					alias(&r, "meta."+k, v)
				} else {
					alias(&r, "tags", item)
				}
			}
		}
		r.Detection = yaraDetection(m[2], m[4])
		res.Records = append(res.Records, r)
		last = &res.Records[len(res.Records)-1]
	})
	res.yaraTime(when)
	return res, err
}

// yaraJSON adds one YARA-X JSON match.
func yaraJSON(res *LoadResult, m map[string]any, rule, ns, file, version, ref string) {
	if rule == "" || file == "" {
		res.problem(ref + ": match without a rule name or file")
		return
	}
	r := Record{Kind: KindExternalAlert, Source: "yara", Ref: ref, Operation: rule, FilePath: file, Detection: yaraDetection(rule, file)}
	alias(&r, "rule", rule)
	alias(&r, "namespace", ns)
	alias(&r, "file", file)
	alias(&r, "version", version)
	for _, k := range []string{"meta", "tags", "strings"} {
		rawJSON(&r, k, m[k])
	}
	res.Records = append(res.Records, r)
}

func yaraDetection(rule, file string) string {
	return fmt.Sprintf("yara rule %q matched %s (scanner claim, not verified by AgentDFIR)", rule, trimText(file, 512))
}

// yaraTime stamps the records with the output file's modification time:
// YARA output carries no time of its own.
func (res *LoadResult) yaraTime(when time.Time) {
	for i := range res.Records {
		res.Records[i].Time = when
	}
	if len(res.Records) > 0 {
		res.note("yara-match: the output has no timestamps; records carry the output file's modification time " + when.Format(time.RFC3339))
	}
}
