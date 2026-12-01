package endpoint

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
)

// Evidence lineage: an alert, a copy of the event it fired on and a
// receipt report can all derive from one underlying record. They share a
// lineage key so that one observation is never counted as several
// witnesses (correlate uses it when it pairs records with tool calls).

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// LineageOf is the lineage key of one source line: "sha256:" and the
// SHA-256 of the line without surrounding whitespace. Empty for an empty
// line.
func LineageOf(line string) string {
	line = strings.TrimSpace(line)
	if line == "" {
		return ""
	}
	return "sha256:" + sha256Hex([]byte(line))
}

// AssignLineage gives each line-referenced record (Ref "<file>:<line>")
// the lineage key of its source line, so a copy of the same line in
// another file, or an alert whose full_log quotes it, is recognized as the
// same observation. It reads the source files again, and only when there
// is something to match: an external alert carrying a lineage key, or
// records from more than one file.
func AssignLineage(records []Record) {
	origins := map[string]bool{}
	want := false
	for _, r := range records {
		origins[r.Origin] = true
		want = want || (IsExternalAlert(r) && r.Lineage != "")
	}
	if !want && len(origins) < 2 {
		return
	}
	byOrigin := map[string]map[int][]int{} // origin → line → record indexes
	for i, r := range records {
		if IsExternalAlert(r) || r.Lineage != "" || r.Origin == "" {
			continue
		}
		j := strings.LastIndexByte(r.Ref, ':')
		if j < 0 || r.Ref[:j] != baseName(r.Origin) {
			continue
		}
		n, err := strconv.Atoi(r.Ref[j+1:])
		if err != nil || n <= 0 {
			continue
		}
		if byOrigin[r.Origin] == nil {
			byOrigin[r.Origin] = map[int][]int{}
		}
		byOrigin[r.Origin][n] = append(byOrigin[r.Origin][n], i)
	}
	for origin, lines := range byOrigin {
		_ = eachLine(origin, func(line []byte, n int) {
			for _, i := range lines[n] {
				records[i].Lineage = LineageOf(strings.TrimSuffix(string(line), "\r"))
			}
		})
	}
}

// eachLine calls fn for every line of path, numbered from 1. A line over
// maxLineBytes is skipped (it was not read by the adapter either).
func eachLine(path string, fn func(line []byte, n int)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	for n := 1; ; n++ {
		line, over, err := readLine(br, maxLineBytes)
		if err != nil && len(line) == 0 && !over {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if !over {
			fn(line, n)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}
