package endpoint

import (
	"fmt"
	"io"
	"io/fs"
	"slices"

	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// YaraLimits bounds one ScanTree walk. Zero means the default.
type YaraLimits struct {
	MaxEntries   int   // directory entries visited; default 500,000
	MaxFileBytes int64 // per file, on the bytes read (decompressed); default 512 MiB
	// Label, when set, prefixes every record path as Label/path (the
	// directory scanned, or image#volN: for a filesystem in an image).
	Label string
}

// ScanTree runs AgentDFIR's YARA subset scanner (internal/yarasub) over
// every regular file under root in fsys. Each match is a record shaped
// like an imported YARA-X match (yaraJSON) with Source "yara-native", so
// the same TD_YARA_* rules name it. Symlinks are never followed; FIFOs,
// devices and sockets are never opened; a file over MaxFileBytes is
// skipped by its size before any read. Every skip is counted in a note.
// The record time is the scanned file's modification time.
func ScanTree(fsys fs.FS, root string, rs *yarasub.Ruleset, lim YaraLimits) (*LoadResult, error) {
	if lim.MaxEntries <= 0 {
		lim.MaxEntries = 500_000
	}
	if lim.MaxFileBytes <= 0 {
		lim.MaxFileBytes = 512 << 20
	}
	res := &LoadResult{Format: "yara-native"}
	skips, first := map[string]int{}, map[string]string{}
	skip := func(why, p string) {
		if skips[why]++; skips[why] == 1 {
			first[why] = p
		}
	}
	over := fmt.Sprintf("file(s) over the %d-byte bound not read", lim.MaxFileBytes)
	entries, files := 0, 0
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case d == nil: // fs.Stat(root) failed: nothing to walk
			return err
		case err != nil:
			skip("unreadable", p)
			return nil
		}
		if entries++; entries > lim.MaxEntries {
			res.note(fmt.Sprintf("yara-native: entry cap %d reached; the rest of the tree was not scanned", lim.MaxEntries))
			return fs.SkipAll
		}
		switch t := d.Type(); {
		case d.IsDir():
			return nil
		case t&fs.ModeSymlink != 0:
			skip("symlink(s) not followed", p)
			return nil
		case !t.IsRegular():
			skip("FIFO, device or socket entries not opened", p)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			skip("unreadable", p)
			return nil
		}
		if info.Size() > lim.MaxFileBytes {
			skip(over, p)
			return nil
		}
		f, err := fsys.Open(p)
		if err != nil {
			skip("unreadable", p)
			return nil
		}
		defer f.Close()
		var ms []yarasub.Match
		if ra, ok := f.(io.ReaderAt); ok {
			ms, err = rs.ScanReader(ra, info.Size())
		} else {
			ms, err = rs.ScanStream(f, info.Size())
		}
		if err != nil {
			skip("unreadable", p)
			return nil
		}
		files++
		name := p
		if lim.Label != "" {
			name = lim.Label + "/" + p
		}
		for _, m := range ms {
			r := Record{Kind: KindExternalAlert, Source: "yara-native", Ref: name + " rule " + m.Rule, Operation: m.Rule,
				FilePath: name, Time: info.ModTime().UTC(),
				Detection: fmt.Sprintf("yara rule %q matched %s (AgentDFIR YARA subset)", m.Rule, trimText(name, 512))}
			alias(&r, "rule", m.Rule)
			alias(&r, "namespace", m.Namespace)
			alias(&r, "file", name)
			for _, h := range m.Strings {
				r.SetRaw("strings", fmt.Sprintf("0x%x:%d:%s", h.Offset, h.Len, h.ID))
			}
			res.Records = append(res.Records, r)
		}
		return nil
	})
	res.note(fmt.Sprintf("yara-native: %d file(s) scanned with %d rule(s); records carry each file's modification time", files, len(rs.Rules())))
	whys := make([]string, 0, len(skips))
	for w := range skips {
		whys = append(whys, w)
	}
	slices.Sort(whys)
	for _, w := range whys {
		res.note(fmt.Sprintf("yara-native: %d %s (first: %s)", skips[w], w, first[w]))
	}
	return res, err
}
