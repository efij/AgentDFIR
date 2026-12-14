package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/efij/AgentDFIR/v5/internal/diskimage"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/yarasub"
)

// huntYara scans each --yara root with the YARA subset scanner and rs
// (the vendored ThreatDefence rules in hunt). A root is a directory tree, or a disk image
// opened the way agentdfir image opens it (diskimage.Open, Partitions,
// OpenFS), every readable filesystem in it scanned read-only.
func huntYara(roots []string, rs *yarasub.Ruleset) ([]endpoint.Record, error) {
	var recs []endpoint.Record
	scan := func(label string, lr *endpoint.LoadResult) {
		fmt.Fprintf(os.Stderr, "yara %s: %d match(es)\n", sanitize.Terminal(label), len(lr.Records))
		for _, n := range lr.Problems {
			fmt.Fprintf(os.Stderr, "  note: %s\n", sanitize.Terminal(n))
		}
		recs = append(recs, lr.Records...)
	}
	for _, root := range roots {
		fi, err := os.Stat(root)
		if err != nil {
			return nil, fmt.Errorf("--yara: %w", err)
		}
		im, err := diskimage.Open(root)
		if fi.IsDir() && errors.Is(err, diskimage.ErrUnsupported) { // a plain directory, not a sparsebundle
			label := filepath.Clean(root)
			lr, err := endpoint.ScanTree(os.DirFS(root), ".", rs, endpoint.YaraLimits{Label: label})
			if err != nil {
				return nil, fmt.Errorf("--yara %s: %w", root, err)
			}
			scan(label, lr)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("--yara %s: %w", root, err)
		}
		err = scanImage(im, root, rs, scan)
		im.Close()
		if err != nil {
			return nil, err
		}
	}
	return recs, nil
}

func scanImage(im *diskimage.Image, root string, rs *yarasub.Ruleset, scan func(string, *endpoint.LoadResult)) error {
	pt, err := diskimage.Partitions(im, im.Size())
	if err != nil {
		return fmt.Errorf("--yara %s: partition table: %w", root, err)
	}
	for _, p := range pt.Problems {
		fmt.Fprintf(os.Stderr, "yara %s: partition table: %s\n", sanitize.Terminal(root), sanitize.Terminal(p))
	}
	for _, v := range pt.Volumes {
		label := fmt.Sprintf("%s#vol%d:", root, v.Index)
		var why string
		switch {
		case v.Unsupported != "":
			why = "UNSUPPORTED: " + v.Unsupported
		case v.LVM != "":
			why = "LVM2 physical volume, its logical volumes follow: " + v.LVM
		}
		res := diskimage.FSResult{}
		if why == "" {
			if res = diskimage.OpenFS(v.Section(im), v.Size); res.FS == nil {
				why = errStatus(res.Err) + ": " + res.Reason
			}
		}
		if why != "" {
			fmt.Fprintf(os.Stderr, "yara %s not scanned: %s\n", sanitize.Terminal(label), sanitize.Terminal(why))
			continue
		}
		lr, err := endpoint.ScanTree(res.FS, ".", rs, endpoint.YaraLimits{Label: label})
		if err != nil {
			return fmt.Errorf("--yara %s: %w", label, err)
		}
		scan(label+" ("+res.Type+")", lr)
	}
	return nil
}
