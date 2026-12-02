package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/integrity"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
)

// externalInput is one --external-log file, checked before the case is
// opened.
type externalInput struct {
	path, abs, source, format string
	size                      int64
}

// collectExternalLogs seals log and alert files exported by another
// system (SIEM, EDR, proxy, receipt recorder) into a new collection round
// of the case at o.out, as received: exact bytes, content-addressed, with
// the source name, original path, acquisition time, size, SHA-256 and the
// detected format recorded. Earlier rounds are never modified.
func collectExternalLogs(paths, names []string, o importOpts, verifyPrior string, share bool) int {
	if o.out == "" {
		fmt.Fprintln(os.Stderr, "--external-log needs --out <case>: the package to seal the files into (created when absent)")
		return 2
	}
	if len(names) > 1 && len(names) != len(paths) {
		fmt.Fprintf(os.Stderr, "--source-name given %d times for %d --external-log files: give it once (for all) or once per file\n", len(names), len(paths))
		return 2
	}
	limit := int64(endpoint.MaxLogBytes)
	if o.maxFileMB > 0 {
		limit = o.maxFileMB << 20
	}
	var ins []externalInput
	for i, p := range paths {
		in, err := checkExternalInput(p, limit)
		if err != nil {
			fmt.Fprintln(os.Stderr, "--external-log:", err)
			return 2
		}
		switch {
		case len(names) == 1:
			in.source = names[0]
		case len(names) > 1:
			in.source = names[i]
		default:
			in.source = in.format
		}
		ins = append(ins, in)
	}

	id := o.caseID
	if id == "" {
		id = generateCaseID()
	}
	osUser := ""
	if u, err := user.Current(); err == nil {
		osUser = u.Username
	}
	info := casepkg.CaseInfo{OperatorOSUser: osUser, OperatorAsserted: o.operator, Authorization: o.authz, CollectionArgs: o.args,
		Notes: map[string]string{"mode": "external-log"}}
	var prior integrity.Prior
	b, reopened, err := openPackage(o.out, id, info, share, func() { prior = checkPrior(os.Stdout, o.out, verifyPrior) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	defer b.Close()
	if reopened {
		prior.Apply(b)
		fmt.Printf("Adding round %d to the existing package %s\n", b.Round(), sanitize.Terminal(o.out))
	}
	host, _ := os.Hostname()
	failed := 0
	for _, in := range ins {
		rec := casepkg.ArtifactRecord{SourcePath: in.abs, LogicalPath: "external/" + in.source + "/" + filepath.Base(in.abs),
			Host: host, User: osUser, Product: in.source, CollectorRule: analysis.ExternalLogRule(in.format),
			ArtifactType: casepkg.TypeExternalLog, Sensitivity: "high"}
		p, err := b.PrepareFile(in.abs, rec)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		r := p.Record()
		// The copy was hashed while it was read; hashing the original again
		// proves the file did not change during the copy.
		if r.Status == casepkg.StatusOK {
			if sum, err := hashNoFollow(in.abs); err != nil || sum != r.ArtifactID || r.FileWasGrowing {
				p.Discard()
				fmt.Fprintf(os.Stderr, "--external-log %s: the file changed while it was copied; not sealed (copy it to a quiet location and retry)\n", sanitize.Terminal(in.path))
				failed++
				continue
			}
		}
		if err := b.CommitPending(p); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		if r.Status != casepkg.StatusOK {
			fmt.Fprintf(os.Stderr, "--external-log %s: %s %s\n", sanitize.Terminal(in.path), r.Status, sanitize.Terminal(r.Error))
			failed++
			continue
		}
		_ = b.Log("external_log_acquired", map[string]any{"source_name": in.source, "original_path": in.abs, "acquired_utc": r.CollectedUTC,
			"size": r.Size, "sha256": r.ArtifactID, "format": in.format})
		fmt.Printf("  sealed %s  %s  %s (%d bytes, %s)\n", r.ArtifactID[:16], sanitize.Terminal(in.source), sanitize.Terminal(in.path), r.Size, in.format)
		if in.format == "unknown" {
			fmt.Println("    note: no adapter recognizes this format; the bytes are sealed, analysis skips the file")
		}
	}
	signing := prepareSigning(b, o.signKey, o.noSign)
	if err := b.Seal(); err != nil {
		fmt.Fprintln(os.Stderr, "seal error:", err)
		return 1
	}
	if _, err := finishSeal(os.Stdout, o.out, signing, b.CaseID(), b.Round(), true); err != nil {
		fmt.Fprintln(os.Stderr, "sign error:", err)
		return 1
	}
	fmt.Printf("Case:      %s\nPackage:   %s\nRound:     %d\n", b.CaseID(), o.out, b.Round())
	fmt.Println("Sealed:    SHA256SUMS written; run `agentdfir verify` to confirm integrity, then `agentdfir analyze` to read the sealed logs.")
	switch {
	case failed > 0:
		return 1
	case prior.Status == integrity.Failed:
		return exitPriorFailed
	}
	return 0
}

// checkExternalInput refuses what must not be sealed as an external log
// (a symlink, a non-regular file, a file over the bound) and detects the
// format: signed receipts first, then the endpoint adapters.
func checkExternalInput(p string, limit int64) (externalInput, error) {
	in := externalInput{path: p}
	abs, err := filepath.Abs(p)
	if err != nil {
		return in, err
	}
	in.abs = abs
	fi, err := os.Lstat(abs)
	switch {
	case err != nil:
		return in, err
	case fi.Mode()&os.ModeSymlink != 0:
		return in, fmt.Errorf("%s is a symbolic link; symlinks are never followed, pass the target file", sanitize.Terminal(p))
	case !fi.Mode().IsRegular():
		return in, fmt.Errorf("%s is not a regular file", sanitize.Terminal(p))
	case fi.Size() > limit:
		return in, fmt.Errorf("%s is %d bytes, over the %d-byte bound (--max-file-mb)", sanitize.Terminal(p), fi.Size(), limit)
	}
	in.size = fi.Size()
	in.format = "unknown"
	if fi.Size() <= receipt.MaxInputBytes {
		if rs, err := receipt.ParseFile(abs); err == nil {
			for _, r := range rs {
				if r.Err == "" {
					in.format = analysis.ReceiptFormat
					return in, nil
				}
			}
		}
	}
	if f, err := endpoint.Sniff(abs); err == nil {
		in.format = string(f)
	}
	return in, nil
}

// hashNoFollow is the SHA-256 of a regular file, refusing a path that is
// (or became) a symlink.
func hashNoFollow(p string) (string, error) {
	before, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !before.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !os.SameFile(before, st) {
		return "", errors.New("file identity changed")
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, before.Size())); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
