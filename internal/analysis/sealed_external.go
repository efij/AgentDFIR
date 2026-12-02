package analysis

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/sanitize"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Sealed external logs: files `collect --external-log` sealed into the
// case as artifact type external_log. Analysis reads their sealed bytes
// (never the original path), so every record they yield cites
// <artifact_id>:<line> and resolves to evidence `verify` covers.

// ReceiptFormat is the format recorded for a sealed file of signed
// decision receipts (receipt.Parse recognizes it).
const ReceiptFormat = "pipelock-receipt"

// ExternalLogRule is the collector_rule of a sealed external log: it
// records the format detected at acquisition.
func ExternalLogRule(format string) string { return casepkg.TypeExternalLog + ":" + format }

// sealedExternal is what the case's sealed external logs produced.
type sealedExternal struct {
	records  []endpoint.Record
	health   []*endpoint.SourceHealth
	ids      map[string]bool   // sealed external_log artifact ids
	refs     map[string]bool   // refs of records read from the sealed copies
	findings []schema.Finding  // receipt reports
	lineage  map[string]string // receipt line lineage → artifact_id:line
	receipts bool
	tmp      string
}

func (s *sealedExternal) any() bool { return s != nil && (len(s.records) > 0 || len(s.findings) > 0) }

func (s *sealedExternal) cleanup() {
	if s != nil && s.tmp != "" {
		os.RemoveAll(s.tmp)
	}
}

// sealed reports whether ref cites a record read from a sealed external
// log. Provenance decides, not the ref's text: a file outside the case
// named like an artifact id yields the same <artifact_id>:<line> refs.
func (s *sealedExternal) sealed(ref string) bool {
	return s != nil && s.refs[ref]
}

// shadow unseals the refs of records read from outside the case: when an
// --endpoint file is named like a sealed artifact, a ref no longer tells
// the sealed line from the outside one, so neither counts as sealed.
func (s *sealedExternal) shadow(recs []endpoint.Record) {
	for _, r := range recs {
		delete(s.refs, r.Ref)
	}
}

// labelUnsealed grades endpoint findings that claim corroboration: one
// citing a record sealed in the case is corroborated; one citing only
// unsealed --endpoint records is external_unverified.
func (s *sealedExternal) labelUnsealed(fs []schema.Finding) {
	for i := range fs {
		f := &fs[i]
		if f.ProofGrade != "" || (f.Status != schema.StateCorroborated && f.Endpoint != schema.StateCorroborated) || len(f.EvidenceRefs) == 0 {
			continue
		}
		f.ProofGrade = schema.ProofExternalUnverified
		for _, r := range f.EvidenceRefs {
			if s.sealed(r) {
				f.ProofGrade = schema.ProofCorroborated
				break
			}
		}
	}
}

// alertOptions tells the external-alert import what is sealed: which refs,
// and which sealed record (log line, receipt) each lineage key comes from.
func (s *sealedExternal) alertOptions(records []endpoint.Record) correlate.ExternalOptions {
	src := map[string]string{}
	for k, v := range s.lineage {
		src[k] = v
	}
	for _, r := range records {
		if !endpoint.IsExternalAlert(r) && r.Lineage != "" && s.sealed(r.Ref) && src[r.Lineage] == "" {
			src[r.Lineage] = r.Ref
		}
	}
	return correlate.ExternalOptions{Sealed: s.sealed, Sources: src}
}

// loadSealedExternal reads every current external_log artifact of the
// case from the sealed zone. A sealed copy whose bytes no longer hash to
// its artifact_id is refused (verify reports it); a file no adapter reads
// is skipped with a note.
func loadSealedExternal(pkg, trustKeys string, logf func(string, ...any)) (*sealedExternal, error) {
	s := &sealedExternal{ids: map[string]bool{}, refs: map[string]bool{}, lineage: map[string]string{}}
	var trust *receipt.Trust
	if trustKeys != "" {
		t, err := receipt.LoadTrust(trustKeys)
		if err != nil {
			return nil, fmt.Errorf("--trust-keys: %w", err)
		}
		trust = t
	}
	man, err := casepkg.ReadManifest(pkg)
	if err != nil {
		return s, nil // no manifest: nothing sealed to read
	}
	var arts []casepkg.ArtifactRecord
	for _, a := range man.Current() {
		if a.ArtifactType == casepkg.TypeExternalLog && a.Status == casepkg.StatusOK && a.ArtifactID != "" && !s.ids[a.ArtifactID] {
			s.ids[a.ArtifactID] = true
			arts = append(arts, a)
		}
	}
	if len(arts) == 0 {
		if trust != nil {
			logf("  note: --trust-keys given, but the case holds no sealed receipts")
		}
		return s, nil
	}
	store := casepkg.NewStore(pkg, man)
	if s.tmp, err = os.MkdirTemp("", "agentdfir-external-"); err != nil {
		return nil, err
	}
	for _, a := range arts {
		// The temporary copy is named by artifact id, so adapter refs
		// (<file>:<line>) come out as <artifact_id>:<line>.
		p := filepath.Join(s.tmp, a.ArtifactID)
		if err := copySealed(store, a.ArtifactID, p); err != nil {
			logf("  sealed external log %s (%s): not read: %v", a.ArtifactID[:12], sanitize.Terminal(a.LogicalPath), err)
			continue
		}
		format := strings.TrimPrefix(a.CollectorRule, casepkg.TypeExternalLog+":")
		if format == ReceiptFormat {
			s.receipts = true
			rs, err := receipt.ParseFile(p)
			if err != nil {
				logf("  sealed receipts %s: %v", a.ArtifactID[:12], err)
				continue
			}
			rep := receipt.Verify(rs, trust)
			id := a.ArtifactID
			s.findings = append(s.findings, correlate.Receipts(rep, func(line int) string { return fmt.Sprintf("%s:%d", id, line) })...)
			for _, r := range rs {
				if k := endpoint.LineageOf(string(r.Raw)); k != "" && r.Err == "" {
					s.lineage[k] = fmt.Sprintf("%s:%d", id, r.Line)
				}
			}
			logf("Sealed receipts %s (%s): %d receipt(s), chain %s", a.ArtifactID[:12], sanitize.Terminal(a.Product), len(rs), rep.ChainStatus)
			continue
		}
		f := endpoint.Format(format)
		if format == "" || format == a.CollectorRule {
			f = endpoint.FormatAuto
		}
		lr, err := endpoint.Load(p, f)
		if err != nil {
			logf("  sealed external log %s (%s): not read: %v", a.ArtifactID[:12], sanitize.Terminal(a.LogicalPath), err)
			continue
		}
		logf("Sealed external log %s (%s): %s, %d records (%d skipped)", a.ArtifactID[:12], sanitize.Terminal(a.Product), lr.Format, len(lr.Records), lr.Skipped)
		for _, r := range lr.Records {
			s.refs[r.Ref] = true
		}
		s.records = append(s.records, lr.Records...)
		s.health = append(s.health, lr.Health)
	}
	return s, nil
}

// copySealed writes the plaintext of a sealed artifact to dst and checks
// it hashes to its artifact id.
func copySealed(store *casepkg.Store, id, dst string) error {
	rc, err := store.Open(id)
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(rc, endpoint.MaxLogBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	switch {
	case err != nil:
		return err
	case n > endpoint.MaxLogBytes:
		return fmt.Errorf("larger than the %d-byte endpoint log bound", int64(endpoint.MaxLogBytes))
	case hex.EncodeToString(h.Sum(nil)) != id:
		return fmt.Errorf("sealed bytes do not hash to the artifact id (run agentdfir verify)")
	}
	return nil
}
