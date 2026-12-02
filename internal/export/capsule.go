package export

// Proof capsules (KF02): a small signed directory that carries selected
// findings and the sealed lines their evidence references resolve to, so a
// recipient can check them offline without the whole case. Default
// disclosure is redacted excerpts, which verify as a signed derivative
// only. Exact original bytes are disclosed only for artifacts the exporter
// names, together with the case's seal files, and only those can be bound
// to the original seal. The format and statuses are specified in
// docs/proof-capsule.md; tools/adfir-verify/adfir_verify.py checks the
// same contract independently.
//
// Signing reuses the production convention (seal.SignFile over the
// manifest); there is no new cryptography here.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/custody"
	"github.com/efij/AgentDFIR/v5/internal/notes"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/report"
	"github.com/efij/AgentDFIR/v5/internal/repro"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"github.com/efij/AgentDFIR/v5/internal/seal"
	"github.com/efij/AgentDFIR/v5/internal/version"
)

// Capsule layout and bounds.
const (
	CapsuleSchema    = "agentdfir.proof-capsule/1"
	CapsuleManifest  = "capsule.json"
	CapsuleSignature = CapsuleManifest + ".sig"

	maxExcerptBytes    = 64 << 10 // one disclosed line
	maxCapsuleFindings = 256
	maxDisclosedArt    = 256 << 20 // one verbatim artifact
	maxCapsuleFile     = 512 << 20 // any file a verifier reads
	receiptRule        = casepkg.TypeExternalLog + ":pipelock-receipt"
)

// Capsule is capsule.json.
type Capsule struct {
	Schema      string          `json:"schema"`
	ProducedAt  string          `json:"produced_at"`
	Tool        ToolIdentity    `json:"tool"`
	Statement   string          `json:"statement"`
	Case        CapsuleCase     `json:"case"`
	Analysis    CapsuleAnalysis `json:"analysis"`
	Redaction   CapsuleRedact   `json:"redaction"`
	Claims      []Claim         `json:"claims"`
	Excerpts    []Excerpt       `json:"excerpts"`
	Artifacts   []Disclosed     `json:"disclosed_artifacts"`
	Limitations []string        `json:"limitations"`
	Files       []CapsuleFile   `json:"files"`
}

// CapsuleCase identifies the sealed case the capsule was cut from.
type CapsuleCase struct {
	CaseID       string `json:"case_id"`
	ADFIRVersion string `json:"adfir_version,omitempty"`
	SealDigest   string `json:"seal_digest"` // sha256 of SHA256SUMS
	SealSigner   string `json:"seal_signer,omitempty"`
	Integrity    string `json:"integrity"`
}

// CapsuleAnalysis names the analysis that produced the claims.
type CapsuleAnalysis struct {
	ToolVersion         string `json:"tool_version,omitempty"`
	AnalysisFingerprint string `json:"analysis_fingerprint,omitempty"`
	RuleSetDigest       string `json:"rule_set_digest,omitempty"`
	FindingsFingerprint string `json:"findings_fingerprint,omitempty"`
}

// CapsuleRedact records the redaction policy (never values).
type CapsuleRedact struct {
	Spec  redact.Spec    `json:"policy"`
	Exact bool           `json:"exact_excerpts"`
	Log   []redact.Entry `json:"log"`
}

// Claim is one finding as the exporter asserts it (redacted), and where
// each of its evidence references went.
type Claim struct {
	ID       string         `json:"id"`
	Finding  schema.Finding `json:"finding"`
	Evidence []EvidenceLink `json:"evidence"`
}

// EvidenceLink maps Finding.EvidenceRefs[i]: to a disclosed excerpt, or
// withheld with the reason.
type EvidenceLink struct {
	Ref      string `json:"ref"`
	Excerpt  string `json:"excerpt,omitempty"`
	Withheld string `json:"withheld,omitempty"`
}

// Excerpt is one disclosed sealed line.
type Excerpt struct {
	ID           string        `json:"id"`
	File         string        `json:"file"`
	ArtifactID   string        `json:"artifact_id"`
	Line         int           `json:"line"`
	Offset       int64         `json:"offset"`
	Length       int64         `json:"length"`
	SourceSHA256 string        `json:"source_sha256"` // the original line bytes
	Disclosure   string        `json:"disclosure"`    // redacted_excerpt | exact_excerpt
	Receipt      *ReceiptProof `json:"receipt,omitempty"`
}

// ReceiptProof is a cited signed receipt and its check at export.
type ReceiptProof struct {
	StatusAtExport string `json:"status_at_export"` // receipt.Status
	SignerKey      string `json:"signer_key"`
	SignedPayload  string `json:"signed_payload,omitempty"` // exact excerpts only
}

// Disclosed is a verbatim original artifact.
type Disclosed struct {
	ArtifactID string `json:"artifact_id"`
	Size       int64  `json:"size"`
	File       string `json:"file"`
}

// CapsuleFile is one listed member.
type CapsuleFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// CapsuleOptions selects what a capsule discloses.
type CapsuleOptions struct {
	Findings     []string         // index, finding key, or rule id
	Redactor     *redact.Redactor // nil: exact excerpts
	Artifacts    []string         // artifact ids disclosed verbatim
	Trust        *receipt.Trust
	ProducedAt   string
	BinarySHA256 string
}

// CapsulePlan is a built capsule held in memory until it is written.
type CapsulePlan struct {
	Manifest *Capsule
	Files    map[string][]byte
	Digest   string // disclosure digest: manifest sha256 with produced_at blank
	Raw      bool   // discloses unredacted bytes
}

// PlanCapsule builds a capsule from a verified case.
func PlanCapsule(pkg string, c *report.Case, o CapsuleOptions) (*CapsulePlan, error) {
	if c == nil || c.Manifest == nil {
		return nil, errors.New("capsule: no case loaded")
	}
	if c.Verify == nil || len(c.Verify.Problems) > 0 {
		return nil, errors.New("capsule: the case does not verify; a proof capsule is cut only from a verified case")
	}
	sr, err := seal.Verify(pkg, "")
	if err != nil {
		return nil, err
	}
	if sr.Present && !sr.Valid {
		return nil, errors.New("capsule: SEAL.sig does not verify: " + sr.Reason)
	}
	sel := selectFindings(c.Findings, o.Findings)
	if len(sel) == 0 {
		return nil, errors.New("capsule: no finding matches --finding")
	}
	if len(sel) > maxCapsuleFindings {
		return nil, fmt.Errorf("capsule: %d findings selected, over the %d bound", len(sel), maxCapsuleFindings)
	}
	r := o.Redactor
	man := &Capsule{
		Schema: CapsuleSchema, ProducedAt: o.ProducedAt,
		Tool: ToolIdentity{Name: "agentdfir", Version: version.Version, BinarySHA256: o.BinarySHA256},
		Statement: "Signed derivative of a verified AgentDFIR case. Claims and redacted excerpts are the exporter's assertions; " +
			"only artifacts listed under disclosed_artifacts, checked against the case seal with an independently pinned key, " +
			"bind bytes to the original evidence. No claim of legal admissibility.",
		Case: CapsuleCase{CaseID: c.Manifest.CaseID, ADFIRVersion: c.Manifest.ADFIRVersion,
			SealDigest: custody.SealDigest(pkg), Integrity: "VERIFIED"},
		Redaction:   CapsuleRedact{Spec: r.Spec(), Exact: r == nil},
		Claims:      []Claim{},
		Excerpts:    []Excerpt{},
		Artifacts:   []Disclosed{},
		Limitations: []string{},
		Files:       []CapsuleFile{},
	}
	if man.Redaction.Spec.Categories == nil {
		man.Redaction.Spec.Categories = []string{}
	}
	if sr.Present {
		man.Case.SealSigner = sr.PublicKey
	}
	if m, err := repro.Read(repro.Path(pkg)); err == nil {
		man.Analysis = CapsuleAnalysis{ToolVersion: m.Tool.Version, AnalysisFingerprint: m.Tool.AnalysisFingerprint,
			RuleSetDigest: m.RuleSet.Digest, FindingsFingerprint: m.FindingsFingerprint}
	} else {
		man.Limitations = append(man.Limitations, "the case holds no analysis manifest; rule set and findings fingerprint are not recorded")
	}

	plan := &CapsulePlan{Manifest: man, Files: map[string][]byte{}, Raw: r == nil || len(o.Artifacts) > 0}
	store := casepkg.NewStore(pkg, c.Manifest)
	type key struct {
		id   string
		line int
	}
	byLine := map[key]string{}
	for _, f := range sel {
		cl := Claim{ID: r.String(notes.FindingKey(f.RuleID, f.EvidenceRefs), "claim"), Finding: redactFinding(f, r), Evidence: []EvidenceLink{}}
		for i, ref := range f.EvidenceRefs {
			link := EvidenceLink{Ref: cl.Finding.EvidenceRefs[i]}
			id, line, off, why := resolveRef(c, ref)
			var rec casepkg.ArtifactRecord
			if why == "" {
				rec, _ = store.Record(id)
				if !store.IsText(rec) {
					why = "binary artifact; disclose it with --include-artifact"
				}
			}
			var n int
			var start int64
			var b []byte
			if why == "" {
				n, start, b, err = lineAt(store, id, line, off)
				switch {
				case err != nil:
					why = "line not readable: " + err.Error()
				case !utf8.Valid(b):
					why = "line is not valid UTF-8; disclose the artifact with --include-artifact"
				}
			}
			if why != "" {
				link.Withheld = why
				cl.Evidence = append(cl.Evidence, link)
				continue
			}
			if ex, ok := byLine[key{id, n}]; ok {
				link.Excerpt = ex
				cl.Evidence = append(cl.Evidence, link)
				continue
			}
			ex := Excerpt{ID: fmt.Sprintf("e%d", len(man.Excerpts)+1), ArtifactID: id, Line: n, Offset: start,
				Length: int64(len(b)), SourceSHA256: sha256Hex(b), Disclosure: "exact_excerpt"}
			ex.File = "excerpts/" + ex.ID + ".txt"
			text := b
			if r != nil {
				ex.Disclosure = "redacted_excerpt"
				text = []byte(scrubControls(r.String(string(b), ex.File)))
			}
			if rec.CollectorRule == receiptRule {
				ex.Receipt = receiptProof(b, o.Trust, r == nil)
			}
			plan.Files[ex.File] = text
			byLine[key{id, n}] = ex.ID
			man.Excerpts = append(man.Excerpts, ex)
			link.Excerpt = ex.ID
			cl.Evidence = append(cl.Evidence, link)
		}
		man.Claims = append(man.Claims, cl)
	}

	if len(o.Artifacts) > 0 {
		for _, id := range sortedCopy(o.Artifacts) {
			rec, ok := store.Record(id)
			if !ok || rec.Status != casepkg.StatusOK {
				return nil, fmt.Errorf("capsule: --include-artifact %s is not an acquired artifact of the case", id)
			}
			data, err := store.ReadAll(id, maxDisclosedArt)
			if err != nil {
				return nil, fmt.Errorf("capsule: artifact %s: %w", id[:12], err)
			}
			if sha256Hex(data) != id {
				return nil, fmt.Errorf("capsule: artifact %s: sealed bytes do not hash to the artifact id", id[:12])
			}
			d := Disclosed{ArtifactID: id, Size: int64(len(data)), File: "artifacts/" + id}
			plan.Files[d.File] = data
			man.Artifacts = append(man.Artifacts, d)
		}
		for _, name := range []string{"SHA256SUMS", seal.SigFile, "manifest.jsonl"} {
			data, err := os.ReadFile(filepath.Join(pkg, name))
			if errors.Is(err, os.ErrNotExist) && name == seal.SigFile {
				man.Limitations = append(man.Limitations, "the case is unsigned (no SEAL.sig); disclosed artifacts cannot be bound to an independently pinned seal key")
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("capsule: seal file %s: %w", name, err)
			}
			plan.Files["seal/"+name] = data
		}
		man.Limitations = append(man.Limitations, "seal/manifest.jsonl lists every artifact path of the case; it is disclosed so the seal binding can be checked")
	}
	for _, cl := range man.Claims {
		for _, l := range cl.Evidence {
			if l.Withheld != "" {
				man.Limitations = append(man.Limitations, fmt.Sprintf("%s: evidence %q withheld: %s", cl.ID, l.Ref, l.Withheld))
			}
		}
	}
	man.Limitations = append(man.Limitations, "reproducing a claim needs the case (agentdfir verify <capsule> --case <case.adfir>); the capsule does not carry rule inputs")
	man.Redaction.Log = r.Log()
	if man.Redaction.Log == nil {
		man.Redaction.Log = []redact.Entry{}
	}

	paths := make([]string, 0, len(plan.Files))
	for p := range plan.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		man.Files = append(man.Files, CapsuleFile{Path: p, SHA256: sha256Hex(plan.Files[p]), Size: int64(len(plan.Files[p]))})
	}
	blank := *man
	blank.ProducedAt = ""
	bd, err := json.Marshal(&blank)
	if err != nil {
		return nil, err
	}
	plan.Digest = sha256Hex(bd)
	return plan, nil
}

// Write writes the capsule to out (a new directory beside the case) and
// signs capsule.json with keyPath. It returns the signer's public key and
// the manifest's sha256.
func (p *CapsulePlan) Write(pkg, out, keyPath string) (string, string, error) {
	if err := checkOut(pkg, out); err != nil {
		return "", "", err
	}
	data, err := json.MarshalIndent(p.Manifest, "", "  ")
	if err != nil {
		return "", "", err
	}
	data = append(data, '\n')
	files := map[string][]byte{CapsuleManifest: data}
	for k, v := range p.Files {
		files[k] = v
	}
	for rel, b := range files {
		dst := filepath.Join(out, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return "", "", err
		}
		if err := os.WriteFile(dst, b, 0o600); err != nil {
			return "", "", err
		}
	}
	if err := seal.SignFile(filepath.Join(out, CapsuleManifest), keyPath, filepath.Join(out, CapsuleSignature)); err != nil {
		return "", "", err
	}
	_ = os.Chmod(filepath.Join(out, CapsuleSignature), 0o600)
	pub, err := seal.PublicKeyHex(keyPath)
	return pub, sha256Hex(data), err
}

// IsCapsule reports whether dir is a proof capsule.
func IsCapsule(dir string) bool {
	fi, err := os.Lstat(filepath.Join(dir, CapsuleManifest))
	return err == nil && fi.Mode().IsRegular()
}

// selectFindings resolves --finding selectors the way `lineage --finding`
// does: an index, a finding key, or a rule id (every finding of it).
func selectFindings(fs []schema.Finding, sels []string) []schema.Finding {
	var out []schema.Finding
	seen := map[int]bool{}
	for _, sel := range sels {
		if n, err := strconv.Atoi(sel); err == nil && strconv.Itoa(n) == sel {
			if n >= 0 && n < len(fs) && !seen[n] {
				seen[n] = true
				out = append(out, fs[n])
			}
			continue
		}
		for i, f := range fs {
			if !seen[i] && (notes.FindingKey(f.RuleID, f.EvidenceRefs) == sel || f.RuleID == sel) {
				seen[i] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// redactFinding returns a redacted deep copy of f.
func redactFinding(f schema.Finding, r *redact.Redactor) schema.Finding {
	var cp schema.Finding
	b, _ := json.Marshal(f)
	_ = json.Unmarshal(b, &cp)
	if cp.EvidenceRefs == nil {
		cp.EvidenceRefs = []string{}
	}
	r.Walk(&cp, "claim")
	return cp
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// resolveRef maps an evidence reference to a sealed artifact and a line
// (or, for a whole-artifact reference, a byte offset). why is set when the
// reference does not cite sealed bytes.
func resolveRef(c *report.Case, ref string) (id string, line int, off int64, why string) {
	r := parseRef(ref)
	if r.artPrefix == "" && hex64.MatchString(r.path) && r.line > 0 {
		r.artPrefix, r.path = r.path, ""
	}
	if r.artPrefix == "" {
		return "", 0, 0, "reference does not cite a sealed artifact"
	}
	if id = artByPrefix(c, r.path, r.artPrefix); id == "" {
		return "", 0, 0, "artifact not found in the case manifest"
	}
	switch {
	case r.line > 0:
		return id, r.line, 0, ""
	case r.byteRef:
		return id, 0, r.offset, ""
	}
	return "", 0, 0, "reference has no line or byte offset"
}

var errLongLine = fmt.Errorf("line longer than the %d-byte excerpt bound", maxExcerptBytes)

// lineAt streams artifact id and returns the 1-based line want (or, when
// want is 0, the line holding byte offset off): its number, start offset
// and bytes without the newline.
func lineAt(st *casepkg.Store, id string, want int, off int64) (int, int64, []byte, error) {
	rc, err := st.Open(id)
	if err != nil {
		return 0, 0, nil, err
	}
	defer rc.Close()
	br := bufio.NewReaderSize(rc, maxExcerptBytes+1)
	var pos int64
	for n := 1; ; n++ {
		start := pos
		b, err := br.ReadSlice('\n')
		size, long := int64(len(b)), false
		for err == bufio.ErrBufferFull {
			long = true
			var more []byte
			more, err = br.ReadSlice('\n')
			size += int64(len(more))
		}
		pos += size
		if (want > 0 && n == want) || (want == 0 && off >= start && off < pos) {
			if long {
				return 0, 0, nil, errLongLine
			}
			return n, start, append([]byte(nil), bytes.TrimSuffix(b, []byte("\n"))...), nil
		}
		if err == io.EOF {
			return 0, 0, nil, errors.New("reference is past the end of the artifact")
		}
		if err != nil {
			return 0, 0, nil, err
		}
	}
}

// scrubControls replaces control characters (other than tab) in a
// derivative excerpt, so a capsule cannot carry terminal escapes.
func scrubControls(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\t' || (r >= 0x20 && r != 0x7f && !(r >= 0x80 && r < 0xa0)) {
			return r
		}
		return '�'
	}, s)
}

func receiptProof(line []byte, trust *receipt.Trust, exact bool) *ReceiptProof {
	rs, err := receipt.Parse(line)
	if err != nil || len(rs) != 1 {
		return &ReceiptProof{StatusAtExport: string(receipt.StatusMalformed)}
	}
	res := receipt.Verify(rs, trust).Results[0]
	p := &ReceiptProof{StatusAtExport: string(res.Status), SignerKey: res.SignerKey}
	if exact {
		if b, err := rs[0].SignedPayload(); err == nil {
			p.SignedPayload = string(b)
		}
	}
	return p
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
