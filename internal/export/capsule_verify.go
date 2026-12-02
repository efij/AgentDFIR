package export

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/custody"
	"github.com/efij/AgentDFIR/v5/internal/receipt"
	"github.com/efij/AgentDFIR/v5/internal/redact"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"github.com/efij/AgentDFIR/v5/internal/seal"
)

// Capsule verification outcomes (docs/proof-capsule.md). The failures are
// listed in the order that picks the primary status when several apply.
const (
	CapsuleOriginalBound = "ORIGINAL_BOUND_VERIFIED"
	CapsuleDerivative    = "DERIVATIVE_AUTHENTIC"
	BindingNotVerified   = "ORIGINAL_BINDING_NOT_VERIFIED"
	BindingPartial       = "PARTIALLY_BOUND"
	IssuerPinned         = "ISSUER_PINNED"
	IssuerUntrusted      = "SIGNATURE_VALID_ISSUER_UNTRUSTED"
	ReproAgrees          = "AGREES_WITH_CASE_ANALYSIS"
	ReproNotPossible     = "REPRODUCTION_NOT_POSSIBLE"

	FailUnsupportedSchema   = "UNSUPPORTED_SCHEMA"
	FailManifestSubstituted = "MANIFEST_SUBSTITUTED"
	FailSignatureInvalid    = "SIGNATURE_INVALID"
	FailSignerNotPinned     = "SIGNER_NOT_PINNED_KEY"
	FailPathUnsafe          = "PATH_UNSAFE"
	FailUnlistedFile        = "UNLISTED_FILE"
	FailArtifactMissing     = "ARTIFACT_MISSING"
	FailArtifactAltered     = "ARTIFACT_ALTERED"
	FailExcerptAltered      = "EXCERPT_ALTERED"
	FailBinding             = "ORIGINAL_BINDING_FAILED"
	FailReceiptForged       = "RECEIPT_FORGED"
	FailAssertion           = "ASSERTION_UNSUPPORTED"
)

var failOrder = []string{FailUnsupportedSchema, FailManifestSubstituted, FailSignatureInvalid, FailSignerNotPinned,
	FailPathUnsafe, FailUnlistedFile, FailArtifactMissing, FailArtifactAltered, FailExcerptAltered, FailBinding,
	FailReceiptForged, FailAssertion}

// CapsuleProblem is one failed check.
type CapsuleProblem struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// ClaimCheck summarizes one claim's support.
type ClaimCheck struct {
	ID        string   `json:"id"`
	RuleID    string   `json:"rule_id"`
	Grade     string   `json:"proof_grade_asserted,omitempty"`
	Disclosed int      `json:"evidence_disclosed"`
	Bound     int      `json:"evidence_original_bound"`
	Withheld  int      `json:"evidence_withheld"`
	Receipts  []string `json:"receipts,omitempty"`
}

// CapsuleCheck is the result of verifying a capsule.
type CapsuleCheck struct {
	Status          string           `json:"status"`
	Integrity       string           `json:"integrity"` // INTACT | FAILED
	Issuer          string           `json:"issuer,omitempty"`
	Signer          string           `json:"signer,omitempty"`
	Binding         string           `json:"binding"`
	Reproducibility string           `json:"reproducibility"`
	Claims          []ClaimCheck     `json:"claims"`
	Problems        []CapsuleProblem `json:"problems"`
	Notes           []string         `json:"notes"`
}

// CapsuleVerifyOptions are the verifier's independent inputs.
type CapsuleVerifyOptions struct {
	IssuerKey    string           // pinned exporter key (hex)
	SealKey      string           // pinned case seal key (hex)
	Case         string           // optional: the original case directory
	CaseFindings []schema.Finding // the case's recorded findings, with Case
	Trust        *receipt.Trust   // receipt issuer policy
}

var capsulePathRe = regexp.MustCompile(`^(excerpts/e[1-9][0-9]*\.txt|artifacts/[0-9a-f]{64}|seal/(SHA256SUMS|SEAL\.sig|manifest\.jsonl))$`)

// VerifyCapsule checks a capsule offline. An error means the capsule could
// not be read at all; every check failure is a Problem.
func VerifyCapsule(dir string, o CapsuleVerifyOptions) (*CapsuleCheck, error) {
	c := &CapsuleCheck{Integrity: "FAILED", Binding: BindingNotVerified, Reproducibility: ReproNotPossible,
		Claims: []ClaimCheck{}, Problems: []CapsuleProblem{}, Notes: []string{}}
	fail := func(code, f string, a ...any) {
		c.Problems = append(c.Problems, CapsuleProblem{code, fmt.Sprintf(f, a...)})
	}
	mp, sp := filepath.Join(dir, CapsuleManifest), filepath.Join(dir, CapsuleSignature)
	data, err := readRegular(mp, 64<<20)
	if err != nil {
		return nil, err
	}

	// Signature over capsule.json (seal.SignFile format).
	if sig, err := readRegular(sp, 64<<10); err != nil {
		fail(FailSignatureInvalid, "%s: %v", CapsuleSignature, err)
	} else if fd := sigField(sig, "file_sha256"); fd != "" && fd != sha256Hex(data) {
		fail(FailManifestSubstituted, "%s does not match the manifest its signature covers", CapsuleManifest)
	} else if pub, err := seal.VerifyFileSigKey(mp, sp, ""); err != nil {
		fail(FailSignatureInvalid, "%s: %v", CapsuleSignature, err)
	} else {
		c.Signer = pub
		switch {
		case o.IssuerKey != "" && !strings.EqualFold(o.IssuerKey, pub):
			fail(FailSignerNotPinned, "signed by %s, not the pinned exporter key", pub)
		case o.IssuerKey != "":
			c.Issuer = IssuerPinned
		default:
			c.Issuer = IssuerUntrusted
			c.Notes = append(c.Notes, "signature valid for key "+pub+"; pin the exporter's key (--pubkey) to trust the issuer")
		}
	}
	var m Capsule
	if err := json.Unmarshal(data, &m); err != nil {
		fail(FailManifestSubstituted, "%s: %v", CapsuleManifest, err)
		return finish(c), nil
	}
	if m.Schema != CapsuleSchema {
		fail(FailUnsupportedSchema, "schema %q, this verifier supports %q", m.Schema, CapsuleSchema)
		return finish(c), nil
	}

	// Members: allowlisted paths, regular files, listed hashes.
	files := map[string][]byte{}
	listed := map[string]bool{CapsuleManifest: true, CapsuleSignature: true}
	for _, f := range m.Files {
		if !capsulePathRe.MatchString(f.Path) || listed[f.Path] {
			fail(FailPathUnsafe, "%q: not an allowed capsule member (or listed twice)", f.Path)
			continue
		}
		listed[f.Path] = true
		b, err := readRegular(filepath.Join(dir, filepath.FromSlash(f.Path)), maxCapsuleFile)
		switch {
		case errors.Is(err, os.ErrNotExist):
			fail(FailArtifactMissing, "%s: listed but missing", f.Path)
			continue
		case err != nil:
			fail(FailPathUnsafe, "%s: %v", f.Path, err)
			continue
		}
		if sha256Hex(b) != f.SHA256 || int64(len(b)) != f.Size {
			code := FailArtifactAltered
			if strings.HasPrefix(f.Path, "excerpts/") {
				code = FailExcerptAltered
			}
			fail(code, "%s: does not match the manifest", f.Path)
			continue
		}
		files[f.Path] = b
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.Type()&fs.ModeSymlink != 0 {
			fail(FailPathUnsafe, "%s: symbolic link", rel)
			return nil
		}
		if d.IsDir() {
			if rel != "excerpts" && rel != "artifacts" && rel != "seal" {
				fail(FailUnlistedFile, "%s/: unexpected directory", rel)
				return fs.SkipDir
			}
			return nil
		}
		if !listed[rel] {
			fail(FailUnlistedFile, "%s: present but not listed in the manifest", rel)
		}
		return nil
	})

	exByID := map[string]*Excerpt{}
	bound := map[string]bool{}
	for i := range m.Excerpts {
		e := &m.Excerpts[i]
		if exByID[e.ID] != nil || !listedIn(m.Files, e.File) {
			fail(FailAssertion, "excerpt %q: duplicate id or file not listed", e.ID)
			continue
		}
		exByID[e.ID] = e
		if e.Disclosure != "exact_excerpt" && e.Disclosure != "redacted_excerpt" {
			fail(FailAssertion, "excerpt %q: unknown disclosure %q", e.ID, e.Disclosure)
			continue
		}
		if t, ok := files[e.File]; ok && e.Disclosure == "exact_excerpt" && (sha256Hex(t) != e.SourceSHA256 || int64(len(t)) != e.Length) {
			fail(FailExcerptAltered, "%s: exact excerpt does not hash to its source_sha256", e.File)
		}
	}
	rd := reproducibleRedactor(m.Redaction)
	checkExcerptsAgainst := func(where string, art []byte, id string, isBound bool) {
		for _, e := range m.Excerpts {
			if e.ArtifactID != id {
				continue
			}
			if !excerptInArtifact(art, e) {
				fail(FailExcerptAltered, "%s: excerpt does not match line %d of artifact %s in %s", e.File, e.Line, short(id), where)
				continue
			}
			// The text is checked when exact (hashed above) or when the
			// redaction is reproduced here; only a checked text is bound.
			t, ok := files[e.File]
			checked := ok && e.Disclosure == "exact_excerpt"
			if ok && e.Disclosure == "redacted_excerpt" && rd != nil {
				src := art[e.Offset : e.Offset+e.Length]
				if scrubControls(rd.String(string(src), e.File)) != string(t) {
					fail(FailExcerptAltered, "%s: redacted excerpt is not the redaction of its source line", e.File)
					continue
				}
				checked = true
			}
			if isBound && checked {
				bound[e.ID] = true
			}
		}
	}

	// Disclosed artifacts: bound to the case seal by a pinned key.
	if len(m.Artifacts) > 0 {
		sealOK := checkSealFiles(dir, files, m.Case.SealDigest, o.SealKey, fail, &c.Notes)
		recs := manifestSizes(files["seal/manifest.jsonl"])
		for _, a := range m.Artifacts {
			b, ok := files[a.File]
			if !ok {
				continue
			}
			if a.File != "artifacts/"+a.ArtifactID || sha256Hex(b) != a.ArtifactID || int64(len(b)) != a.Size {
				fail(FailBinding, "%s: bytes do not hash to artifact id %s", a.File, short(a.ArtifactID))
				continue
			}
			isBound := false
			if sealOK {
				if sz, ok := recs[a.ArtifactID]; !ok || sz != a.Size {
					fail(FailBinding, "artifact %s is not in the sealed manifest with this size", short(a.ArtifactID))
				} else {
					isBound = true
				}
			}
			checkExcerptsAgainst("the disclosed artifact", b, a.ArtifactID, isBound)
		}
	}

	// The original case, when the verifier holds it.
	if o.Case != "" {
		checkAgainstCase(o, &m, rd, fail, checkExcerptsAgainst, c)
	}

	// Receipts cited by excerpts.
	recStatus := map[string]string{}
	for _, e := range m.Excerpts {
		if e.Receipt == nil {
			continue
		}
		t, ok := files[e.File]
		if !ok {
			continue
		}
		if e.Disclosure != "exact_excerpt" {
			recStatus[e.ID] = "not_rechecked_redacted (exporter asserted " + e.Receipt.StatusAtExport + ")"
			continue
		}
		rs, err := receipt.Parse(t)
		if err != nil || len(rs) != 1 {
			fail(FailReceiptForged, "%s: not one receipt", e.File)
			continue
		}
		res := receipt.Verify(rs, o.Trust).Results[0]
		recStatus[e.ID] = string(res.Status)
		payload, _ := rs[0].SignedPayload()
		switch {
		case res.Status == receipt.StatusInvalidSignature || res.Status == receipt.StatusMalformed:
			fail(FailReceiptForged, "%s: receipt %s", e.File, res.Status)
		case !strings.EqualFold(res.SignerKey, e.Receipt.SignerKey) || e.Receipt.SignedPayload != string(payload):
			fail(FailReceiptForged, "%s: receipt signer or signed payload differs from the capsule's record", e.File)
		}
	}

	// Claims: every assertion must rest on what the capsule carries.
	strong := map[string]bool{schema.ProofVerified: true, schema.ProofCorroborated: true}
	allBound, anyBound := len(m.Claims) > 0, false
	for _, cl := range m.Claims {
		f := cl.Finding
		cc := ClaimCheck{ID: cl.ID, RuleID: f.RuleID, Grade: f.ProofGrade}
		if !strings.HasPrefix(cl.ID, "finding:"+f.RuleID+"|") {
			fail(FailAssertion, "%s: claim id does not name its rule", cl.ID)
		}
		if len(cl.Evidence) != len(f.EvidenceRefs) {
			fail(FailAssertion, "%s: %d evidence links for %d evidence references", cl.ID, len(cl.Evidence), len(f.EvidenceRefs))
		}
		for i, l := range cl.Evidence {
			if i < len(f.EvidenceRefs) && l.Ref != f.EvidenceRefs[i] {
				fail(FailAssertion, "%s: evidence link %d does not match the finding's reference", cl.ID, i)
			}
			if (l.Excerpt == "") == (l.Withheld == "") {
				fail(FailAssertion, "%s: evidence %q must be either disclosed or withheld with a reason", cl.ID, l.Ref)
				continue
			}
			if l.Withheld != "" {
				cc.Withheld++
				allBound = false
				continue
			}
			e := exByID[l.Excerpt]
			if e == nil {
				fail(FailAssertion, "%s: cites excerpt %q, which the capsule does not carry", cl.ID, l.Excerpt)
				continue
			}
			if why := refMatchesExcerpt(l.Ref, e); why != "" {
				fail(FailAssertion, "%s: reference %q is not supported by excerpt %s: %s", cl.ID, l.Ref, e.ID, why)
				continue
			}
			cc.Disclosed++
			if bound[e.ID] {
				cc.Bound++
				anyBound = true
			} else {
				allBound = false
			}
			if s, ok := recStatus[e.ID]; ok {
				cc.Receipts = append(cc.Receipts, e.ID+": "+s)
			}
		}
		if cc.Disclosed == 0 && (strong[f.ProofGrade] || f.ExecutionState == schema.ExecObserved || f.ImpactState == schema.ImpactObservedEffect) {
			fail(FailAssertion, "%s: asserts %s/%s/%s with no disclosed evidence", cl.ID, f.ProofGrade, f.ExecutionState, f.ImpactState)
		}
		c.Claims = append(c.Claims, cc)
	}
	switch {
	case allBound:
		c.Binding = CapsuleOriginalBound
	case anyBound:
		c.Binding = BindingPartial
	}
	if c.Reproducibility == ReproNotPossible {
		c.Notes = append(c.Notes, "claim reproduction not possible from the capsule alone: rule inputs are not carried"+withheldNote(c.Claims)+"; verify with --case <case.adfir>")
	}
	return finish(c), nil
}

func finish(c *CapsuleCheck) *CapsuleCheck {
	if len(c.Problems) == 0 {
		c.Integrity = "INTACT"
		c.Status = CapsuleDerivative
		if c.Binding == CapsuleOriginalBound {
			c.Status = CapsuleOriginalBound
		}
		if c.Binding != CapsuleOriginalBound {
			c.Notes = append(c.Notes, BindingNotVerified+": excerpts verify as the exporter's signed derivative, not as original bytes")
		}
		return c
	}
	rank := map[string]int{}
	for i, code := range failOrder {
		rank[code] = i
	}
	sort.SliceStable(c.Problems, func(i, j int) bool { return rank[c.Problems[i].Code] < rank[c.Problems[j].Code] })
	c.Status = c.Problems[0].Code
	return c
}

func withheldNote(cs []ClaimCheck) string {
	n := 0
	for _, c := range cs {
		n += c.Withheld
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(", and %d evidence reference(s) are withheld", n)
}

// checkSealFiles verifies seal/SEAL.sig over seal/SHA256SUMS with the
// pinned seal key and that SHA256SUMS covers seal/manifest.jsonl.
func checkSealFiles(dir string, files map[string][]byte, digest, sealKey string, fail func(string, string, ...any), notes *[]string) bool {
	sums, ok1 := files["seal/SHA256SUMS"]
	man, ok2 := files["seal/manifest.jsonl"]
	if !ok1 || !ok2 {
		fail(FailBinding, "disclosed artifacts without seal/SHA256SUMS and seal/manifest.jsonl")
		return false
	}
	if sha256Hex(sums) != digest {
		fail(FailBinding, "seal/SHA256SUMS is not the case seal the capsule names")
		return false
	}
	if sumsEntry(sums, "manifest.jsonl") != sha256Hex(man) {
		fail(FailBinding, "seal/manifest.jsonl is not the manifest SHA256SUMS covers")
		return false
	}
	if _, ok := files["seal/"+seal.SigFile]; !ok {
		*notes = append(*notes, "the case is unsigned: disclosed artifacts match the capsule's seal digest, but no pinned key binds them")
		return false
	}
	if sealKey == "" {
		*notes = append(*notes, "pin the case seal key (--seal-pubkey) to bind disclosed artifacts to the original seal")
		return false
	}
	sr, err := seal.Verify(filepath.Join(dir, "seal"), sealKey)
	if err != nil || !sr.Valid {
		reason := "unreadable"
		if sr != nil {
			reason = sr.Reason
		}
		fail(FailBinding, "seal/%s: %s", seal.SigFile, reason)
		return false
	}
	return true
}

// checkAgainstCase compares the capsule with the original case.
func checkAgainstCase(o CapsuleVerifyOptions, m *Capsule, rd *redact.Redactor, fail func(string, string, ...any),
	checkEx func(string, []byte, string, bool), c *CapsuleCheck) {
	res, err := casepkg.Verify(o.Case)
	if err != nil || len(res.Problems) > 0 {
		fail(FailBinding, "the case given with --case does not verify")
		return
	}
	if sr, err := seal.Verify(o.Case, o.SealKey); err != nil || (sr.Present && !sr.Valid) || (o.SealKey != "" && !sr.Valid) {
		fail(FailBinding, "the case seal signature does not verify (with the pinned key, if given)")
		return
	}
	if custody.SealDigest(o.Case) != m.Case.SealDigest {
		fail(FailBinding, "the case's seal digest differs from the capsule's (another case or a later round)")
		return
	}
	man, err := casepkg.ReadManifest(o.Case)
	if err != nil {
		fail(FailBinding, "case manifest: %v", err)
		return
	}
	st := casepkg.NewStore(o.Case, man)
	done := map[string]bool{}
	for _, e := range m.Excerpts {
		if done[e.ArtifactID] {
			continue
		}
		done[e.ArtifactID] = true
		b, err := st.ReadAll(e.ArtifactID, maxDisclosedArt)
		if err != nil {
			fail(FailBinding, "artifact %s: not readable from the case: %v", short(e.ArtifactID), err)
			continue
		}
		checkEx("the case", b, e.ArtifactID, true)
	}
	if rd == nil && !m.Redaction.Exact {
		c.Notes = append(c.Notes, "the redaction policy uses a custom pattern file; claims are not compared with the case")
		return
	}
	for _, cl := range m.Claims {
		want, _ := json.Marshal(cl.Finding)
		found := false
		for _, f := range o.CaseFindings {
			if f.RuleID != cl.Finding.RuleID {
				continue
			}
			g := redactFinding(f, rd)
			if strings.Join(g.EvidenceRefs, "\n") != strings.Join(cl.Finding.EvidenceRefs, "\n") {
				continue
			}
			got, _ := json.Marshal(g)
			if !bytes.Equal(got, want) {
				fail(FailAssertion, "%s: differs from the finding the case's analysis recorded", cl.ID)
			}
			found = true
			break
		}
		if !found {
			fail(FailAssertion, "%s: the case's analysis has no such finding", cl.ID)
		}
	}
	c.Reproducibility = ReproAgrees
	c.Notes = append(c.Notes, "claims agree with the case's recorded analysis; run agentdfir verify --reproduce on the case to re-derive it")
}

// reproducibleRedactor rebuilds the capsule's redaction policy; nil when
// excerpts are exact or a custom pattern file was used.
func reproducibleRedactor(r CapsuleRedact) *redact.Redactor {
	if r.Exact || len(r.Spec.Categories) == 0 {
		return nil
	}
	for _, c := range r.Spec.Categories {
		if c == redact.Custom {
			return nil
		}
	}
	rd, err := redact.Parse(strings.Join(r.Spec.Categories, ","))
	if err != nil {
		return nil
	}
	return rd
}

// excerptInArtifact checks e's coordinates against the full artifact.
func excerptInArtifact(art []byte, e Excerpt) bool {
	end := e.Offset + e.Length
	if e.Offset < 0 || e.Length < 0 || end > int64(len(art)) {
		return false
	}
	if bytes.Count(art[:e.Offset], []byte("\n")) != e.Line-1 || (e.Offset > 0 && art[e.Offset-1] != '\n') {
		return false
	}
	if end < int64(len(art)) && art[end] != '\n' {
		return false
	}
	return sha256Hex(art[e.Offset:end]) == e.SourceSHA256
}

// refMatchesExcerpt checks that an evidence reference names the excerpt's
// artifact and line (or byte offset).
func refMatchesExcerpt(ref string, e *Excerpt) string {
	r := parseRef(ref)
	if r.artPrefix == "" && hex64.MatchString(r.path) && r.line > 0 {
		r.artPrefix = r.path
	}
	switch {
	case r.artPrefix == "":
		return "the reference names no sealed artifact"
	case !strings.HasPrefix(e.ArtifactID, r.artPrefix):
		return "different artifact"
	case r.line > 0 && r.line != e.Line:
		return fmt.Sprintf("reference line %d, excerpt line %d", r.line, e.Line)
	case r.line == 0 && r.byteRef && (r.offset < e.Offset || r.offset > e.Offset+e.Length):
		return "reference offset outside the excerpt"
	case r.line == 0 && !r.byteRef:
		return "the reference has no line or offset"
	}
	return ""
}

func manifestSizes(data []byte) map[string]int64 {
	out := map[string]int64{}
	for _, ln := range bytes.Split(data, []byte("\n")) {
		var r struct {
			ID     string `json:"artifact_id"`
			Size   int64  `json:"size"`
			Status string `json:"status"`
		}
		if json.Unmarshal(ln, &r) == nil && r.ID != "" && r.Status == casepkg.StatusOK {
			out[r.ID] = r.Size
		}
	}
	return out
}

func sumsEntry(sums []byte, name string) string {
	for _, ln := range strings.Split(string(sums), "\n") {
		if h, p, ok := strings.Cut(strings.TrimSpace(ln), "  "); ok && strings.TrimPrefix(p, "*") == name {
			return h
		}
	}
	return ""
}

func sigField(sig []byte, name string) string {
	for _, ln := range strings.Split(string(sig), "\n") {
		if k, v, ok := strings.Cut(ln, ":"); ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func listedIn(fs []CapsuleFile, p string) bool {
	for _, f := range fs {
		if f.Path == p {
			return true
		}
	}
	return false
}

// readRegular reads a regular file (never a symlink) up to max bytes.
func readRegular(p string, max int64) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return os.ReadFile(p)
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
