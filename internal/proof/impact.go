package proof

// The impact ledger (KF03, `agentdfir report <pkg> --format impact`): the
// proof report turned resource-side. For each resource a tool call's
// evidence chain reaches (file, network destination, cloud resource,
// process, MCP server, repository, credential scope), one row per effect
// says what is known about that effect and how: OBSERVED_EFFECT,
// ATTEMPT_RECORDED, POSSIBLE_EXPOSURE, NO_EFFECT_SUPPORTED or UNKNOWN
// (schema.Impact*). The ledger decides nothing the chain does not show: it
// reads the same chain, the same outcome records and the same correlation
// attribution, and never upgrades an effect from the agent's own record,
// an accepted API call, a recorded denial or the absence of a record.
// docs/impact-ledger.md is the normative description.

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/crosscase"
	"github.com/efij/AgentDFIR/v5/internal/detect"
	"github.com/efij/AgentDFIR/v5/internal/lineage"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// ImpactSchema identifies the ledger document (docs/schemas/impact-ledger-v1.json).
const ImpactSchema = "agentdfir.impact-ledger/1"

// DefaultMaxImpactRows bounds the rows listed.
const DefaultMaxImpactRows = 20000

// Resource kinds.
const (
	ResFile            = "file"
	ResNetwork         = "network_destination"
	ResCloud           = "cloud_resource"
	ResProcess         = "process"
	ResMCP             = "mcp_server"
	ResRepo            = "repository"
	ResCredentialScope = "credential_scope"
	ResCommandTarget   = "command_target" // what a destructive command names; no record identifies the object
)

// Effects. File access, content read and write are distinct; so are a
// connection and a transfer of data over it.
const (
	EffWrite           = "write"
	EffDelete          = "delete"
	EffRename          = "rename"
	EffRead            = "read"   // the tool call says it read the content
	EffAccess          = "access" // a record shows the file was opened or named, not its content read
	EffConnect         = "connect"
	EffTransfer        = "transfer"
	EffAPICall         = "api_call"
	EffExecute         = "execute"
	EffCall            = "call"
	EffPush            = "push"
	EffCredentialReach = "credential_reach" // what a credential could reach, never observed use
	EffDestroy         = "destroy"          // a data-destruction finding cites the call
)

// Evidence roles and how each reference resolves.
const (
	RoleRequest = "request" // the agent's own record of the call
	RoleEffect  = "effect"  // an independent record of the effect

	ResolveSealed     = "sealed"            // bytes sealed in this case's manifest
	ResolveExternal   = "external_unsealed" // a telemetry file named with its SHA-256, not sealed in the case
	ResolveUnresolved = "unresolved"        // cannot be tied to bytes
)

// ImpactOptions bound the ledger.
type ImpactOptions struct {
	MaxRows int
}

// Impact is the ledger document.
type Impact struct {
	Schema         string             `json:"schema"`
	ToolVersion    string             `json:"tool_version,omitempty"`
	CaseID         string             `json:"case_id"`
	Bounds         ImpactBounds       `json:"bounds"`
	Truncated      bool               `json:"truncated"`
	RowsOmitted    int                `json:"rows_omitted"`
	Summary        ImpactSummary      `json:"summary"`
	Rows           []ImpactRow        `json:"rows"`
	FindingImpacts []FindingImpact    `json:"finding_impacts"`
	Derived        []DerivedFile      `json:"derived_from"`
	Notes          []string           `json:"notes"`
	Verification   ImpactVerification `json:"verification"`
}

// ImpactBounds are the caps the ledger was built with.
type ImpactBounds struct {
	MaxRows    int `json:"max_rows"`
	MaxActions int `json:"max_actions"`
	ChainSteps int `json:"max_chain_steps"`
	ChainHops  int `json:"chain_hops_below_tool_call"`
}

// ImpactSummary keeps resources, rows and evidence records apart.
type ImpactSummary struct {
	Resources        int                   `json:"resources"`
	UnknownResources int                   `json:"unknown_resources"` // every row on the resource is UNKNOWN
	Rows             int                   `json:"rows"`
	EvidenceRecords  int                   `json:"evidence_records"` // distinct references cited
	Classes          map[string]ClassCount `json:"classes"`
	Actions          int                   `json:"tool_calls"`
	ActionsNoChain   int                   `json:"tool_calls_without_chain"`
}

// ClassCount is one effect class's denominators.
type ClassCount struct {
	Rows      int `json:"rows"`
	Resources int `json:"resources"`
}

// ImpactResource is a typed resource identity. IDs are exact: two paths,
// hosts or names are never merged because their text is similar; path
// forms that may name the same object are listed as candidates.
type ImpactResource struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	Label           string   `json:"label"`
	Host            string   `json:"host,omitempty"`
	AliasCandidates []string `json:"alias_candidates,omitempty"`
}

// ImpactCause is the tool call the row's chain starts from.
type ImpactCause struct {
	EventID       string    `json:"event_id"`
	Timestamp     string    `json:"timestamp,omitempty"`
	Tool          string    `json:"tool"`
	SessionID     string    `json:"session_id,omitempty"`
	AgentID       string    `json:"agent_id,omitempty"`
	Claim         string    `json:"claim"`
	EvidenceState string    `json:"evidence_state"`
	Findings      []string  `json:"findings,omitempty"` // rule ids of findings citing the call
	Source        SourceRef `json:"source_ref"`
}

// ImpactEvidence is one reference behind a row.
type ImpactEvidence struct {
	Role string `json:"role"`
	SourceRef
	Resolution string `json:"resolution"`
}

// ImpactRow is one effect on one resource by one tool call.
type ImpactRow struct {
	Resource     ImpactResource      `json:"resource"`
	Effect       string              `json:"effect"`
	Class        string              `json:"impact_state"`
	Cause        ImpactCause         `json:"cause"`
	Time         string              `json:"time,omitempty"` // the tool call's time
	Attribution  *schema.Attribution `json:"attribution"`
	ProofGrade   string              `json:"proof_grade,omitempty"`
	Completeness string              `json:"source_completeness,omitempty"` // coverage of the telemetry kind the call needs
	Evidence     []ImpactEvidence    `json:"evidence"`
	Rationale    string              `json:"rationale"`
	Limitations  []string            `json:"limitations"`
	NextEvidence string              `json:"next_evidence,omitempty"`
}

// FindingImpact carries a finding's own impact_state as it set it.
type FindingImpact struct {
	RuleID       string   `json:"rule_id"`
	Title        string   `json:"title"`
	ImpactState  string   `json:"impact_state"`
	ProofGrade   string   `json:"proof_grade,omitempty"`
	EvidenceRefs []string `json:"evidence_refs"`
}

// ImpactVerification says how to check the ledger.
type ImpactVerification struct {
	Evidence string `json:"evidence"`
	Classes  string `json:"impact_states"`
	Rows     string `json:"rows"`
}

var impactVerification = ImpactVerification{
	Evidence: "Each evidence entry is a proof source_ref. resolution sealed: the artifact (or the telemetry artifact) is in manifest.jsonl; hash raw/<artifact_id> and compare. " +
		"external_unsealed: telemetry_file and telemetry_sha256 name a file outside the case; hash your copy and find telemetry_ref in it. unresolved: no bytes can be named.",
	Classes: "OBSERVED_EFFECT needs an effect record that resolves. ATTEMPT_RECORDED is a call the agent recorded, denied or accepted, with no outcome record. " +
		"POSSIBLE_EXPOSURE is inferred scope (what a credential could reach). NO_EFFECT_SUPPORTED needs a refusal recorded by the resource side, scoped to that call. " +
		"UNKNOWN is contradictory, unresolvable or missing evidence. Absence of a record never yields NO_EFFECT_SUPPORTED.",
	Rows: "One row per (resource id, effect, tool call). Rows are sorted by resource id, effect, time and event id; building twice gives the same document.",
}

var classRank = map[string]int{schema.ImpactUnknown: 0, schema.ImpactPossibleExposure: 1, schema.ImpactAttemptRecorded: 2,
	schema.ImpactNoEffectSupported: 3, schema.ImpactObservedEffect: 4}

// ImpactClasses lists the classes in reporting order.
var ImpactClasses = []string{schema.ImpactObservedEffect, schema.ImpactAttemptRecorded, schema.ImpactPossibleExposure,
	schema.ImpactNoEffectSupported, schema.ImpactUnknown}

var nextEvidence = map[string]string{
	EffWrite:           "file telemetry (auditd PATH, Sysmon 11/23, eslogger) covering this host and time, or a before/after copy of the file",
	EffDelete:          "file telemetry covering this host and time, or the backup or snapshot holding the file",
	EffRename:          "file telemetry covering this host and time",
	EffRead:            "file open telemetry for this host and time; content read is shown only by the program's own logs",
	EffAccess:          "file open telemetry for this host and time",
	EffConnect:         "network connection telemetry or proxy logs for this host and time",
	EffTransfer:        "proxy or egress logs with byte counts, or the destination's own access log",
	EffAPICall:         "the provider's read-only view of the resource after the call, or a later audit record naming it",
	EffExecute:         "process execution telemetry for this host and time",
	EffCall:            "the MCP server's own request log",
	EffPush:            "the repository host's audit log or the remote's reflog",
	EffCredentialReach: "the credential issuer's audit log for uses of this credential after the access",
	EffDestroy:         "the target's own record for this time (database server log, cloud provider audit log, file telemetry), or a listing of its backups and snapshots",
}

// destructionTechniques are the ATT&CK impact techniques whose findings
// say a call destroys data: Data Destruction, Data Encrypted for Impact,
// Inhibit System Recovery, Disk Wipe.
var destructionTechniques = []string{"T1485", "T1486", "T1490", "T1561"}

type impx struct {
	in        Input
	nodes     map[string]*lineage.Node
	events    map[string]*schema.Event
	attr      map[string]*schema.Attribution
	refGrade  map[string]string
	manifest  map[string]bool
	findingBy map[string][]string // "path:line" → rule ids
	destroys  map[string][]string // "path:line" → rule ids of data-destruction findings citing it
	rows      map[string]*ImpactRow
	byEvent   map[string][]string // event id → row keys
}

// BuildImpact derives the ledger from the proof report r built from in.
func BuildImpact(in Input, r *Report, o ImpactOptions) *Impact {
	if o.MaxRows <= 0 {
		o.MaxRows = DefaultMaxImpactRows
	}
	l := &Impact{Schema: ImpactSchema, ToolVersion: r.ToolVersion, CaseID: r.CaseID, Verification: impactVerification,
		Bounds: ImpactBounds{MaxRows: o.MaxRows, MaxActions: r.Scope.MaxActions, ChainSteps: maxChain, ChainHops: 3},
		Rows:   []ImpactRow{}, FindingImpacts: []FindingImpact{}, Notes: append([]string{}, r.Notes...), Derived: append([]DerivedFile{}, r.Derived...),
		Summary: ImpactSummary{Classes: map[string]ClassCount{}, Actions: len(r.Actions)}}
	x := &impx{in: in, nodes: map[string]*lineage.Node{}, events: map[string]*schema.Event{}, attr: map[string]*schema.Attribution{},
		refGrade: map[string]string{}, manifest: map[string]bool{}, findingBy: map[string][]string{}, destroys: map[string][]string{}, rows: map[string]*ImpactRow{}, byEvent: map[string][]string{}}
	x.index()
	chainCut := 0
	for _, a := range r.Actions {
		if len(a.Chain) == 0 {
			l.Summary.ActionsNoChain++
			continue
		}
		if a.Truncated {
			chainCut++
		}
		x.action(a)
	}
	x.aliases()
	all := make([]ImpactRow, 0, len(x.rows))
	for _, row := range x.rows {
		all = append(all, *row)
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.Resource.ID != b.Resource.ID {
			return a.Resource.ID < b.Resource.ID
		}
		if a.Effect != b.Effect {
			return a.Effect < b.Effect
		}
		if a.Time != b.Time {
			return a.Time < b.Time
		}
		return a.Cause.EventID < b.Cause.EventID
	})
	summarize(&l.Summary, all)
	if len(all) > o.MaxRows {
		l.RowsOmitted = len(all) - o.MaxRows
		all = all[:o.MaxRows]
		l.Notes = append(l.Notes, fmt.Sprintf("%d row(s) past the bound of %d not listed; the summary counts them", l.RowsOmitted, o.MaxRows))
	}
	l.Rows = all
	if chainCut > 0 {
		l.Notes = append(l.Notes, fmt.Sprintf("%d tool call chain(s) hit the %d-step bound: effects past it are not in the ledger", chainCut, maxChain))
	}
	if l.Summary.ActionsNoChain > 0 {
		l.Notes = append(l.Notes, fmt.Sprintf("%d tool call(s) are not in the action graph (bounded, or no graph): their effects are not in the ledger", l.Summary.ActionsNoChain))
	}
	if !r.Telemetry.Imported {
		l.Notes = append(l.Notes, "no endpoint telemetry was imported: no effect can be OBSERVED, every row is at most ATTEMPT_RECORDED")
	}
	g := in.Graph
	l.Truncated = l.RowsOmitted > 0 || chainCut > 0 || r.Omitted > 0 || l.Summary.ActionsNoChain > 0 || (g != nil && g.Truncated)
	for _, f := range in.Findings {
		if f.ImpactState != "" {
			l.FindingImpacts = append(l.FindingImpacts, FindingImpact{RuleID: f.RuleID, Title: f.Title, ImpactState: f.ImpactState, ProofGrade: f.ProofGrade,
				EvidenceRefs: append([]string{}, f.EvidenceRefs...)})
		}
	}
	sort.SliceStable(l.FindingImpacts, func(i, j int) bool { return l.FindingImpacts[i].RuleID < l.FindingImpacts[j].RuleID })
	sort.Strings(l.Notes)
	return l
}

func (x *impx) index() {
	if g := x.in.Graph; g != nil {
		for i := range g.Nodes {
			x.nodes[g.Nodes[i].ID] = &g.Nodes[i]
		}
	}
	for i := range x.in.Events {
		x.events[x.in.Events[i].EventID] = &x.in.Events[i]
	}
	if m := x.in.Manifest; m != nil {
		for _, a := range m.Artifacts {
			if a.ArtifactID != "" {
				x.manifest[a.ArtifactID] = true
			}
		}
	}
	if c := x.in.Correlation; c != nil {
		for _, m := range c.Matches {
			if x.attr[m.EventID] == nil && m.Attribution != nil {
				x.attr[m.EventID] = m.Attribution
			}
			x.refGrade[m.Record.Source+" "+m.Record.Ref] = m.ProofGrade
			for _, rr := range m.Related {
				if rr.SourceFile == m.SourceFile {
					x.refGrade[rr.Record.Source+" "+rr.Record.Ref] = m.ProofGrade
				}
			}
		}
	}
	for _, f := range x.in.Findings {
		// A chain finding cites every step's line, not only the destructive one.
		destroy := len(f.ChainSteps) == 0 && !strings.HasPrefix(f.RuleID, "CHAIN_")
		if destroy {
			destroy = false
			for _, t := range destructionTechniques {
				destroy = destroy || strings.HasPrefix(f.MitreATTACK, t)
			}
		}
		for _, ref := range f.EvidenceRefs {
			k := ref
			if i := strings.IndexByte(ref, ' '); i > 0 {
				k = ref[:i]
			}
			if ids := x.destroys[k]; destroy && len(ids) < 10 && (len(ids) == 0 || ids[len(ids)-1] != f.RuleID) {
				x.destroys[k] = append(ids, f.RuleID)
			}
			if ids := x.findingBy[k]; len(ids) < 10 && (len(ids) == 0 || ids[len(ids)-1] != f.RuleID) {
				x.findingBy[k] = append(ids, f.RuleID)
			}
		}
	}
}

func (x *impx) resolve(s SourceRef) string {
	if s.Telemetry != "" {
		// collect --external-log refs are "<adapter> <artifact_id>:<line>".
		// The name alone proves nothing (any --endpoint file can carry it):
		// the source read must hash to that artifact id.
		if i := strings.IndexByte(s.Telemetry, ' '); i >= 0 {
			if id, _, ok := strings.Cut(s.Telemetry[i+1:], ":"); ok && x.manifest[id] && s.TelemetrySHA256 == id {
				return ResolveSealed
			}
		}
		if x.refGrade[s.Telemetry] == schema.ProofCorroborated {
			return ResolveSealed
		}
		if s.TelemetrySHA256 != "" {
			return ResolveExternal
		}
		return ResolveUnresolved
	}
	if s.ArtifactID != "" && x.manifest[s.ArtifactID] {
		return ResolveSealed
	}
	return ResolveUnresolved
}

func refID(s SourceRef) string {
	if s.Telemetry != "" {
		return "t:" + s.Telemetry
	}
	return "e:" + s.EventID + "|" + s.ArtifactID
}

func (x *impx) evidence(role string, refs []SourceRef) []ImpactEvidence {
	var out []ImpactEvidence
	for _, s := range refs {
		out = append(out, ImpactEvidence{Role: role, SourceRef: s, Resolution: x.resolve(s)})
	}
	return out
}

// telemetryRefs keeps the references to independent records.
func telemetryRefs(refs []SourceRef) []SourceRef {
	var out []SourceRef
	for _, r := range refs {
		if r.Telemetry != "" {
			out = append(out, r)
		}
	}
	return out
}

var gitPushRe = regexp.MustCompile(`\bgit\s+push\b((?:\s+-{1,2}[\w-]+(?:=\S+)?)*)\s+([^\s;&|-][^\s;&|]*)(?:\s+([^\s;&|-][^\s;&|]*))?`)

// action adds the rows one tool call's chain supports.
func (x *impx) action(a Action) {
	ev := x.events[a.EventID]
	host := strings.ToLower(strings.TrimSpace(a.Host))
	if host == "" {
		host = "unknown-host"
	}
	lineKey := fmt.Sprintf("%s:%d", a.Source.LogicalPath, a.Source.Line)
	findings := x.findingBy[lineKey]
	cause := ImpactCause{EventID: a.EventID, Timestamp: a.Timestamp, Tool: a.Tool, SessionID: a.SessionID, AgentID: a.AgentID, Claim: a.Claim,
		EvidenceState: a.State, Findings: findings, Source: a.Source}
	attr := x.attr[a.EventID]
	if attr == nil {
		attr = &schema.Attribution{Level: correlate.AttrUnknown, Basis: []string{"no independent record was paired with the tool call: only the agent's own record names it"},
			Hypotheses: []string{"human", "automation", "malicious"}}
	}
	completeness := ""
	for _, f := range a.Coverage {
		if f.Needed {
			completeness = f.Coverage
		}
	}
	request := x.evidence(RoleRequest, []SourceRef{a.Source})
	contradicted := a.State == schema.StateContradicted
	denied := ev != nil && (ev.ResultStatus == "denied" || ev.ApprovalState == "denied")
	base := ImpactRow{Cause: cause, Time: a.Timestamp, Attribution: attr, Completeness: completeness}

	attempt := func(res ImpactResource, eff, why string) {
		row := base
		row.Resource, row.Effect, row.Class = res, eff, schema.ImpactAttemptRecorded
		row.Evidence = request
		row.Rationale = why + ": the agent's record of the call, with no record of the outcome"
		if denied {
			row.Rationale = why + ": the call is recorded as denied; a recorded denial is the agent side's statement, not a record of the resource"
		}
		if contradicted {
			row.Class = schema.ImpactUnknown
			row.Rationale = why + ": the transcript records the call, but telemetry covering the host and time shows no matching process (contradictory evidence)"
			row.Limitations = []string{"absence in telemetry is not proof of no effect: the telemetry's filter configuration is not established"}
			row.NextEvidence = "the telemetry's filter configuration for this user and program, and " + nextEvidence[eff]
		} else {
			row.NextEvidence = nextEvidence[eff]
		}
		if completeness == correlate.CoverPartial {
			row.Limitations = append(row.Limitations, "a gap or drop in the needed telemetry touches this call's time: a missing record says nothing")
		}
		x.add(row)
	}
	// effect adds a row resting on independent records; class is the
	// class the records support when they resolve to bytes.
	effect := func(res ImpactResource, eff, class, why string, refs []SourceRef, limits ...string) {
		row := base
		row.Resource, row.Effect, row.Class = res, eff, class
		row.Evidence = append(append([]ImpactEvidence{}, request...), x.evidence(RoleEffect, refs)...)
		row.Rationale, row.Limitations = why, append([]string{}, limits...)
		resolved := false
		for _, e := range row.Evidence {
			if e.Role != RoleEffect {
				continue
			}
			switch e.Resolution {
			case ResolveSealed:
				resolved, row.ProofGrade = true, schema.ProofCorroborated
			case ResolveExternal:
				resolved = true
				if row.ProofGrade == "" {
					row.ProofGrade = schema.ProofExternalUnverified
				}
			}
		}
		if !resolved && (class == schema.ImpactObservedEffect || class == schema.ImpactNoEffectSupported) {
			row.Class, row.ProofGrade = schema.ImpactUnknown, schema.ProofNone
			row.Rationale = why + "; the record cannot be resolved to sealed or hashed bytes, so the effect is not confirmed"
		}
		if row.Class != schema.ImpactObservedEffect && row.Class != schema.ImpactNoEffectSupported {
			row.NextEvidence = nextEvidence[eff]
		}
		x.add(row)
	}

	// References the chain cites before its outcomes: an outcome record
	// counts for this call only if the chain reached it through them.
	cited, changed := map[string]bool{}, map[string]bool{}
	for _, s := range a.Chain {
		if s.Role != lineage.KindOutcome {
			for _, rf := range s.Refs {
				cited[refID(rf)] = true
			}
		} else if strings.HasPrefix(s.Node, "outcome:file_") {
			changed[s.From] = true // the write, delete or rename row says more than an access row
		}
	}
	for _, s := range a.Chain {
		switch s.Role {
		case lineage.KindFile:
			res := x.fileRes(host, s.Node)
			switch s.Relation {
			case "wrote", "edited":
				attempt(res, EffWrite, "the tool call says it "+s.Relation+" the file")
			case "read":
				attempt(res, EffRead, "the tool call says it read the file")
			case "named_file":
				attempt(res, EffAccess, "the tool call names the file")
			case "touched":
				if tr := telemetryRefs(s.Refs); len(tr) > 0 && !changed[s.Node] {
					effect(res, EffAccess, schema.ImpactObservedEffect, "a telemetry record shows the file was opened or operated on", tr,
						"an open or access record does not show the content was read or sent anywhere")
				}
			}
		case lineage.KindNetwork:
			res := x.netRes(s.Node, s.Label)
			switch s.Relation {
			case "named_destination":
				attempt(res, EffConnect, "the command names the destination")
			case "looked_up":
				attempt(res, EffConnect, "a DNS lookup of the destination is recorded (intent to connect, not a connection)")
			case "logged_in":
				if tr := telemetryRefs(s.Refs); len(tr) > 0 {
					effect(res, EffConnect, schema.ImpactObservedEffect, "an authentication log records the login", tr)
				}
			}
		case lineage.KindProcess:
			if tr := telemetryRefs(s.Refs); len(tr) > 0 {
				effect(x.procRes(host, s.Node, s.Label), EffExecute, schema.ImpactObservedEffect, "a process record shows the program ran ("+s.Relation+")", tr,
					"a process record shows execution, not what the program changed")
			}
		case lineage.KindMCP:
			attempt(ImpactResource{ID: "mcp:" + strings.TrimPrefix(s.Node, "mcp:"), Kind: ResMCP, Label: s.Label}, EffCall, "the tool call names the MCP server")
		case lineage.KindOutcome:
			var refs []SourceRef
			for _, rf := range s.Refs {
				if cited[refID(rf)] {
					refs = append(refs, rf)
				}
			}
			if len(refs) == 0 {
				continue
			}
			x.outcome(s, host, refs, attr, effect)
		}
	}
	if ev != nil {
		for _, m := range gitPushRe.FindAllStringSubmatch(ev.FullCommand(), 4) {
			remote, branch := m[2], m[3]
			if branch == "" {
				branch = "(default)"
			}
			attempt(ImpactResource{ID: "repo:" + host + ":" + detect.MaskSecrets(remote) + ":" + detect.MaskSecrets(branch), Kind: ResRepo,
				Label: detect.MaskSecrets(remote + " " + branch), Host: host}, EffPush, "the command pushes to the remote")
		}
	}
	if rules := x.destroys[lineKey]; len(rules) > 0 {
		// The command names its target in its own words (a database, a
		// volume id, a glob): one resource per call, never joined by text.
		label := a.Claim
		if ev != nil {
			label = detect.MaskSecrets(ev.FullCommand())
		}
		if len(label) > 200 {
			label = strings.ToValidUTF8(label[:200], "") + "..."
		}
		attempt(ImpactResource{ID: "command_target:" + host + ":" + a.EventID, Kind: ResCommandTarget, Label: label, Host: host}, EffDestroy,
			"a data-destruction finding ("+strings.Join(rules, ", ")+") says the command destroys what it names")
	}
	x.credentialScope(a.EventID)
}

func (x *impx) outcome(s Step, host string, refs []SourceRef, attr *schema.Attribution, effect func(ImpactResource, string, string, string, []SourceRef, ...string)) {
	kind, _, _ := strings.Cut(strings.TrimPrefix(s.Node, "outcome:"), ":")
	witness := "a telemetry record of the effect"
	if strings.HasPrefix(s.Basis, lineage.BasisOutcomeWitness) {
		witness = "the host witness read the file at acquisition"
	}
	switch kind {
	case "file_written", "file_deleted", "file_renamed":
		eff := map[string]string{"file_written": EffWrite, "file_deleted": EffDelete, "file_renamed": EffRename}[kind]
		effect(x.fileRes(host, s.From), eff, schema.ImpactObservedEffect, witness+" shows the file "+strings.TrimPrefix(kind, "file_"), refs, s.Limitations...)
	case "destination_reached":
		res := x.netRes(s.From, "")
		effect(res, EffConnect, schema.ImpactObservedEffect, "a connection record shows the connection was made", refs, s.Limitations...)
		effect(res, EffTransfer, schema.ImpactUnknown, "no record shows what was sent or received over the connection", refs,
			"a connection is not disclosure: no byte-level witness, so no amount is stated")
	case "cloud_api_accepted":
		effect(x.cloudRes(s.From), EffAPICall, schema.ImpactAttemptRecorded, "the provider's audit log records the call as accepted", refs,
			"the audit record shows the API call was accepted, not the resource's resulting state")
	case "cloud_api_refused":
		res := x.cloudRes(s.From)
		if attr != nil && (attr.Level == correlate.AttrMedium || attr.Level == correlate.AttrHigh) {
			effect(res, EffAPICall, schema.ImpactNoEffectSupported, "the provider's audit log records this call as refused: the call itself made no change", refs,
				"scoped to this call: other calls, other identities and other channels are not covered")
		} else {
			effect(res, EffAPICall, schema.ImpactAttemptRecorded, "a refusal is recorded, but the pairing with this call is weak, so it is not this call's outcome", refs)
		}
	}
}

func (x *impx) fileRes(host, node string) ImpactResource {
	p := detect.MaskSecrets(strings.TrimPrefix(node, "file:"))
	return ImpactResource{ID: "file:" + host + ":" + p, Kind: ResFile, Label: p, Host: host}
}

func (x *impx) netRes(node, label string) ImpactResource {
	h := strings.TrimPrefix(node, "network:")
	if label == "" {
		label = h
	}
	return ImpactResource{ID: "network:" + detect.MaskSecrets(h), Kind: ResNetwork, Label: detect.MaskSecrets(label)}
}

func (x *impx) cloudRes(node string) ImpactResource {
	id := detect.MaskSecrets(node)
	label := strings.TrimPrefix(id, "cloud:")
	if n := x.nodes[node]; n != nil {
		label = n.Label
	}
	return ImpactResource{ID: id, Kind: ResCloud, Label: label}
}

// procRes: host + pid + start time, so a reused pid is another process.
func (x *impx) procRes(host, node, label string) ImpactResource {
	id := "process:" + host + ":" + strings.TrimPrefix(node, "process:")
	if n := x.nodes[node]; n != nil && n.Attrs["pid"] != "" {
		id = "process:" + host + ":" + n.Attrs["pid"] + "@" + n.Attrs["time"]
	}
	return ImpactResource{ID: id, Kind: ResProcess, Label: label, Host: host}
}

func rowKey(r ImpactRow) string { return r.Resource.ID + "\x00" + r.Effect + "\x00" + r.Cause.EventID }

// add merges a row into the ledger: one row per (resource, effect, call),
// references deduplicated, the stronger-supported class kept. An
// observed effect and a supported negative for the same key contradict
// each other: UNKNOWN.
func (x *impx) add(r ImpactRow) {
	k := rowKey(r)
	ex := x.rows[k]
	if ex == nil {
		cp := r
		cp.Limitations = append([]string{}, r.Limitations...)
		x.rows[k] = &cp
		x.byEvent[r.Cause.EventID] = append(x.byEvent[r.Cause.EventID], k)
		return
	}
	seen := map[string]bool{}
	for _, e := range ex.Evidence {
		seen[e.Role+refID(e.SourceRef)] = true
	}
	for _, e := range r.Evidence {
		if !seen[e.Role+refID(e.SourceRef)] {
			seen[e.Role+refID(e.SourceRef)] = true
			ex.Evidence = append(ex.Evidence, e)
		}
	}
	lim := append(ex.Limitations, r.Limitations...)
	pair := map[string]bool{ex.Class: true, r.Class: true}
	switch {
	case pair[schema.ImpactObservedEffect] && pair[schema.ImpactNoEffectSupported]:
		ex.Class, ex.ProofGrade, ex.NextEvidence = schema.ImpactUnknown, schema.ProofNone, nextEvidence[ex.Effect]
		ex.Rationale = "contradictory records: one shows the effect, another a refusal"
	case classRank[r.Class] > classRank[ex.Class]:
		lim = append(lim, ex.Rationale)
		ex.Class, ex.Rationale, ex.ProofGrade, ex.NextEvidence = r.Class, r.Rationale, r.ProofGrade, r.NextEvidence
	case r.Rationale != ex.Rationale:
		lim = append(lim, r.Rationale)
	}
	ex.Limitations = dedupe(lim)
}

func dedupe(s []string) []string {
	m := map[string]bool{}
	for _, v := range s {
		if v != "" {
			m[v] = true
		}
	}
	return sortedSet(m)
}

// credentialScope: a credential file the call touched exposes whatever the
// credential can reach. That reach is inferred, never observed.
func (x *impx) credentialScope(eventID string) {
	keys := append([]string(nil), x.byEvent[eventID]...)
	sort.Strings(keys) // merged rows must not depend on map order
	var add []ImpactRow
	for _, k := range keys {
		r := x.rows[k]
		if r.Cause.EventID != eventID || r.Resource.Kind != ResFile || r.Class == schema.ImpactUnknown {
			continue
		}
		if _, ok := detect.SensitivePath(r.Resource.Label); !ok {
			continue
		}
		c := *r
		c.Resource = ImpactResource{ID: "credential_scope:" + r.Resource.Host + ":" + r.Resource.Label, Kind: ResCredentialScope,
			Label: "what the credential in " + r.Resource.Label + " can reach", Host: r.Resource.Host}
		c.Effect, c.Class, c.ProofGrade = EffCredentialReach, schema.ImpactPossibleExposure, ""
		c.Rationale = "inferred: the call touched a credential location, so everything the credential authorizes is possibly exposed; no use of it is observed"
		c.Limitations = []string{"a credential reference is not its value; access to the file is not disclosure to a third party", "the credential's actual scope is not in the case"}
		c.NextEvidence = nextEvidence[EffCredentialReach]
		add = append(add, c)
	}
	for _, r := range add {
		x.add(r)
	}
}

// aliases lists file ids on one host whose paths may name the same file
// (case, cleaning, macOS /private). They are never merged: without a file
// identity (inode, file id) the ledger cannot tell.
func (x *impx) aliases() {
	groups := map[string]map[string]bool{}
	for _, r := range x.rows {
		if r.Resource.Kind != ResFile {
			continue
		}
		k := r.Resource.Host + "\x00" + aliasKey(r.Resource.Label)
		if groups[k] == nil {
			groups[k] = map[string]bool{}
		}
		groups[k][r.Resource.ID] = true
	}
	for _, r := range x.rows {
		if r.Resource.Kind != ResFile {
			continue
		}
		g := groups[r.Resource.Host+"\x00"+aliasKey(r.Resource.Label)]
		if len(g) < 2 {
			continue
		}
		var others []string
		for id := range g {
			if id != r.Resource.ID {
				others = append(others, id)
			}
		}
		sort.Strings(others)
		r.Resource.AliasCandidates = others
		r.Limitations = dedupe(append(r.Limitations, "the path may name the same file as "+strings.Join(others, ", ")+"; not merged: no file identity evidence"))
	}
}

func aliasKey(p string) string {
	p = path.Clean(strings.ReplaceAll(p, `\`, "/"))
	for _, pre := range []string{"/private/var/", "/private/tmp/", "/private/etc/"} {
		if strings.HasPrefix(p, pre) {
			p = strings.TrimPrefix(p, "/private")
		}
	}
	return strings.ToLower(p)
}

func summarize(s *ImpactSummary, rows []ImpactRow) {
	s.Rows = len(rows)
	resClasses := map[string]map[string]bool{}
	refs := map[string]bool{}
	for _, r := range rows {
		c := s.Classes[r.Class]
		c.Rows++
		s.Classes[r.Class] = c
		if resClasses[r.Resource.ID] == nil {
			resClasses[r.Resource.ID] = map[string]bool{}
		}
		resClasses[r.Resource.ID][r.Class] = true
		for _, e := range r.Evidence {
			refs[refID(e.SourceRef)] = true
		}
	}
	s.Resources, s.EvidenceRecords = len(resClasses), len(refs)
	for _, cs := range resClasses {
		for c := range cs {
			cc := s.Classes[c]
			cc.Resources++
			s.Classes[c] = cc
		}
		if len(cs) == 1 && cs[schema.ImpactUnknown] {
			s.UnknownResources++
		}
	}
	for _, c := range ImpactClasses {
		if _, ok := s.Classes[c]; !ok {
			s.Classes[c] = ClassCount{}
		}
	}
}

// CrossCaseLink is a strong resource join between two cases, read from the
// cross-case graph (`correlate-cases --graph`). Rows stay in their cases.
type CrossCaseLink struct {
	JoinKey    string              `json:"join_key"`
	JoinValue  string              `json:"join_value"`
	From       string              `json:"from"`
	To         string              `json:"to"`
	Confidence string              `json:"confidence"`
	Reason     string              `json:"confidence_reason"`
	Evidence   []crosscase.SideRef `json:"evidence"`
}

// resourceJoins are the cross-case join keys that name one resource.
var resourceJoins = map[string]bool{crosscase.JoinFileHash: true, crosscase.JoinPrincipalResource: true}

// CrossCaseLinks keeps the strong resource joins of g and counts the
// rest by join key: a shared file name, destination or principal alone
// never joins two cases' resources.
func CrossCaseLinks(g *crosscase.Graph) ([]CrossCaseLink, map[string]int) {
	links, not := []CrossCaseLink{}, map[string]int{}
	if g == nil {
		return links, not
	}
	for _, e := range g.Edges {
		if e.JoinKey == "" {
			continue
		}
		if !resourceJoins[e.JoinKey] || e.Confidence != crosscase.Strong || e.Unverified {
			not[e.JoinKey]++
			continue
		}
		links = append(links, CrossCaseLink{JoinKey: e.JoinKey, JoinValue: e.JoinValue, From: e.From, To: e.To, Confidence: e.Confidence, Reason: e.Reason, Evidence: e.Evidence})
	}
	sort.SliceStable(links, func(i, j int) bool {
		if links[i].From != links[j].From {
			return links[i].From < links[j].From
		}
		return links[i].To < links[j].To
	})
	return links, not
}
