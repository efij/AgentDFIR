package correlate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/netdest"
	"github.com/efij/AgentDFIR/v5/internal/products"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Endpoint correlation: the transcript is witness #1, OS telemetry is
// witness #2. Each agent tool call is matched against process, file and
// network records inside a time window; matches raise OBSERVED →
// CORROBORATED, misses inside the telemetry's coverage lower it to
// CONTRADICTED, and agent-lineage activity with no transcript counterpart
// becomes an UNLOGGED_* finding. Outside coverage nothing changes: absence
// of evidence is UNKNOWN, never a contradiction.

// EndpointOptions tunes the pass.
type EndpointOptions struct {
	Window        time.Duration // match window around a tool call (default 3s)
	KnownDests    []string      // extra allowlisted network destinations
	AgentBinaries []string      // extra agent process names for lineage
	// Health holds the collection-health report Load computed for each
	// source file (LoadResult.Health). Sources without one get a report
	// derived from their records' own sequence fields.
	Health []*endpoint.SourceHealth
	// Sealed reports whether a record reference cites bytes sealed in the
	// case. Nil (sealing unknown) leaves matches without a proof grade.
	Sealed func(ref string) bool
}

// EndpointResult summarizes the pass.
type EndpointResult struct {
	Records        int       `json:"records"`
	CoverageStart  time.Time `json:"coverage_start"`
	CoverageEnd    time.Time `json:"coverage_end"`
	ToolCalls      int       `json:"tool_calls_checked"`
	Corroborated   int       `json:"corroborated"`
	Contradicted   int       `json:"contradicted"`
	OutsideCover   int       `json:"outside_coverage"`
	AgentProcesses int       `json:"agent_lineage_processes"`
	Unlogged       int       `json:"unlogged_agent_records"`

	ScriptCorroborated int `json:"script_corroborated,omitempty"` // by PowerShell script-block records
	ImagePartial       int `json:"image_partial,omitempty"`       // program name only (4688 without command line)

	CloudRecords      int `json:"cloud_records,omitempty"`
	CloudCommands     int `json:"cloud_commands_checked,omitempty"`
	CloudCorroborated int `json:"cloud_corroborated,omitempty"`
	CloudRefused      int `json:"cloud_refused,omitempty"` // matched, and the cloud denied it
	// DuplicateRecords counts records dropped as copies of a record
	// already present (same lineage key): one observation, one witness.
	DuplicateRecords int `json:"duplicate_records,omitempty"`
	CloudBursts      int `json:"cloud_destructive_bursts,omitempty"`

	CloudPartial int `json:"cloud_partial,omitempty"` // k8s/git/storage: operation matched, no resource to compare

	// Partial-coverage witnesses: DNS, proxy, auth.log and journal records.
	WitnessRecords      int `json:"witness_records,omitempty"`
	WitnessCorroborated int `json:"witness_corroborated,omitempty"` // proxy host(+path), sudo/journal command line
	WitnessPartial      int `json:"witness_partial,omitempty"`      // DNS lookup or ssh login only

	// Windows event log context records (registry, scheduled-task, wmi,
	// process-exit, Security-log auth): present and counted per kind, read
	// by the Windows persistence and credential rules, never correlated.
	ContextRecords int            `json:"context_records,omitempty"`
	ContextKinds   map[string]int `json:"context_kinds,omitempty"`
	ContextOmitted int            `json:"context_findings_omitted,omitempty"` // Windows rule findings past the per-rule bound

	// The time range the imported cloud audit records span (RFC 3339).
	CloudCoverageStart string `json:"cloud_coverage_start,omitempty"`
	CloudCoverageEnd   string `json:"cloud_coverage_end,omitempty"`

	// Matches are the pairings behind the corroborated counts (see Match),
	// at most MaxMatches; MatchesOmitted counts the ones past the bound.
	Matches        []Match `json:"matches,omitempty"`
	MatchesOmitted int     `json:"matches_omitted,omitempty"`

	// Per-kind, per-host coverage and the collection health behind it
	// (coverage.go). CoverageStart/End stay the union for compatibility.
	KindCoverage     []KindCoverage          `json:"kind_coverage,omitempty"`
	Health           []endpoint.SourceHealth `json:"collection_health,omitempty"`
	OutsideReasons   map[string]int          `json:"outside_coverage_reasons,omitempty"`
	Decisions        []CoverageDecision      `json:"coverage_decisions,omitempty"`
	DecisionsOmitted int                     `json:"coverage_decisions_omitted,omitempty"`
	// WindowMS is the match window the pass used.
	WindowMS int64 `json:"window_ms,omitempty"`
}

// Endpoint correlates events in place and returns findings.
func Endpoint(events []schema.Event, records []endpoint.Record, opts EndpointOptions) (*EndpointResult, []schema.Finding) {
	if opts.Window <= 0 {
		opts.Window = 3 * time.Second
	}
	res := &EndpointResult{Records: len(records), WindowMS: opts.Window.Milliseconds()}
	records, res.DuplicateRecords = dedupeLineage(records)
	// Cloud audit records are a different witness with its own window and
	// its own rules: they never contradict a command (the export may cover
	// another account), and they must not widen the host telemetry's
	// coverage or every tool call outside it would look unexplained.
	// DNS, proxy and auth-log records ("sightings") and the cloud-like
	// audit sources (Kubernetes, Git hosting, object storage) follow the
	// same rule: they can only ever corroborate.
	// PowerShell script-block records (native .evtx) are the same kind of
	// witness one step removed: they can corroborate a command but are not
	// exhaustive process telemetry, so they never contradict and never
	// widen coverage. Security 4688 records without a command line
	// ("process-image") are weaker still: they name only the program, so
	// they can at most partly corroborate. Service-install and log-cleared
	// records are notices for the operator, not correlation input.
	// Windows context records (registry, scheduled tasks, WMI, process
	// exits, Security-log logons) are not execution evidence either: they
	// feed only the Windows persistence and credential rules.
	var host, cloud, witnessCloud, sightings, script, image, ctx, hostState []endpoint.Record
	for _, r := range records {
		switch {
		case r.Source == "tcc-db": // collected TCC.db rows: host state, not telemetry
			hostState = append(hostState, r)
		case endpoint.IsWitnessCloud(r):
			witnessCloud = append(witnessCloud, r)
		case r.Kind == "cloud":
			cloud = append(cloud, r)
		case endpoint.IsSighting(r):
			sightings = append(sightings, r)
		case r.Kind == "script":
			script = append(script, r)
		case r.Kind == endpoint.KindProcessImage:
			image = append(image, r)
		case r.Kind == "service", r.Kind == "log-clear":
		case endpoint.IsContext(r):
			ctx = append(ctx, r)
		default:
			host = append(host, r)
		}
	}
	healthBy, healthList := sourceHealth(records, opts.Health)
	res.Health = healthList
	// Sightings and context records are listed per kind too, as not
	// counting towards coverage (a context bound shows there as PARTIAL).
	listed := make([]endpoint.Record, 0, len(sightings)+len(ctx))
	listed = append(append(listed, sightings...), ctx...)
	cov := buildCoverage(records, host, listed, healthBy)
	res.KindCoverage = cov.Entries()
	findings := endpointHost(events, host, opts, res)
	findings = append(findings, windowsPass(events, host, ctx, opts, res)...)
	findings = append(findings, cloudPass(events, cloud, res)...)
	findings = append(findings, witnessCloudPass(events, witnessCloud, res)...)
	findings = append(findings, linuxAgentRules(records, opts)...)
	sightingPass(events, sightings, opts, res)
	scriptPass(events, script, opts, res)
	imagePass(events, image, opts, res)
	findings = append(findings, HostState(events, hostState)...)
	gradeMatches(res, opts.Sealed)
	return res, findings
}

// gradeMatches gives every match an attribution (the endpoint pass sets
// its own, from process ancestry) and, when sealing is known, a proof
// grade: a sealed independent record corroborates; a record read from an
// --endpoint path outside the case is external_unverified.
func gradeMatches(res *EndpointResult, sealed func(string) bool) {
	for i := range res.Matches {
		m := &res.Matches[i]
		if m.Attribution == nil {
			m.Attribution = matchAttribution(*m, "")
		}
		if sealed == nil {
			continue
		}
		m.ProofGrade = schema.ProofExternalUnverified
		if sealed(m.Record.Ref) {
			m.ProofGrade = schema.ProofCorroborated
		}
	}
}

// endpointHost correlates process, file and network telemetry.
func endpointHost(events []schema.Event, records []endpoint.Record, opts EndpointOptions, res *EndpointResult) []schema.Finding {
	if len(records) == 0 {
		return nil
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].Time.Before(records[j].Time) })
	res.CoverageStart, res.CoverageEnd = records[0].Time, records[len(records)-1].Time

	agentNames := agentBinaryNames(opts.AgentBinaries)
	lineage := buildLineage(records, agentNames)
	matchedRec := make([]bool, len(records))
	pids := newPIDIndex(records)
	procs := newProcIndex(records, agentNames)

	// Pass 1: tool calls → endpoint records.
	var findings []schema.Finding
	for i := range events {
		ev := &events[i]
		if ev.EventType != schema.EventToolCall || (ev.Command == "" && ev.File == "" && ev.NetworkDest == "") {
			continue
		}
		t, ok := parseEventTime(ev.Timestamp)
		if !ok {
			continue
		}
		res.ToolCalls++
		needs := "process"
		switch {
		case ev.Command != "":
		case ev.NetworkDest != "":
			needs = "network"
		default:
			needs = "file"
		}
		assess := AssessCoverage(res.KindCoverage, ev.Host, needs, t, opts.Window)
		if t.Before(res.CoverageStart.Add(-opts.Window)) || t.After(res.CoverageEnd.Add(opts.Window)) {
			res.OutsideCover++
			res.outside(CoverOutside)
			res.decide(ev, needs, Assessment{Coverage: CoverOutside, Reason: "outside the time range of all endpoint telemetry"})
			continue
		}
		lo, hi := t.Add(-opts.Window), t.Add(opts.Window)
		best, bestScore := -1, 0
		for j := lowerBound(records, lo); j < len(records) && !records[j].Time.After(hi); j++ {
			if matchedRec[j] {
				continue
			}
			if s := score(ev, records[j]); s > bestScore {
				best, bestScore = j, s
			}
		}
		if best >= 0 {
			matchedRec[best] = true
			r := records[best]
			if ev.Corroboration == schema.StateObserved || ev.Corroboration == schema.StateReported || ev.Corroboration == schema.StateUnknown {
				ev.Corroboration = schema.StateCorroborated
			}
			ev.Summary = appendNote(ev.Summary, fmt.Sprintf("corroborated by %s %s (%s)", r.Source, r.Kind, r.Ref))
			setExecEnv(ev, r)
			n := len(res.Matches)
			addMatch(res, "endpoint", ev, r, bestScore, opts.Window, pids.relatedOf(records, best))
			if len(res.Matches) > n {
				res.Matches[n].Attribution = matchAttribution(res.Matches[n], procs.agentAncestry(best))
			}
			res.Corroborated++
			res.decide(ev, needs, assess)
			continue
		}
		res.decide(ev, needs, assess)
		if ev.Command == "" {
			continue // file/network-only calls without a match stay OBSERVED (telemetry may not record every file or connection)
		}
		// Only process telemetry that covers this host at this time, with
		// no sign of missed events, can disprove a command.
		switch assess.Coverage {
		case CoverHealthy, CoverUnverified:
		case CoverPartial:
			res.OutsideCover++
			res.outside(assess.Coverage)
			ev.Summary = appendNote(ev.Summary, "not checked for absence: "+assess.Reason)
			continue
		default:
			res.OutsideCover++
			res.outside(assess.Coverage)
			continue
		}
		ev.Corroboration = schema.StateContradicted
		ev.Summary = appendNote(ev.Summary, "no matching process in endpoint telemetry within ±"+opts.Window.String())
		res.Contradicted++
		// The legacy state stays CONTRADICTED; the proof grade says what the
		// absence is worth. Sequence numbers establish the capture interval,
		// but no supported source records its filter configuration (which
		// users, paths or programs it audits), so no absence is verified.
		completeness := schema.CompletenessUnverified
		if assess.Coverage == CoverHealthy {
			completeness = schema.CompletenessSequenced
		}
		findings = append(findings, schema.Finding{
			ProofGrade: schema.ProofUnverifiedNegative, SourceCompleteness: completeness, ExecutionState: schema.ExecNotObserved,
			RuleID: "ENDPOINT_CONTRADICTED_COMMAND", Severity: "HIGH", Title: "Transcript Command Not Seen by the Operating System",
			Description: fmt.Sprintf("Transcript records tool %s running %q at %s, but endpoint telemetry covering that time shows no matching process. Either the command never executed (model narrative recorded as a tool call, or a sandbox/dry-run), the telemetry missed it, or the transcript was altered. Limitation: %s; the telemetry's filter configuration is not established, so this absence is graded unverified_negative, not a verified negative.", ev.Tool, trim(ev.Command, 160), ev.Timestamp, assess.Reason),
			SessionID:   ev.SessionID, AgentID: ev.AgentID,
			EvidenceRefs: []string{fmt.Sprintf("%s:%d (artifact %s, offset %d)", ev.SourcePath, ev.SourceLine, shortID(ev.SourceArtifact), ev.SourceOffset)},
			Status:       schema.StateContradicted, Endpoint: schema.StateContradicted, MitreATTACK: "T1070",
			FalsePositive: "Clock skew beyond the window, execve auditing not enabled for that user, or built-in tool implementations that do not fork a process (e.g. an in-process file read).",
		})
	}

	// Pass 2: agent-lineage endpoint records with no transcript counterpart.
	type group struct {
		count int
		first endpoint.Record
		refs  []string
		lines []string
		attr  attrAcc
	}
	unloggedProc := map[string]*group{}
	var unloggedNet []endpoint.Record
	var netAttr []*schema.Attribution
	for j, r := range records {
		if !lineage[j] {
			continue
		}
		res.AgentProcesses++
		if matchedRec[j] {
			continue
		}
		switch r.Kind {
		case "process":
			if agentNames[exeName(r.Exe)] || isNoise(r) {
				continue // the agent itself / its runtime helpers
			}
			res.Unlogged++
			key := strings.ToLower(baseName(r.Exe))
			if key == "" {
				key = firstToken(r.Cmdline)
			}
			g := unloggedProc[key]
			if g == nil {
				g = &group{first: r}
				unloggedProc[key] = g
			}
			g.count++
			g.attr.add(procs.lineageAttribution(j))
			if len(g.lines) < 3 {
				g.lines = append(g.lines, trim(r.Cmdline, 120))
				g.refs = append(g.refs, r.Ref)
			}
		case "network":
			dest := r.DestHost
			if dest == "" {
				dest = r.DestIP
			}
			if dest == "" || netdest.IsAllowed(dest, opts.KnownDests) || isLoopback(dest) {
				continue
			}
			res.Unlogged++
			unloggedNet = append(unloggedNet, r)
			netAttr = append(netAttr, newAttribution(procs.lineageAttribution(j)))
		}
	}
	keys := make([]string, 0, len(unloggedProc))
	for k := range unloggedProc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		g := unloggedProc[k]
		findings = append(findings, schema.Finding{
			RuleID: "UNLOGGED_AGENT_ACTIVITY", Severity: "MEDIUM", Title: "Process Spawned by the Agent Has No Transcript Entry",
			Description:  fmt.Sprintf("Endpoint telemetry shows %d execution(s) of %q under the agent's process tree with no matching tool call in the transcripts (first at %s). Either the transcript is incomplete/edited, a tool ran a subprocess without logging it, or the session was not collected.", g.count, k, g.first.Time.Format(time.RFC3339)),
			Related:      g.lines,
			EvidenceRefs: g.refs,
			Attribution:  g.attr.get(), ExecutionState: schema.ExecObserved,
			Status: schema.StateObserved, Endpoint: schema.StateObserved, MitreATTACK: "T1070",
			FalsePositive: "Agents spawn helper processes (linters, git, language servers) that are not individual tool calls; judge by the program and its arguments.",
		})
	}
	for k, r := range unloggedNet {
		dest := r.DestHost
		if dest == "" {
			dest = r.DestIP
		}
		findings = append(findings, schema.Finding{
			RuleID: "UNLOGGED_AGENT_NETWORK", Severity: "HIGH", Title: "Agent Process Connected to a Destination Not in the Transcript",
			Description:  fmt.Sprintf("Endpoint telemetry shows %s (pid %d, under the agent's process tree) connecting to %s:%d at %s; no tool call in the transcripts references that destination. Model-provider and package-registry endpoints are allowlisted, so this is an unexplained outbound connection.", baseName(r.Exe), r.PID, dest, r.DestPort, r.Time.Format(time.RFC3339)),
			EvidenceRefs: []string{r.Ref}, Attribution: netAttr[k], ExecutionState: schema.ExecObserved,
			Status: schema.StateObserved, Endpoint: schema.StateObserved, MitreATTACK: "T1071",
			FalsePositive: "Telemetry/update checks by the agent runtime, or MCP servers reaching their own APIs; add known hosts with --known-destinations.",
		})
	}
	findings = append(findings, macOSRules(events, records, lineage)...)
	return findings
}

// outside counts a tool call left unchecked, by reason.
func (res *EndpointResult) outside(reason string) {
	if res.OutsideReasons == nil {
		res.OutsideReasons = map[string]int{}
	}
	res.OutsideReasons[reason]++
}

// decide records the coverage decision for one checked tool call.
func (res *EndpointResult) decide(ev *schema.Event, needs string, a Assessment) {
	if len(res.Decisions) >= maxDecisions {
		res.DecisionsOmitted++
		return
	}
	res.Decisions = append(res.Decisions, CoverageDecision{EventID: ev.EventID, Needs: needs, Host: ev.Host, Coverage: a.Coverage, Reason: a.Reason, Sources: a.Sources})
}

// score rates how well an endpoint record explains a tool call: 0 = no.
func score(ev *schema.Event, r endpoint.Record) int {
	switch r.Kind {
	case "process":
		if ev.Command == "" {
			return 0
		}
		a, b := normalizeCmd(ev.Command), normalizeCmd(r.Cmdline)
		if a == "" || b == "" {
			return 0
		}
		switch {
		case a == b:
			return 100
		case strings.Contains(b, a): // shell wrapper: /bin/zsh -c '<cmd>'
			return 90
		case strings.Contains(a, b) && len(b) > 8: // truncated telemetry
			return 70
		}
		at, bt := strings.Fields(a), strings.Fields(b)
		if len(at) == 0 || len(bt) == 0 {
			return 0
		}
		if exeName(at[0]) == exeName(bt[0]) && tokenOverlap(at, bt) >= 0.6 {
			return 60
		}
		// Compound commands (a && b; a | b): the OS sees each program separately.
		for _, seg := range splitCompound(a) {
			st := strings.Fields(seg)
			if len(st) > 0 && exeName(st[0]) == exeName(bt[0]) && tokenOverlap(st, bt) >= 0.6 {
				return 60
			}
		}
		return 0
	case "file":
		if ev.File == "" || r.FilePath == "" {
			return 0
		}
		fa, fb := strings.ToLower(strings.ReplaceAll(ev.File, "\\", "/")), strings.ToLower(strings.ReplaceAll(r.FilePath, "\\", "/"))
		if fa == fb || strings.HasSuffix(fb, "/"+strings.TrimPrefix(fa, "/")) || strings.HasSuffix(fa, "/"+strings.TrimPrefix(fb, "/")) {
			return 80
		}
		return 0
	case "network":
		if ev.NetworkDest == "" {
			return 0
		}
		want := strings.ToLower(netdest.Host(ev.NetworkDest))
		if want == strings.ToLower(r.DestIP) || (r.DestHost != "" && (want == strings.ToLower(r.DestHost) || strings.HasSuffix(strings.ToLower(r.DestHost), "."+want))) {
			return 80
		}
		return 0
	}
	return 0
}

func tokenOverlap(a, b []string) float64 {
	set := map[string]bool{}
	for _, t := range b {
		set[t] = true
	}
	hit := 0
	for _, t := range a {
		if set[t] {
			hit++
		}
	}
	return float64(hit) / float64(len(a))
}

func splitCompound(cmd string) []string {
	var out []string
	cur := ""
	for _, part := range strings.Fields(cmd) {
		switch part {
		case "&&", "||", ";", "|":
			if cur != "" {
				out = append(out, strings.TrimSpace(cur))
			}
			cur = ""
		default:
			cur += " " + part
		}
	}
	if cur != "" {
		out = append(out, strings.TrimSpace(cur))
	}
	return out
}

// buildLineage marks records whose process (or any ancestor visible in the
// telemetry) is an agent binary.
func buildLineage(records []endpoint.Record, agentNames map[string]bool) []bool {
	// pid → process record indexes (pids recycle; last exec on the same
	// machine wins within the log).
	byPID := map[int][]int{}
	for i, r := range records {
		if r.Kind == "process" && r.PID != 0 {
			byPID[r.PID] = append(byPID[r.PID], i)
		}
	}
	parentOf := func(pid int, child endpoint.Record) (int, bool) {
		idx := byPID[pid]
		for k := len(idx) - 1; k >= 0 && len(idx)-k <= maxScopeScan; k-- {
			if sameMachine(records[idx[k]], child) {
				return idx[k], true
			}
		}
		return 0, false
	}
	isAgentExe := func(exe, cmd string) bool { return agentProcess(agentNames, exe, cmd) }
	out := make([]bool, len(records))
	for i, r := range records {
		if isAgentExe(r.ParentExe, "") {
			out[i] = true
			continue
		}
		// Walk the pid tree (bounded).
		pid, child := r.PPID, r
		for hop := 0; hop < 16 && pid > 1; hop++ {
			idx, ok := parentOf(pid, child)
			if !ok {
				break
			}
			p := records[idx]
			if isAgentExe(p.Exe, p.Cmdline) {
				out[i] = true
				break
			}
			pid, child = p.PPID, p
		}
		if !out[i] && r.Kind != "process" && isAgentExe(r.Exe, r.Cmdline) {
			// network/file activity performed by the agent process itself
			out[i] = true
		}
	}
	return out
}

// agentProcess reports whether a process image or command line is an
// agent binary (or a runtime running an agent CLI).
func agentProcess(agentNames map[string]bool, exe, cmd string) bool {
	if agentNames[exeName(exe)] {
		return true
	}
	if ft := firstToken(cmd); ft != "" && agentNames[exeName(ft)] {
		return true
	}
	// node/python running an agent CLI: `node …/claude/cli.js`
	low := strings.ToLower(cmd)
	for name := range agentNames {
		if strings.Contains(low, "/"+name+"/") || strings.Contains(low, "\\"+name+"\\") || strings.Contains(low, "/"+name+".js") || strings.Contains(low, "@anthropic-ai/claude-code") || strings.Contains(low, "@openai/codex") {
			return true
		}
	}
	return false
}

func agentBinaryNames(extra []string) map[string]bool {
	names := map[string]bool{"claude": true, "cursor": true, "cursor-agent": true, "codex": true, "gemini": true, "copilot": true,
		"aider": true, "opencode": true, "openclaw": true, "code helper (plugin)": true, "code helper": true, "windsurf": true, "warp": true}
	if prods, err := products.All(); err == nil {
		for _, p := range prods {
			for _, b := range p.Binaries {
				names[strings.ToLower(b)] = true
			}
		}
	}
	for _, e := range extra {
		names[strings.ToLower(e)] = true
	}
	return names
}

// isNoise: runtime helpers every agent spawns that are never tool calls.
func isNoise(r endpoint.Record) bool {
	switch strings.ToLower(baseName(r.Exe)) {
	case "node", "uname", "sw_vers", "getconf", "id", "whoami", "hostname", "tty", "stty", "locale", "which", "env", "printenv":
		return strings.Count(r.Cmdline, " ") <= 1
	}
	return false
}

func hasKind(records []endpoint.Record, kind string) bool {
	for _, r := range records {
		if r.Kind == kind {
			return true
		}
	}
	return false
}

func lowerBound(records []endpoint.Record, t time.Time) int {
	return sort.Search(len(records), func(i int) bool { return !records[i].Time.Before(t) })
}

func isLoopback(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || strings.HasPrefix(h, "127.") || h == "::1" || h == "0.0.0.0"
}

func parseEventTime(s string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// exeName: lower-cased basename without a Windows .exe suffix.
func exeName(p string) string {
	return strings.TrimSuffix(strings.ToLower(baseName(p)), ".exe")
}

func firstToken(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

func trim(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// dedupeLineage drops a record whose source line (endpoint.Record.Lineage)
// a record from another file already carries: the same event sealed twice, or
// exported by two tools, is one observation and may corroborate one tool
// call, not two. External alerts are kept; they never corroborate
// (sightingPass matches only process and network records) and are
// imported as leads by ExternalAlerts.
func dedupeLineage(records []endpoint.Record) ([]endpoint.Record, int) {
	first := map[string]string{} // lineage → origin that holds it
	out := records[:0:0]
	for _, r := range records {
		if r.Lineage != "" && !endpoint.IsExternalAlert(r) {
			// Several records parsed from one line (sudo: auth + process)
			// share its key; only another file's copy is dropped.
			if o, ok := first[r.Lineage]; ok && o != r.Origin {
				continue
			} else if !ok {
				first[r.Lineage] = r.Origin
			}
		}
		out = append(out, r)
	}
	return out, len(records) - len(out)
}
