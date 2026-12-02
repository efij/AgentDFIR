package correlate

import (
	"sort"
	"time"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// Attribution: how strongly a finding or a match ties activity to the
// agent, kept apart from detection confidence (Finding.Confidence), from
// severity and from the corroboration state.
//
//	low     context only: a pid join with no host and start-time scope,
//	        or the same program, destination, path or timing alone
//	medium  consistent but not unique: the OS event names the agent as
//	        parent, or the ancestry joins by exec_id or by pid on the same
//	        host started no later than the child; or the same command line
//	        within the window
//	high    strong identity plus corroboration with known scope: the same
//	        command line (exact or in a shell wrapper) on a process whose
//	        scoped ancestry reaches the agent
//
// Unknown authorization is not denied authorization: every attribution
// keeps the human, automation and malicious hypotheses open.

// Attribution levels.
const (
	AttrUnknown = "unknown"
	AttrLow     = "low"
	AttrMedium  = "medium"
	AttrHigh    = "high"
)

// authUnknown is the basis line every attribution carries.
const authUnknown = "authorization is not recorded: unknown, which is not the same as denied"

var attrRank = map[string]int{AttrUnknown: 0, AttrLow: 1, AttrMedium: 2, AttrHigh: 3}

func newAttribution(level string, basis ...string) *schema.Attribution {
	return &schema.Attribution{Level: level, Basis: append(append([]string(nil), basis...), authUnknown), Hypotheses: []string{"human", "automation", "malicious"}}
}

// procIndex resolves a parent reference to the process record that held
// it, scoped by host and start time (records must be sorted by time).
type procIndex struct {
	recs   []endpoint.Record
	byPID  map[int][]int
	byExec map[string]int
	names  map[string]bool
}

func newProcIndex(recs []endpoint.Record, names map[string]bool) *procIndex {
	x := &procIndex{recs: recs, byPID: map[int][]int{}, byExec: map[string]int{}, names: names}
	for i, r := range recs {
		if r.Kind != "process" {
			continue
		}
		if r.PID != 0 {
			x.byPID[r.PID] = append(x.byPID[r.PID], i)
		}
		if r.ExecID != "" {
			x.byExec[r.ExecID] = i
		}
	}
	return x
}

// recScope is the machine a record was recorded on: the host it names, or
// else the file it came from (one telemetry file is one collector on one
// machine). Empty when neither is known.
func recScope(r endpoint.Record) string {
	if h := hostKey(r.Host); h != "" {
		return "host:" + h
	}
	if r.Origin != "" {
		return "file:" + r.Origin
	}
	return ""
}

// sameMachine reports whether two records can share a pid namespace: same
// host when both name one, else same source file when both have one. A pid
// on another machine is another process.
func sameMachine(a, b endpoint.Record) bool {
	if ha, hb := hostKey(a.Host), hostKey(b.Host); ha != "" && hb != "" {
		return ha == hb
	}
	if a.Origin != "" && b.Origin != "" {
		return a.Origin == b.Origin
	}
	return true
}

// at returns the latest process record with pid in scope sc started no
// later than t (plus the host-rule clock slack), or -1. An empty scope
// never resolves: a pid without a machine is not an identity.
func (x *procIndex) at(pid int, sc string, t time.Time) int {
	if sc == "" {
		return -1
	}
	idx := x.byPID[pid] // in time order
	n := sort.Search(len(idx), func(k int) bool { return x.recs[idx[k]].Time.After(t.Add(hostPIDSlack)) })
	for k := n - 1; k >= 0 && n-k <= maxScopeScan; k-- {
		if recScope(x.recs[idx[k]]) == sc {
			return idx[k]
		}
	}
	return -1
}

// maxScopeScan bounds the look-back for a pid held on several machines.
const maxScopeScan = 256

// agentAncestry walks record i's parents with scoped joins only (exec_id,
// or pid on the same machine started no later than the child) and reports
// the basis on which an agent process was reached, or "".
func (x *procIndex) agentAncestry(i int) string {
	r := x.recs[i]
	if agentProcess(x.names, r.ParentExe, "") {
		return "the OS event names the agent binary as the parent image"
	}
	cur, viaExec := -1, false
	next := func(c endpoint.Record) {
		cur, viaExec = -1, false
		if c.ParentExecID != "" {
			if j, ok := x.byExec[c.ParentExecID]; ok {
				cur, viaExec = j, true
				return
			}
		}
		if c.PPID > 1 {
			cur = x.at(c.PPID, recScope(c), c.Time)
		}
	}
	if r.Kind != "process" && r.PID != 0 {
		cur = x.at(r.PID, recScope(r), r.Time) // a file or network record joins its own process first
		if cur == i {
			cur = -1
		}
	} else {
		next(r)
	}
	exec := true
	for hop := 0; hop < 32 && cur >= 0; hop++ {
		exec = exec && viaExec
		p := x.recs[cur]
		if agentProcess(x.names, p.Exe, p.Cmdline) {
			if exec {
				return "process ancestry joined by exec_id (survives pid reuse)"
			}
			return "process ancestry joined by pid on the same machine, each parent started no later than its child"
		}
		next(p)
	}
	return ""
}

// lineageAttribution is the attribution of a record the agent-lineage
// pass put in the agent's process tree.
func (x *procIndex) lineageAttribution(i int) (string, string) {
	if b := x.agentAncestry(i); b != "" {
		return AttrMedium, b
	}
	return AttrLow, "pid ancestry only, without a host and start-time scope: pid reuse is not excluded"
}

// matchAttribution rates the tie between a transcript tool call and the
// record that corroborated it. inTree is the record's scoped ancestry
// basis ("" when it does not reach the agent).
func matchAttribution(m Match, inTree string) *schema.Attribution {
	cmd := m.Record.Kind == "process" && m.Score >= 70 && m.Witness == "endpoint"
	switch {
	case cmd && m.Score >= 90 && inTree != "":
		return newAttribution(AttrHigh, "same command line ("+m.Basis+") within the window", inTree)
	case inTree != "":
		return newAttribution(AttrMedium, m.Basis+" within the window", inTree)
	case cmd:
		return newAttribution(AttrMedium, "same command line ("+m.Basis+") within the window; the process is not tied to the agent's process tree")
	case m.Witness == "cloud" && m.Confidence == "HIGH":
		return newAttribution(AttrMedium, "the cloud audit record names the same operation on the same resource within the window")
	}
	return newAttribution(AttrLow, m.Basis+" within the window: the same program, destination, path or timing alone is not unique")
}

// attrAcc keeps the weakest level across the records behind one finding.
type attrAcc struct {
	level string
	basis []string
}

func (a *attrAcc) add(level, basis string) {
	if a.level == "" || attrRank[level] < attrRank[a.level] {
		a.level = level
	}
	for _, b := range a.basis {
		if b == basis {
			return
		}
	}
	if len(a.basis) < 4 {
		a.basis = append(a.basis, basis)
	}
}

func (a *attrAcc) get() *schema.Attribution {
	if a.level == "" {
		return nil
	}
	return newAttribution(a.level, a.basis...)
}
