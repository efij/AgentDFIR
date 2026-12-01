package chain

import (
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// A threatdefence recon finding is a discovery step only when it cites the
// transcript tool call its record corroborated; on its own record reference
// it joins nothing.
func TestReconToImpactAcceptsLinkedTDRecon(t *testing.T) {
	steps := []step5{
		{withCmd(e5("c1", "S", "main", "tool_call", "Bash"), "strix --target /srv/shop"), nil},
		{withCmd(e5("c2", "S", "main", "tool_call", "Bash"), "rm -rf /srv/shop"), []string{"DESTRUCTIVE_COMMAND"}},
	}
	events, findings := build(steps)
	if got := count("CHAIN_AGENT_RECON_TO_IMPACT", events, findings); got != 0 {
		t.Fatalf("matched with no discovery evidence: %d", got)
	}
	td := schema.Finding{RuleID: "TD_PROC_CREATION_STRIX_CLI_OR_SANDBOX", SourceKind: "native", EvidenceRefs: []string{"0123abcd:7"}}
	if got := count("CHAIN_AGENT_RECON_TO_IMPACT", events, append(findings, td)); got != 0 {
		t.Fatalf("an unlinked record finding joined the transcript: %d", got)
	}
	td.EvidenceRefs = append(td.EvidenceRefs, evidenceRef(events[0]))
	if got := count("CHAIN_AGENT_RECON_TO_IMPACT", events, append(findings, td)); got != 1 {
		t.Fatalf("linked recon finding did not act as discovery: %d", got)
	}
}

// Every listed rule exists in the embedded threatdefence pack, is tagged
// active scanning or victim network discovery, and reads a record kind that
// can corroborate a tool call.
func TestTDReconRulesExist(t *testing.T) {
	packs, _, err := rulepack.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]rulepack.Rule{}
	for _, p := range packs {
		for _, r := range p.Rules {
			byID[r.ID] = r
		}
	}
	for _, id := range tdReconRules {
		r, ok := byID[id]
		if !ok {
			t.Errorf("%s not in the embedded packs", id)
			continue
		}
		tech := strings.SplitN(r.MitreATTACK, ".", 2)[0]
		ls := r.Match.Logsource
		if (tech != "T1595" && tech != "T1590") || ls == nil || (ls.Category != "process_creation" && ls.Category != "proxy" && ls.Category != "dns_query") {
			t.Errorf("%s: %s %+v", id, r.MitreATTACK, ls)
		}
	}
}
