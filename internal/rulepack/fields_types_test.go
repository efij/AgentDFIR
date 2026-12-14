package rulepack

import (
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/endpoint"
)

const fieldsRule = `{"pack":"t","version":"1","rules":[{"id":"TD_X","title":"x","severity":"HIGH",
"confidence":"medium","false_positive_notes":"n","match":{"type":"fields",
"logsource":{"product":"windows","category":"process_creation"},
"selections":{"selection":[[{"field":"Image","mods":["endswith"],"values":["\\curl.exe"]}]]},
"condition":"selection"%s}}]}`

func TestFieldsRuleValidates(t *testing.T) {
	p, err := parsePack([]byte(strings.Replace(fieldsRule, "%s", "", 1)), false)
	if err != nil {
		t.Fatalf("fields rule without contains/regex must validate: %v", err)
	}
	m := p.Rules[0].Match
	if m.Logsource == nil || m.Logsource.Category != "process_creation" || m.Selections["selection"][0][0].Mods[0] != "endswith" {
		t.Fatalf("fields match did not decode: %+v", m)
	}
	if ok, sel := p.Rules[0].MatchRecord(endpoint.Record{}); ok || sel != nil {
		t.Fatalf("a record with no source or fields must not match")
	}
}

func TestFieldsRuleNeedsSelectionsAndCondition(t *testing.T) {
	for name, pack := range map[string]string{
		"no condition":  strings.Replace(strings.Replace(fieldsRule, `"condition":"selection"`, `"condition":""`, 1), "%s", "", 1),
		"no selections": strings.Replace(strings.Replace(fieldsRule, `"selections":{"selection":[[{"field":"Image","mods":["endswith"],"values":["\\curl.exe"]}]]},`, ``, 1), "%s", "", 1),
	} {
		if _, err := parsePack([]byte(pack), false); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
}

func TestNonFieldsRuleStillNeedsContainsOrRegex(t *testing.T) {
	pack := `{"pack":"t","version":"1","rules":[{"id":"X","title":"x","severity":"HIGH","false_positive_notes":"n","match":{"type":"command"}}]}`
	if _, err := parsePack([]byte(pack), false); err == nil {
		t.Fatal("command rule with no contains/regex must still fail")
	}
}
