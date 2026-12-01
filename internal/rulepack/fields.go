package rulepack

import "github.com/efij/AgentDFIR/v5/internal/endpoint"

// MatchRecord evaluates a "fields" rule against one endpoint record and
// returns whether it matched and the names of the selections that did.
// Apply never calls it: callers that hold endpoint records do. Until the
// evaluator lands in this file it matches nothing.
func (r Rule) MatchRecord(rec endpoint.Record) (bool, []string) {
	return false, nil
}
