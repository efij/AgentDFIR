package analysis

import (
	"encoding/json"
	"path/filepath"

	"github.com/efij/AgentDFIR/v5/internal/correlate"
	"github.com/efij/AgentDFIR/v5/internal/endpoint"
	"github.com/efij/AgentDFIR/v5/internal/overlay"
	"github.com/efij/AgentDFIR/v5/internal/rulepack"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// externalStage runs the packs' fields rules over the endpoint records this
// analysis loaded (correlate.EvaluateExternal) and keeps the result in
// detections/external.json. With no records it carries the earlier result
// forward the way corroboration.json is, unless the overlay was rebuilt.
func externalStage(pkg string, recs []endpoint.Record, packs []rulepack.Pack, renormalized bool, o *Options, xo correlate.ExternalOptions) []schema.Finding {
	p := filepath.Join(pkg, "detections", "external.json")
	if len(recs) == 0 && len(o.EndpointLogs) == 0 {
		if renormalized {
			_ = overlay.Remove(p)
			return nil
		}
		var prev correlate.ExternalResult
		if data, err := overlay.ReadFile(p); err == nil && json.Unmarshal(data, &prev) == nil {
			o.logf("Transcript-free rules: reusing earlier results (%d finding(s))", len(prev.Findings))
			return prev.Findings
		}
		return nil
	}
	res := correlate.EvaluateExternal(recs, packs, xo)
	_ = overlay.WriteJSON(p, res)
	o.logf("Transcript-free rules: %d fields rule(s) over %d record(s): %d finding(s) (%d external alert(s)), %d duplicate match(es) suppressed, %d rule(s) not evaluated (no loaded source carries their logsource; see detections/external.json)",
		res.Rules, res.Records, len(res.Findings), res.ExternalAlerts, res.SuppressedTotal, len(res.Coverage))
	return res.Findings
}
