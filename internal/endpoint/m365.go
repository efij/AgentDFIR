package endpoint

import "strings"

// Microsoft 365 unified audit log records as the Office 365 Management
// Activity API returns them (JSON lines or a JSON array): who did what
// (Operation, UserId) to which object (ObjectId) from where (ClientIP),
// in which service (Workload). CreationTime is UTC without a zone. The
// records are kind cloud, Provider "m365", and corroborate only
// (IsWitnessCloud); rules route them as product m365, service audit.

// FormatM365 names the Microsoft 365 audit adapter.
const FormatM365 Format = "m365-ual"

func loadM365(path string) (*LoadResult, error) {
	res := &LoadResult{}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		op := leaf(doc, "Operation")
		if op == "" || leaf(doc, "Workload") == "" {
			res.problem(ref + ": not a Microsoft 365 audit record")
			return
		}
		t, ok := parseTime(leaf(doc, "CreationTime"))
		if !ok {
			res.problem(ref + ": no recognizable timestamp")
			return
		}
		r := Record{Time: t, Kind: "cloud", Provider: "m365", Source: "m365", Ref: ref, Operation: op,
			User: leaf(doc, "UserId"), Resource: leaf(doc, "ObjectId"), SourceIP: leaf(doc, "ClientIP")}
		if st := leaf(doc, "ResultStatus"); strings.EqualFold(st, "Failed") {
			r.Failed = st
		}
		rawJSON(&r, "", doc)
		res.Records = append(res.Records, r)
	})
	return res, err
}
