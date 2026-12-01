package endpoint

import (
	"fmt"
	"strconv"
	"time"
)

// OTLP/JSON trace exports: an ExportTraceServiceRequest per document or
// per line (the OpenTelemetry Collector file exporter writes one per
// line), resourceSpans[] → scopeSpans[] (or the older
// instrumentationLibrarySpans[]) → spans[]. Each span is one KindSpan
// record. Raw keeps traceId, spanId, parentSpanId, name, kind,
// startTimeUnixNano, endTimeUnixNano, status.*, scope.name/version, the
// span attributes under their own keys and the resource attributes as
// resource.<key>. Two derived keys scope span joins: issuer (resource
// service.name) and tenant (the first of resource tenant.id,
// cloud.account.id, service.namespace). Span events and links are not
// read. MCP and A2A gateway audit records stay on the mcpaudit reader.

func loadOTLP(path string) (*LoadResult, error) {
	res := &LoadResult{}
	err := forEachJSONDoc(path, res, nil, func(doc map[string]any, ref string) {
		rss, ok := doc["resourceSpans"].([]any)
		if !ok {
			res.problem(ref + ": not an OTLP trace export (no resourceSpans)")
			return
		}
		n := 0
		for _, rsv := range rss {
			rs := asMap(rsv)
			resAttrs := asList(dig(rs, "resource.attributes"))
			resource := otlpAttrMap(resAttrs)
			scopes := asList(rs["scopeSpans"])
			if scopes == nil {
				scopes = asList(rs["instrumentationLibrarySpans"])
			}
			for _, ssv := range scopes {
				ss := asMap(ssv)
				scope := asMap(firstAny(ss["scope"], ss["instrumentationLibrary"]))
				for _, spv := range asList(ss["spans"]) {
					n++
					sp := asMap(spv)
					at := fmt.Sprintf("%s span %d", ref, n)
					start := leaf(sp, "startTimeUnixNano")
					t, ok := unixNano(start)
					if !ok {
						res.problem(at + ": no startTimeUnixNano")
						continue
					}
					if leaf(sp, "traceId") == "" || leaf(sp, "spanId") == "" {
						res.problem(at + ": span without traceId or spanId")
						continue
					}
					r := Record{Time: t, Kind: KindSpan, Source: "otlp", Ref: at, Operation: leaf(sp, "name"), Host: resource["host.name"]}
					alias(&r, "issuer", resource["service.name"])
					alias(&r, "tenant", firstNonEmpty(resource["tenant.id"], resource["cloud.account.id"], resource["service.namespace"]))
					for _, k := range []string{"traceId", "spanId", "parentSpanId", "name", "kind", "startTimeUnixNano", "endTimeUnixNano", "status.code", "status.message"} {
						alias(&r, k, leaf(sp, k))
					}
					alias(&r, "scope.name", leaf(scope, "name"))
					alias(&r, "scope.version", leaf(scope, "version"))
					spanAttrs := asList(sp["attributes"])
					otlpAttrs(&r, "", spanAttrs, 0)
					otlpAttrs(&r, "resource.", resAttrs, 0)
					r.User = firstNonEmpty(otlpAttrMap(spanAttrs)["enduser.id"], resource["enduser.id"])
					res.Records = append(res.Records, r)
				}
			}
		}
	})
	return res, err
}

// unixNano reads an OTLP fixed64 time (a decimal string, or a number).
func unixNano(s string) (time.Time, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil || v <= 0 {
		return time.Time{}, false
	}
	return time.Unix(0, v).UTC(), true
}

// otlpAttrs puts OTLP KeyValue attributes into Raw: arrayValue as several
// values, kvlistValue as key.subkey, each scalar as text.
func otlpAttrs(r *Record, prefix string, kvs []any, depth int) {
	for _, kv := range kvs {
		m := asMap(kv)
		otlpValue(r, prefix+leaf(m, "key"), asMap(m["value"]), depth)
	}
}

func otlpValue(r *Record, key string, v map[string]any, depth int) {
	if depth > maxRawDepth {
		r.RawTruncated++
		return
	}
	switch {
	case v["arrayValue"] != nil:
		for _, e := range asList(dig(v, "arrayValue.values")) {
			otlpValue(r, key, asMap(e), depth+1)
		}
	case v["kvlistValue"] != nil:
		otlpAttrs(r, key+".", asList(dig(v, "kvlistValue.values")), depth+1)
	default:
		for _, k := range []string{"stringValue", "intValue", "doubleValue", "boolValue", "bytesValue"} {
			if x, ok := v[k]; ok {
				r.SetRaw(key, anyStr(x))
				return
			}
		}
	}
}

// otlpAttrMap renders the scalar attributes of a KeyValue list as a map.
func otlpAttrMap(kvs []any) map[string]string {
	out := map[string]string{}
	for _, kv := range kvs {
		m := asMap(kv)
		for _, k := range []string{"stringValue", "intValue", "doubleValue", "boolValue"} {
			if x, ok := asMap(m["value"])[k]; ok {
				out[leaf(m, "key")] = anyStr(x)
				break
			}
		}
	}
	return out
}

func firstAny(v ...any) any {
	for _, x := range v {
		if x != nil {
			return x
		}
	}
	return nil
}
