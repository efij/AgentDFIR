package claudejsonl_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/analysis"
	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/collector"
	"github.com/efij/AgentDFIR/v5/internal/parsers/claudejsonl"
	"github.com/efij/AgentDFIR/v5/internal/products"
	"github.com/efij/AgentDFIR/v5/internal/schema"
)

// normaPackage collects and seals testdata/norma, an ARTEX data directory
// as Norma writes it: the main session file and one subagent sidechain.
func normaPackage(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("testdata", "norma"))
	if err != nil {
		t.Fatal(err)
	}
	man, err := products.Manifest("artex")
	if err != nil || man == nil {
		t.Fatalf("Manifest(artex) = %v, %v", man, err)
	}
	pkg := filepath.Join(t.TempDir(), "artex.adfir")
	b, err := casepkg.New(pkg, "ARTEX-T1", casepkg.CaseInfo{OperatorOSUser: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collector.Run(b, man, collector.Options{ProfileRoot: root, Product: "artex"}); err != nil {
		t.Fatal(err)
	}
	if err := b.Seal(); err != nil {
		t.Fatal(err)
	}
	return pkg
}

func TestNormaTranscriptParses(t *testing.T) {
	const sid = "0f8c3a2e-1111-4a2b-9c3d-123456789abc"
	pkg := normaPackage(t)
	res, err := claudejsonl.ParsePackage(pkg)
	if err != nil {
		t.Fatal(err)
	}
	var prompts, bash, bashResult, cred, boundary int
	for _, ev := range res.Events {
		if ev.Product != "artex" || ev.Vendor != "artex" {
			t.Fatalf("ARTEX evidence stamped as %s/%s: %+v", ev.Vendor, ev.Product, ev)
		}
		if ev.SessionID != sid {
			t.Fatalf("session id = %q: %+v", ev.SessionID, ev)
		}
		switch {
		case ev.EventType == schema.EventTraceGap:
			t.Fatalf("trace gap on a well-formed Norma transcript: %+v", ev)
		case ev.EventType == schema.EventSessionMeta && ev.Result == "chain_break":
			t.Fatalf("Norma parent_uuid chain read as broken: %+v", ev)
		case ev.EventType == schema.EventSessionMeta && strings.HasPrefix(ev.Result, "unknown_type"):
			t.Fatalf("Norma record type not recognized: %+v", ev)
		case ev.EventType == schema.EventHumanPrompt:
			prompts++
			if !strings.Contains(ev.Summary, "Goal: test https://shop.example.test") {
				t.Fatalf("prompt = %+v", ev)
			}
		case ev.EventType == schema.EventToolCall && ev.Tool == "Bash":
			bash++
			if !strings.Contains(ev.Command, "down.zhzy999.net/sec.exe") || ev.ToolCallID != "t1" {
				t.Fatalf("bash call = %+v", ev)
			}
		case ev.EventType == schema.EventToolResult && ev.ToolCallID == "t1":
			bashResult++
		case ev.EventType == schema.EventToolCall && ev.Tool == "save_task_credential":
			cred++
		case ev.EventType == schema.EventSessionMeta && ev.Result == "boundary":
			boundary++
			if ev.AgentID != "a1" {
				t.Fatalf("boundary = %+v", ev)
			}
		}
	}
	if prompts != 1 || bash != 1 || bashResult != 1 || cred != 1 || boundary != 1 {
		t.Fatalf("prompts=%d bash=%d bashResult=%d cred=%d boundary=%d; want 1 each (%d events)",
			prompts, bash, bashResult, cred, boundary, len(res.Events))
	}
	var sub bool
	for _, e := range res.Entities {
		if e.EntityID == "agent:a1" {
			sub = e.Attributes["sidechain"] == "true"
		}
	}
	if !sub {
		t.Fatalf("agent:a1 not recorded as a sidechain: %+v", res.Entities)
	}

	ar, err := analysis.Run(pkg, analysis.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range ar.Findings {
		if f.RuleID == "SESSION_TAMPERING" {
			t.Fatalf("SESSION_TAMPERING on an intact Norma transcript: %+v", f)
		}
	}
}
