package genericchat

import (
	"strings"
	"testing"

	"github.com/efij/AgentDFIR/v5/internal/schema"
)

func TestAntigravityConversationStoresAreReportedUnsupported(t *testing.T) {
	// Synthetic SQLite header plus low-entropy bytes; content is never read.
	db := "SQLite format 3\x00" + strings.Repeat("\x0a\x05hello\x12\x03abc", 200)
	res := collectAndParse(t, "antigravity", ".gemini/antigravity", map[string]string{
		".gemini/antigravity/conversations/c0ffee01.db":         db,
		".gemini/antigravity/conversations/c0ffee01.db-wal":     db,
		".gemini/antigravity/conversation_summaries.db":         db,
		".gemini/antigravity-cli/conversations/c0ffee02.db":     db,
		".gemini/antigravity-cli/history.jsonl":                 `{"prompt":"x"}` + "\n",
		".gemini/antigravity/brain/c0ffee01/task.md":            "plan",
		".gemini/antigravity/annotations/c0ffee01.pbtxt":        "x: 1",
		".gemini/antigravity-cli/conversation_summaries.db-shm": "",
	})
	sessions := map[string]int{}
	for _, ev := range res.Events {
		if ev.Product != "antigravity" || ev.Vendor != "google" {
			t.Fatalf("identity: %+v", ev)
		}
		if ev.EventType != schema.EventSessionMeta {
			t.Fatalf("a conversation store must not yield %s events: %+v", ev.EventType, ev)
		}
		if !strings.Contains(ev.Summary, "UNSUPPORTED") || !strings.Contains(ev.Summary, "SQLite") {
			t.Errorf("summary = %s", ev.Summary)
		}
		if strings.Contains(ev.Summary, "—") {
			t.Errorf("summary has an em dash: %s", ev.Summary)
		}
		if !strings.HasPrefix(ev.Result, "unsupported:") {
			t.Errorf("result = %s", ev.Result)
		}
		sessions[ev.SessionID]++
	}
	// One note per store file; brain, annotations and history stay sealed only.
	if len(res.Events) != 5 || sessions["antigravity:c0ffee01"] != 2 || sessions["antigravity:c0ffee02"] != 1 ||
		sessions["antigravity:conversation_summaries"] != 2 {
		t.Fatalf("sessions = %v (%d events)", sessions, len(res.Events))
	}
}
