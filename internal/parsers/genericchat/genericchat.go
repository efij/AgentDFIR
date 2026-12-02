// Package genericchat normalizes session evidence from the remaining
// supported AI agent products — Gemini CLI, Cursor, Copilot CLI, Cline,
// Roo Code, OpenClaw, Continue and Windsurf — into the unified schema.
// One tolerant engine handles the message shapes these products persist:
//
//   - Gemini API style:      {"role":"user|model","parts":[{"text"|"functionCall"|"functionResponse"}]}
//   - Anthropic style:       {"role":"user|assistant","content":[{"type":"text|tool_use|tool_result"}]}
//   - OpenAI chat style:     {"role","content":"…","tool_calls":[{"function":{"name","arguments"}}]}
//   - Plain messages:        {"role","content":"…"} / {"role","text":"…"}
//   - Cursor store.db:       binary SQLite — JSON message fragments are
//     string-carved (classic forensic carving); such events carry
//     result="carved" so analysts can weigh them accordingly.
//
// Evidence-vs-claims discipline is identical everywhere: user input and
// tool-call records are OBSERVED; assistant/model narrative is REPORTED.
// Malformed inputs become trace_gap events, never silent skips.
package genericchat

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/efij/AgentDFIR/v5/internal/casepkg"
	"github.com/efij/AgentDFIR/v5/internal/parsers/segment"
	"github.com/efij/AgentDFIR/v5/internal/schema"
	"github.com/efij/AgentDFIR/v5/internal/toolargs"
	"github.com/efij/AgentDFIR/v5/internal/version"
)

// MaxFileBytes bounds a whole session file read (hostile evidence).
const MaxFileBytes = 32 << 20

// productCfg maps collector-rule prefixes to product identity.
type productCfg struct {
	rulePrefix string
	product    string
	vendor     string
	fieldMap   *FieldMap // nil = auto-detect known shapes
}

// FieldMap remaps a product-specific JSON message shape onto the
// canonical message understood by this engine, using dot-paths
// ("meta.author.role", "calls[0].name"). Declarative product packs use
// it so a new agent's transcript format needs no Go change.
type FieldMap struct {
	MessagesKey string   `json:"messages_key,omitempty"` // wrapper key holding the message array
	Role        string   `json:"role,omitempty"`
	Text        string   `json:"text,omitempty"`
	Timestamp   string   `json:"timestamp,omitempty"`
	SessionID   string   `json:"session_id,omitempty"`
	ToolName    string   `json:"tool_name,omitempty"`
	ToolArgs    string   `json:"tool_args,omitempty"`
	ModelRoles  []string `json:"model_roles,omitempty"` // roles treated as model narrative (REPORTED)
	HumanRoles  []string `json:"human_roles,omitempty"` // roles treated as human input (OBSERVED)
}

// ProductConfig is the exported registration shape for product packs.
type ProductConfig struct {
	RulePrefix string
	Product    string
	Vendor     string
	FieldMap   *FieldMap
}

// Register binds a collector-rule prefix to a product so its session
// artifacts are parsed by this engine. Called by productpack activation.
func Register(c ProductConfig) error {
	if c.RulePrefix == "" || c.Product == "" {
		return fmt.Errorf("genericchat: rule prefix and product are required")
	}
	for i := range productTable {
		if productTable[i].rulePrefix == c.RulePrefix {
			if productTable[i].product != c.Product {
				return fmt.Errorf("genericchat: rule prefix %q already bound to %s", c.RulePrefix, productTable[i].product)
			}
			productTable[i].fieldMap = c.FieldMap
			return nil
		}
	}
	productTable = append(productTable, productCfg{c.RulePrefix, c.Product, c.Vendor, c.FieldMap})
	return nil
}

var productTable = []productCfg{
	{rulePrefix: "gemini.", product: "gemini-cli", vendor: "google"},
	{rulePrefix: "cursor.", product: "cursor-cli", vendor: "anysphere"},
	{rulePrefix: "copilot.", product: "copilot-cli", vendor: "github"},
	{rulePrefix: "cline.", product: "cline", vendor: "cline"},
	{rulePrefix: "roo.", product: "roo-code", vendor: "roo"},
	{rulePrefix: "openclaw.", product: "openclaw", vendor: "openclaw"},
	{rulePrefix: "opencode.", product: "opencode", vendor: "sst"},
	{rulePrefix: "copilotchat.", product: "copilot-chat-vscode", vendor: "github"},
	{rulePrefix: "aider.", product: "aider", vendor: "aider"},
	{rulePrefix: "warp.", product: "warp", vendor: "warp"},
	{rulePrefix: "continue.", product: "continue", vendor: "continue"},
	{rulePrefix: "windsurf.", product: "windsurf", vendor: "codeium"},
	{rulePrefix: ruleAntigravity, product: "antigravity", vendor: "google"},
	{rulePrefix: "archive.", product: "ci-archive", vendor: "unknown"},
}

// sessionCategories are the artifact types this parser consumes.
var sessionCategories = map[string]bool{"agent_session": true, "prompt_history": true}

// IDFormat renders an event id from its sequence number; the incremental
// overlay needs it to renumber a cached artifact's events.
const IDFormat = "evt-g-%06d"

// ParsePackage parses every matching session artifact in a sealed package.
func ParsePackage(pkgDir string) (*schema.Normalized, error) { return parseWith(pkgDir, nil, nil) }

// StreamPackage parses and emits every event to sink instead of
// accumulating them, returning only entities/relationships.
func StreamPackage(pkgDir string, sink func(schema.Event)) (*schema.Normalized, error) {
	return parseWith(pkgDir, sink, nil)
}

// StreamPackageCached is StreamPackage with an overlay cache: artifacts the
// cache already holds are replayed instead of re-read.
func StreamPackageCached(pkgDir string, sink func(schema.Event), cache segment.Cache) (*schema.Normalized, error) {
	return parseWith(pkgDir, sink, cache)
}

func parseWith(pkgDir string, sink func(schema.Event), cache segment.Cache) (*schema.Normalized, error) {
	man, err := casepkg.ReadManifest(pkgDir)
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	store := casepkg.NewStore(pkgDir, man)
	p := &parser{res: &schema.Normalized{}, sink: sink, caseID: man.CaseID, host: man.Host,
		entities: map[string]schema.Entity{}}
	p.pair = toolargs.NewPairer(p.deliver)
	for _, a := range man.Current() {
		if a.Status != casepkg.StatusOK || !sessionCategories[a.ArtifactType] {
			continue
		}
		cfg := productFor(a.CollectorRule)
		if cfg == nil {
			continue // claude/codex have dedicated parsers
		}
		base := p.seq
		if cache != nil {
			rp, err := cache.Begin(a, base)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", a.LogicalPath, err)
			}
			if rp != nil {
				// The cache already wrote this artifact's events; advance
				// past them and replay the graph calls through the same
				// merge a fresh parse would have used.
				p.seq = base + rp.Events
				for _, e := range rp.Entities {
					p.addEntity(e)
				}
				for _, r := range rp.Relationships {
					p.addRel(r)
				}
				continue
			}
			p.rec = &segment.Recorder{}
		}
		err := p.parseArtifact(store, a, cfg)
		p.pair.End() // calls and results pair inside one artifact only
		if err != nil {
			return nil, fmt.Errorf("%s: %w", a.LogicalPath, err)
		}
		if cache != nil {
			if err := cache.End(a, base, p.seq-base, p.rec.Entities, p.rec.Relationships); err != nil {
				return nil, fmt.Errorf("%s: %w", a.LogicalPath, err)
			}
			p.rec = nil
		}
	}
	p.finishEntities()
	return p.res, nil
}

func productFor(rule string) *productCfg {
	for i := range productTable {
		if strings.HasPrefix(rule, productTable[i].rulePrefix) {
			return &productTable[i]
		}
	}
	return nil
}

type parser struct {
	sink     func(schema.Event)
	res      *schema.Normalized
	caseID   string
	host     string
	seq      int
	entities map[string]schema.Entity
	// rec, when set, captures this artifact's entity and relationship
	// calls so the overlay can replay them without re-reading the file.
	rec *segment.Recorder
	// pair links tool calls and results inside one artifact.
	pair *toolargs.Pairer
}

// parseArtifact dispatches on file shape.
func (p *parser) parseArtifact(store *casepkg.Store, art casepkg.ArtifactRecord, cfg *productCfg) error {
	if art.CollectorRule == ruleWindsurfCascade || art.CollectorRule == ruleWindsurfMemories {
		// Opaque (encrypted / schema-less protobuf) stores: metadata only,
		// whatever their size.
		return p.parseOpaqueStore(store, art, cfg)
	}
	if strings.HasPrefix(art.CollectorRule, ruleAntigravity) {
		if isSQLiteStore(art.LogicalPath) {
			return p.parseOpaqueStore(store, art, cfg)
		}
		// shortcut: brain, annotations and history.jsonl stay sealed and unparsed, as before; parse them once their shapes are confirmed on real installs.
		return nil
	}
	if art.Size > MaxFileBytes {
		p.gap(art, cfg, 0, 1, fmt.Sprintf("session file exceeds %d-byte bound; preserved unparsed", MaxFileBytes))
		return nil
	}
	data, err := store.ReadAll(art.ArtifactID, MaxFileBytes)
	if err != nil {
		return err
	}
	return p.parseData(data, art, cfg)
}

// ParseData parses one session file already in memory, with the same code
// ParsePackage runs on a collected artifact of that collector rule. monitor
// feeds it read-only live snapshots of whole-file JSON stores. ok is false
// when no product is bound to the rule.
func ParseData(rule, logicalPath, host string, data []byte, sink func(schema.Event)) (res *schema.Normalized, ok bool, err error) {
	cfg := productFor(rule)
	if cfg == nil {
		return nil, false, nil
	}
	p := &parser{res: &schema.Normalized{}, sink: sink, caseID: "live", host: host, entities: map[string]schema.Entity{}}
	p.pair = toolargs.NewPairer(p.deliver)
	art := casepkg.ArtifactRecord{ArtifactID: "live", LogicalPath: logicalPath, CollectorRule: rule,
		ArtifactType: "agent_session", Size: int64(len(data))}
	if art.Size > MaxFileBytes {
		p.gap(art, cfg, 0, 1, fmt.Sprintf("session file exceeds %d-byte bound; preserved unparsed", MaxFileBytes))
	} else {
		err = p.parseData(data, art, cfg)
	}
	p.pair.End()
	p.finishEntities()
	return p.res, true, err
}

func (p *parser) parseData(data []byte, art casepkg.ArtifactRecord, cfg *productCfg) error {
	base := filepath.Base(art.LogicalPath)
	sessionID := sessionIDFor(art.LogicalPath)

	switch {
	case strings.HasPrefix(art.CollectorRule, "copilotchat."):
		return p.parseVSCodeChat(data, art, cfg, sessionID)
	case art.CollectorRule == "aider.chat_history":
		return p.parseAiderMarkdown(data, art, cfg)
	case art.CollectorRule == "aider.input_history":
		return p.parseAiderInput(data, art, cfg)
	case art.CollectorRule == ruleContinueSessions && base == "sessions.json":
		return p.parseContinueIndex(data, art, cfg)
	case art.CollectorRule == ruleContinueSessions && strings.HasSuffix(base, ".json"):
		return p.parseContinueSession(data, art, cfg, sessionID)
	case strings.HasSuffix(base, ".db") || isBinary(data):
		// Cursor store.db and friends: forensic string-carving.
		msgs := CarveMessages(data)
		if len(msgs) == 0 {
			p.gap(art, cfg, 0, 1, "binary store contained no carvable message fragments")
			return nil
		}
		for _, m := range msgs {
			p.emitMessage(m.msg, art, cfg, sessionID, m.offset, 0, "carved")
		}
		return nil
	case strings.HasSuffix(base, ".jsonl"):
		return p.parseJSONL(data, art, cfg, sessionID)
	case base == "logs.json":
		return p.parseGeminiLogs(data, art, cfg)
	case base == "conversations.json":
		return p.parseExportConversations(data, art, cfg)
	case base == "ui_messages.json":
		return p.parseClineUI(data, art, cfg, sessionID)
	default: // *.json
		return p.parseJSONDoc(data, art, cfg, sessionID)
	}
}

// parseJSONDoc handles a JSON document that is an array of messages or
// an object wrapping one ({"messages":[…]}, {"history":[…]}, …).
func (p *parser) parseJSONDoc(data []byte, art casepkg.ArtifactRecord, cfg *productCfg, sessionID string) error {
	var extraKeys []string
	if cfg.fieldMap != nil && cfg.fieldMap.MessagesKey != "" {
		extraKeys = []string{cfg.fieldMap.MessagesKey}
	}
	msgs, ok := extractMessageArray(data, extraKeys...)
	if !ok {
		// A single message object (OpenCode stores one message per file).
		var probe struct {
			Role string `json:"role"`
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &probe); err == nil && (probe.Role != "" || probe.Type != "") {
			p.emitMessage(json.RawMessage(data), art, cfg, sessionID, 0, 1, "")
			return nil
		}
		p.gap(art, cfg, 0, 1, "unrecognized session JSON shape; preserved unparsed")
		return nil
	}
	for i, raw := range msgs {
		p.emitMessage(raw, art, cfg, sessionID, 0, i+1, "")
	}
	return nil
}

// parseJSONL handles line-per-message transcripts (OpenClaw and others).
func (p *parser) parseJSONL(data []byte, art casepkg.ArtifactRecord, cfg *productCfg, sessionID string) error {
	var offset int64
	lineNo := 0
	for _, line := range strings.Split(string(data), "\n") {
		lineNo++
		start := offset
		offset += int64(len(line)) + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !json.Valid([]byte(trimmed)) {
			p.gap(art, cfg, start, lineNo, "malformed transcript line")
			continue
		}
		p.emitMessage(json.RawMessage(trimmed), art, cfg, sessionID, start, lineNo, "")
	}
	return nil
}

// parseGeminiLogs handles ~/.gemini/tmp/<hash>/logs.json:
// [{"sessionId","messageId","type":"user","message","timestamp"}].
func (p *parser) parseGeminiLogs(data []byte, art casepkg.ArtifactRecord, cfg *productCfg) error {
	var entries []struct {
		SessionID string `json:"sessionId"`
		Type      string `json:"type"`
		Message   string `json:"message"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		p.gap(art, cfg, 0, 1, "unrecognized logs.json shape")
		return nil
	}
	for i, e := range entries {
		ev := p.base(art, cfg, e.SessionID)
		ev.Timestamp = e.Timestamp
		ev.EventType = schema.EventHumanPrompt
		ev.ActorType = schema.ActorHuman
		ev.Corroboration = schema.StateObserved
		if e.Type != "" && e.Type != "user" {
			ev.EventType = schema.EventSessionMeta
			ev.ActorType = schema.ActorSystem
			ev.Result = "log:" + trim(e.Type, 40)
		}
		ev.Summary = trim(e.Message, 200)
		p.emit(ev, art, 0, i+1)
	}
	return nil
}

// parseClineUI handles Cline/Roo ui_messages.json:
// [{"ts":…,"type":"say|ask","say":"…","text":"…"}]. These are UI echoes;
// they are normalized as low-detail events (the full API history file is
// the richer source).
func (p *parser) parseClineUI(data []byte, art casepkg.ArtifactRecord, cfg *productCfg, sessionID string) error {
	var entries []struct {
		TS   int64  `json:"ts"`
		Type string `json:"type"`
		Say  string `json:"say"`
		Ask  string `json:"ask"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(data, &entries); err != nil {
		p.gap(art, cfg, 0, 1, "unrecognized ui_messages.json shape")
		return nil
	}
	for i, e := range entries {
		ev := p.base(art, cfg, sessionID)
		ev.Timestamp = msToRFC3339(e.TS)
		ev.EventType = schema.EventSessionMeta
		ev.ActorType = schema.ActorSystem
		ev.Result = strings.TrimSpace("ui:" + e.Type + ":" + e.Say + e.Ask)
		ev.Summary = trim(e.Text, 160)
		ev.Corroboration = schema.StateObserved
		p.emit(ev, art, 0, i+1)
	}
	return nil
}

// ---- unified message normalization ----

// message is the tolerant union of the message shapes we accept.
type message struct {
	Role      string           `json:"role"`
	Parts     []part           `json:"parts"`   // gemini
	Content   json.RawMessage  `json:"content"` // anthropic array | plain string
	Text      string           `json:"text"`
	Timestamp string           `json:"timestamp"`
	ToolCalls []openaiToolCall `json:"tool_calls"` // openai
	SessionID string           `json:"sessionID"`  // opencode message files
	Type      string           `json:"type"`       // opencode part files
	Tool      string           `json:"tool"`       // opencode tool part
	State     *struct {
		Input json.RawMessage `json:"input"`
	} `json:"state"`
}

type part struct {
	Text         string `json:"text"`
	FunctionCall *struct {
		Name string          `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"functionCall"`
	FunctionResponse *struct {
		Name string `json:"name"`
	} `json:"functionResponse"`
}

type openaiToolCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type anthropicItem struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
	IsError   bool            `json:"is_error"`
}

// emitMessage normalizes one message object into events.
func (p *parser) emitMessage(raw json.RawMessage, art casepkg.ArtifactRecord, cfg *productCfg,
	sessionID string, offset int64, line int, method string) {

	if cfg.fieldMap != nil {
		mapped, ok := cfg.fieldMap.canonicalize(raw)
		if !ok {
			p.gap(art, cfg, offset, line, "message did not match the product pack field map")
			return
		}
		raw = mapped
	}
	var m message
	if err := json.Unmarshal(raw, &m); err != nil ||
		(m.Role == "" && m.Text == "" && len(m.Parts) == 0 && m.Type == "") {
		p.gap(art, cfg, offset, line, "unrecognized message shape")
		return
	}
	if m.SessionID != "" {
		sessionID = m.SessionID
	}
	// Role-less part objects (OpenCode stores parts as separate files).
	if m.Role == "" && m.Type != "" {
		ev := p.base(art, cfg, sessionID)
		ev.Timestamp = m.Timestamp
		ev.Result = strings.TrimSpace(method + " part:" + trim(m.Type, 30))
		switch m.Type {
		case "tool":
			ev.EventType = schema.EventToolCall
			ev.ActorType = schema.ActorAgent
			ev.Tool = m.Tool
			ev.Corroboration = schema.StateObserved
			if m.State != nil {
				if cmd := commandArg(m.State.Input); cmd != "" {
					ev.Command = trim(cmd, 300)
					ev.KeepFull(cmd)
					ev.Action = "shell_execution"
				}
				toolargs.Apply(&ev, m.State.Input)
			}
			p.emit(ev, art, offset, line)
			p.linkTool(ev)
		case "text":
			ev.EventType = schema.EventSessionMeta
			ev.ActorType = schema.ActorSystem
			ev.Summary = trim(m.Text, 200)
			ev.Corroboration = schema.StateObserved
			p.emit(ev, art, offset, line)
		default:
			ev.EventType = schema.EventSessionMeta
			ev.ActorType = schema.ActorSystem
			ev.Corroboration = schema.StateObserved
			p.emit(ev, art, offset, line)
		}
		return
	}
	isModel := m.Role == "model" || m.Role == "assistant"
	mk := func() schema.Event {
		ev := p.base(art, cfg, sessionID)
		ev.Timestamp = m.Timestamp
		ev.Result = method
		return ev
	}

	emitted := false

	// Gemini parts.
	for _, pt := range m.Parts {
		switch {
		case pt.FunctionCall != nil:
			ev := mk()
			ev.EventType = schema.EventToolCall
			ev.ActorType = schema.ActorAgent
			ev.Tool = pt.FunctionCall.Name
			ev.Corroboration = schema.StateObserved
			if cmd := commandArg(pt.FunctionCall.Args); cmd != "" {
				ev.Command = trim(cmd, 300)
				ev.KeepFull(cmd)
				ev.Action = "shell_execution"
			}
			toolargs.Apply(&ev, pt.FunctionCall.Args)
			p.emit(ev, art, offset, line)
			p.linkTool(ev)
			emitted = true
		case pt.FunctionResponse != nil:
			ev := mk()
			ev.EventType = schema.EventToolResult
			ev.ActorType = schema.ActorAgent
			ev.Tool = pt.FunctionResponse.Name
			ev.Corroboration = schema.StateObserved
			p.emit(ev, art, offset, line)
			emitted = true
		case pt.Text != "":
			p.emitText(mk, pt.Text, isModel, art, offset, line)
			emitted = true
		}
	}

	// Anthropic-style content array (Cline/Roo) or plain string content.
	if len(m.Content) > 0 {
		var items []anthropicItem
		if err := json.Unmarshal(m.Content, &items); err == nil {
			for _, it := range items {
				switch it.Type {
				case "tool_use":
					ev := mk()
					ev.EventType = schema.EventToolCall
					ev.ActorType = schema.ActorAgent
					ev.Tool = it.Name
					ev.ToolCallID = it.ID
					ev.Corroboration = schema.StateObserved
					if cmd := commandArg(it.Input); cmd != "" {
						ev.Command = trim(cmd, 300)
						ev.KeepFull(cmd)
						ev.Action = "shell_execution"
					}
					toolargs.Apply(&ev, it.Input)
					p.emit(ev, art, offset, line)
					p.linkTool(ev)
					emitted = true
				case "tool_result":
					ev := mk()
					ev.EventType = schema.EventToolResult
					ev.ActorType = schema.ActorAgent
					ev.ToolCallID = it.ToolUseID
					ev.Corroboration = schema.StateObserved
					ev.ResultDigest = toolargs.Digest(it.Content)
					// Anthropic-style results flag failure with is_error;
					// an unflagged result is the record of a normal return.
					ev.ResultStatus = "ok"
					if it.IsError {
						ev.ResultStatus = "error"
					}
					p.emit(ev, art, offset, line)
					emitted = true
				default:
					if it.Text != "" {
						p.emitText(mk, it.Text, isModel, art, offset, line)
						emitted = true
					}
				}
			}
		} else {
			var s string
			if err := json.Unmarshal(m.Content, &s); err == nil && s != "" {
				p.emitText(mk, s, isModel, art, offset, line)
				emitted = true
			}
		}
	}

	// OpenAI-style tool calls (Copilot).
	for _, tc := range m.ToolCalls {
		ev := mk()
		ev.EventType = schema.EventToolCall
		ev.ActorType = schema.ActorAgent
		ev.Tool = tc.Function.Name
		ev.ToolCallID = tc.ID
		ev.Corroboration = schema.StateObserved
		if cmd := commandArg(json.RawMessage(tc.Function.Arguments)); cmd != "" {
			ev.Command = trim(cmd, 300)
			ev.KeepFull(cmd)
			ev.Action = "shell_execution"
		}
		toolargs.Apply(&ev, []byte(tc.Function.Arguments))
		p.emit(ev, art, offset, line)
		p.linkTool(ev)
		emitted = true
	}

	if !emitted && m.Text != "" {
		p.emitText(mk, m.Text, isModel, art, offset, line)
		emitted = true
	}
	if !emitted {
		ev := mk()
		ev.EventType = schema.EventSessionMeta
		ev.ActorType = schema.ActorSystem
		ev.Result = strings.TrimSpace(method + " empty:" + trim(m.Role, 20))
		ev.Corroboration = schema.StateObserved
		p.emit(ev, art, offset, line)
	}
}

// emitText emits narrative/prompt text with the evidence-vs-claims split,
// and additionally extracts Cline's XML-style tool invocations from
// assistant text (<execute_command><command>…</command></execute_command>).
func (p *parser) emitText(mk func() schema.Event, text string, isModel bool,
	art casepkg.ArtifactRecord, offset int64, line int) {
	ev := mk()
	ev.Summary = trim(text, 200)
	if isModel {
		ev.EventType = schema.EventModelResponse
		ev.ActorType = schema.ActorModel
		ev.Corroboration = schema.StateReported // narrative, not proof
	} else {
		ev.EventType = schema.EventHumanPrompt
		ev.ActorType = schema.ActorHuman
		ev.Corroboration = schema.StateObserved
	}
	p.emit(ev, art, offset, line)

	if isModel {
		if cmd := xmlCommand(text); cmd != "" {
			tc := mk()
			tc.EventType = schema.EventToolCall
			tc.ActorType = schema.ActorAgent
			tc.Tool = "execute_command"
			tc.Action = "shell_execution"
			tc.Command = trim(cmd, 300)
			tc.KeepFull(cmd)
			tc.Corroboration = schema.StateObserved
			p.emit(tc, art, offset, line)
			p.linkTool(tc)
		}
	}
}

// ---- helpers ----

func (p *parser) base(art casepkg.ArtifactRecord, cfg *productCfg, sessionID string) schema.Event {
	p.touchSession(cfg, sessionID)
	return schema.Event{
		TimestampSrc: "transcript",
		SessionID:    sessionID,
		AgentID:      "main:" + sessionID,
		Vendor:       cfg.vendor,
		Product:      cfg.product,
	}
}

func (p *parser) emit(ev schema.Event, art casepkg.ArtifactRecord, off int64, line int) {
	ev.EventID = fmt.Sprintf(IDFormat, p.seq)
	ev.CaseID = p.caseID
	ev.SchemaVersion = version.SchemaVersion
	ev.Sequence = p.seq
	ev.Host = p.host
	ev.User = art.User
	ev.SourceArtifact = art.ArtifactID
	ev.SourcePath = art.LogicalPath
	ev.SourceOffset = off
	ev.SourceLine = line
	if ev.Corroboration == "" {
		ev.Corroboration = schema.StateUnknown
	}
	p.seq++
	if p.pair != nil {
		p.pair.Push(ev)
	} else {
		p.deliver(ev)
	}
}

// deliver hands one finished event to the sink or the result.
func (p *parser) deliver(ev schema.Event) {
	if p.sink != nil {
		p.sink(ev)
	} else {
		p.res.Events = append(p.res.Events, ev)
	}
}

func (p *parser) gap(art casepkg.ArtifactRecord, cfg *productCfg, off int64, line int, why string) {
	ev := p.base(art, cfg, sessionIDFor(art.LogicalPath))
	ev.EventType = schema.EventTraceGap
	ev.ActorType = schema.ActorSystem
	ev.Result = "unparsed"
	ev.Summary = why
	ev.Corroboration = schema.StateObserved
	p.emit(ev, art, off, line)
}

func (p *parser) touchSession(cfg *productCfg, sessionID string) {
	if sessionID == "" {
		return
	}
	p.addEntity(schema.Entity{EntityID: "session:" + sessionID, Kind: "session",
		Label: sessionID, Product: cfg.product})
	p.addEntity(schema.Entity{EntityID: "agent:main:" + sessionID, Kind: "agent",
		Label: "main:" + sessionID, Product: cfg.product})
	p.addRel(schema.Relationship{From: "agent:main:" + sessionID, To: "session:" + sessionID,
		Type: "belongs_to", Corroboration: schema.StateObserved})
}

func (p *parser) linkTool(ev schema.Event) {
	if ev.Tool == "" {
		return
	}
	p.addEntity(schema.Entity{EntityID: "tool:" + ev.Tool, Kind: "tool", Label: ev.Tool})
	p.addRel(schema.Relationship{From: "agent:" + ev.AgentID, To: "tool:" + ev.Tool,
		Type: "invoked", DerivedFrom: []string{ev.EventID}, Corroboration: ev.Corroboration})
}

func (p *parser) addEntity(e schema.Entity) {
	if p.rec != nil {
		p.rec.Entity(e)
	}
	if _, ok := p.entities[e.EntityID]; !ok {
		p.entities[e.EntityID] = e
	}
}

func (p *parser) addRel(r schema.Relationship) {
	if p.rec != nil {
		p.rec.Rel(r)
	}
	for _, ex := range p.res.Relationships {
		if ex.From == r.From && ex.To == r.To && ex.Type == r.Type {
			return
		}
	}
	p.res.Relationships = append(p.res.Relationships, r)
}

func (p *parser) finishEntities() {
	keys := make([]string, 0, len(p.entities))
	for k := range p.entities {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p.res.Entities = append(p.res.Entities, p.entities[k])
	}
}

// extractMessageArray accepts a bare array or common wrapper keys.
func extractMessageArray(data []byte, extraKeys ...string) ([]json.RawMessage, bool) {
	var arr []json.RawMessage
	if err := json.Unmarshal(data, &arr); err == nil {
		return arr, true
	}
	var wrap map[string]json.RawMessage
	if err := json.Unmarshal(data, &wrap); err != nil {
		return nil, false
	}
	keys := append(extraKeys, "messages", "chatMessages", "history", "conversation", "events")
	for _, key := range keys {
		if raw, ok := wrap[key]; ok {
			if err := json.Unmarshal(raw, &arr); err == nil {
				return arr, true
			}
		}
	}
	return nil, false
}

// commandArg pulls a shell command out of tool arguments.
func commandArg(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return ""
	}
	for _, key := range []string{"command", "cmd", "script"} {
		switch v := m[key].(type) {
		case string:
			return v
		case []any:
			var parts []string
			for _, x := range v {
				if s, ok := x.(string); ok {
					parts = append(parts, s)
				}
			}
			return strings.Join(parts, " ")
		}
	}
	return ""
}

// xmlCommand extracts Cline-style XML tool text:
// <execute_command>…<command>CMD</command>…</execute_command>.
func xmlCommand(text string) string {
	i := strings.Index(text, "<execute_command>")
	if i < 0 {
		return ""
	}
	rest := text[i:]
	a := strings.Index(rest, "<command>")
	b := strings.Index(rest, "</command>")
	if a < 0 || b < 0 || b <= a {
		return ""
	}
	return strings.TrimSpace(rest[a+len("<command>") : b])
}

// sessionIDFor derives a stable session identity from the logical path:
// the filename stem, or the parent directory for generically-named files.
func sessionIDFor(logicalPath string) string {
	base := filepath.Base(logicalPath)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	switch base {
	case "logs.json", "ui_messages.json", "api_conversation_history.json", "store.db":
		if dir := filepath.Base(filepath.Dir(logicalPath)); dir != "." && dir != "/" {
			return dir
		}
	}
	return stem
}

// isBinary reports whether data looks like a binary blob (NUL bytes in
// the head) rather than text JSON.
func isBinary(data []byte) bool {
	n := len(data)
	if n > 512 {
		n = 512
	}
	for i := 0; i < n; i++ {
		if data[i] == 0 {
			return true
		}
	}
	return false
}

func msToRFC3339(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return timeUnixMilli(ms)
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// Live parses individual JSONL message lines as they are tailed
// (real-time) for any product this engine handles, including pack products.
type Live struct {
	p   *parser
	cfg *productCfg
}

// NewLive creates a line parser bound to a product ID; unknown products
// are still parsed with a generic identity so nothing is dropped.
func NewLive(productID, host string, sink func(schema.Event)) *Live {
	var cfg *productCfg
	for i := range productTable {
		if productTable[i].product == productID {
			cfg = &productTable[i]
		}
	}
	if cfg == nil {
		cfg = &productCfg{rulePrefix: "live.", product: productID, vendor: "unknown"}
	}
	return &Live{p: &parser{res: &schema.Normalized{}, sink: sink, caseID: "live", host: host, entities: map[string]schema.Entity{}}, cfg: cfg}
}

// Line feeds one raw JSONL line.
func (l *Live) Line(path string, raw []byte, off int64, line int) {
	art := casepkg.ArtifactRecord{ArtifactID: "live", LogicalPath: path, CollectorRule: l.cfg.rulePrefix + "sessions", ArtifactType: "agent_session"}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return
	}
	if !json.Valid([]byte(trimmed)) {
		l.p.gap(art, l.cfg, off, line, "malformed transcript line")
		return
	}
	l.p.emitMessage(json.RawMessage(trimmed), art, l.cfg, sessionIDFor(path), off, line, "")
}
