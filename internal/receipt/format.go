// Portions of this file are derived from Pipelock (Apache-2.0,
// Copyright 2026 Joshua Waldrep), commit d14af975f34f83f00b27d4bf7f21ed39c5f3debd:
// internal/receipt/action.go, canonical.go, session_control.go, receipt.go and
// internal/jsonscan/replacement.go. Changed: only the JSON struct layout and
// the v1 signing projection are kept; producer, policy and emitter code is
// not. See THIRD_PARTY_NOTICES.

package receipt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"time"
)

// ActionRecord is Pipelock's ActionRecord v1 in declaration order. The
// order and tags are the signing contract: json.Marshal of this struct is
// the canonical byte string a v1 signature covers.
type ActionRecord struct {
	Version int `json:"version"`

	ActionID       string    `json:"action_id"`
	ParentActionID string    `json:"parent_action_id,omitempty"`
	ActionType     string    `json:"action_type"`
	Timestamp      time.Time `json:"timestamp"`

	Principal       string   `json:"principal"`
	Actor           string   `json:"actor"`
	DelegationChain []string `json:"delegation_chain"`

	Target string `json:"target"`

	Intent         string   `json:"intent,omitempty"`
	DataClassesIn  []string `json:"data_classes_in,omitempty"`
	DataClassesOut []string `json:"data_classes_out,omitempty"`

	SideEffectClass string `json:"side_effect_class"`
	Reversibility   string `json:"reversibility"`

	PolicyHash string `json:"policy_hash"`
	Verdict    string `json:"verdict"`

	DecisionPhase       string           `json:"decision_phase,omitempty"`
	DeferID             string           `json:"defer_id,omitempty"`
	ResolutionPolicy    string           `json:"resolution_policy,omitempty"`
	ResolutionSource    string           `json:"resolution_source,omitempty"`
	SessionID           string           `json:"session_id,omitempty"`
	SessionIDOriginal   string           `json:"session_id_original,omitempty"`
	SessionTaintLevel   string           `json:"session_taint_level,omitempty"`
	SessionContaminated bool             `json:"session_contaminated,omitempty"`
	RecentTaintSources  []TaintSourceRef `json:"recent_taint_sources,omitempty"`
	SessionTaskID       string           `json:"session_task_id,omitempty"`
	SessionTaskLabel    string           `json:"session_task_label,omitempty"`
	AuthorityKind       string           `json:"authority_kind,omitempty"`
	TaintDecision       string           `json:"taint_decision,omitempty"`
	TaintDecisionReason string           `json:"taint_decision_reason,omitempty"`
	TaskOverrideApplied bool             `json:"task_override_applied,omitempty"`

	ContractWinningSource string   `json:"contract_winning_source,omitempty"`
	ContractLiveVerdict   string   `json:"contract_live_verdict,omitempty"`
	ContractPolicySources []string `json:"contract_policy_sources,omitempty"`
	ContractRuleID        string   `json:"contract_rule_id,omitempty"`
	ActiveManifestHash    string   `json:"active_manifest_hash,omitempty"`
	ContractHash          string   `json:"contract_hash,omitempty"`
	ContractSelectorID    string   `json:"contract_selector_id,omitempty"`
	ContractGeneration    uint64   `json:"contract_generation,omitempty"`

	Transport string            `json:"transport"`
	Method    string            `json:"method,omitempty"`
	Layer     string            `json:"layer,omitempty"`
	Pattern   string            `json:"pattern,omitempty"`
	Severity  string            `json:"severity,omitempty"`
	Redaction *RedactionSummary `json:"redaction,omitempty"`
	Shield    *ShieldSummary    `json:"shield,omitempty"`
	RequestID string            `json:"request_id,omitempty"`

	ChainPrevHash string `json:"chain_prev_hash"`
	ChainSeq      uint64 `json:"chain_seq"`

	RunNonce       string          `json:"run_nonce,omitempty"`
	KeyTransition  *KeyTransition  `json:"key_transition,omitempty"`
	SessionControl *SessionControl `json:"session_control,omitempty"`

	Venue              string   `json:"venue,omitempty"`
	Jurisdiction       string   `json:"jurisdiction,omitempty"`
	RulebookID         string   `json:"rulebook_id,omitempty"`
	RemedyClass        string   `json:"remedy_class,omitempty"`
	ContestationWindow string   `json:"contestation_window,omitempty"`
	PrecedentRefs      []string `json:"precedent_refs,omitempty"`
}

// TaintSourceRef is Pipelock's session.TaintSourceRef as signed in v1.
type TaintSourceRef struct {
	URL         string    `json:"url"`
	Kind        string    `json:"kind"`
	Level       uint8     `json:"level"`
	Timestamp   time.Time `json:"timestamp"`
	ReceiptID   string    `json:"receipt_id,omitempty"`
	MatchReason string    `json:"match_reason,omitempty"`
}

// KeyTransition marks the first receipt of a segment after a signing-key
// rotation and binds it to the prior segment's tail.
type KeyTransition struct {
	PriorSignerKey string `json:"prior_signer_key"`
	PriorChainSeq  uint64 `json:"prior_chain_seq"`
	PriorChainHash string `json:"prior_chain_hash"`
}

// SessionControl is an inline session open, heartbeat or close record.
type SessionControl struct {
	Kind      string            `json:"kind"`
	Open      *SessionOpen      `json:"open,omitempty"`
	Heartbeat *SessionHeartbeat `json:"heartbeat,omitempty"`
	Close     *SessionClose     `json:"close,omitempty"`
}

// SessionOpen opens one producer process run.
type SessionOpen struct {
	RunNonce         string `json:"run_nonce"`
	OpenNonce        string `json:"open_nonce"`
	RecorderSession  string `json:"recorder_session"`
	PolicyHash       string `json:"policy_hash"`
	SignerKeyEpoch   string `json:"signer_key_epoch"`
	HeartbeatSeconds int    `json:"heartbeat_seconds"`

	ChainOpenSeq   uint64 `json:"chain_open_seq"`
	PriorChainHead string `json:"prior_chain_head,omitempty"`
	PriorChainSeq  uint64 `json:"prior_chain_seq,omitempty"`

	GenesisHash       string `json:"genesis_hash,omitempty"`
	GenesisAnchorHead string `json:"genesis_anchor_head,omitempty"`
	GenesisAnchorLog  string `json:"genesis_anchor_log,omitempty"`

	PostureCapsuleSHA256 string        `json:"posture_capsule_sha256,omitempty"`
	PostureSignerKeyID   string        `json:"posture_signer_key_id,omitempty"`
	ContainmentNonce     string        `json:"containment_nonce,omitempty"`
	ContainedUID         string        `json:"contained_uid,omitempty"`
	GroupBinding         *GroupBinding `json:"group_binding,omitempty"`
}

// GroupBinding binds a shard's opening receipt to its group manifest.
type GroupBinding struct {
	GroupID                    string `json:"group_id"`
	ShardIndex                 int    `json:"shard_index"`
	SessionID                  string `json:"session_id"`
	OpenManifestSHA256         string `json:"open_manifest_sha256"`
	SignerKey                  string `json:"signer_key"`
	PreviousGroupID            string `json:"previous_group_id"`
	PreviousOpenManifestSHA256 string `json:"previous_open_manifest_sha256"`
}

// SessionHeartbeat is a periodic signed liveness snapshot.
type SessionHeartbeat struct {
	RunNonce      string `json:"run_nonce"`
	OpenNonce     string `json:"open_nonce"`
	Beat          uint64 `json:"beat"`
	ChainHead     string `json:"chain_head"`
	ChainSeqHead  uint64 `json:"chain_seq_head"`
	HeartbeatTime string `json:"heartbeat_time"`

	FsyncErrorsGated uint64 `json:"fsync_errors_gated"`
	DurabilityBlocks uint64 `json:"durability_blocks"`
}

// SessionClose is the signed end-of-run record.
type SessionClose struct {
	RunNonce     string `json:"run_nonce"`
	OpenNonce    string `json:"open_nonce"`
	FinalSeq     uint64 `json:"final_seq"`
	RootHash     string `json:"root_hash"`
	ReceiptCount uint64 `json:"receipt_count"`
	CloseReason  string `json:"close_reason"`

	FsyncErrorsGated uint64 `json:"fsync_errors_gated"`
	DurabilityBlocks uint64 `json:"durability_blocks"`
}

// RedactionSummary is the request-side redaction outcome.
type RedactionSummary struct {
	Profile           string         `json:"profile,omitempty"`
	Provider          string         `json:"provider,omitempty"`
	Parser            string         `json:"parser,omitempty"`
	TotalRedactions   int            `json:"total_redactions,omitempty"`
	ByClass           map[string]int `json:"by_class,omitempty"`
	CacheBoundaryKept bool           `json:"cache_boundary_kept,omitempty"`
}

// ShieldSummary is the response-side Browser Shield summary.
type ShieldSummary struct {
	Pipeline                 string `json:"pipeline,omitempty"`
	TotalRewrites            int    `json:"total_rewrites,omitempty"`
	ExtensionProbes          int    `json:"extension_probes,omitempty"`
	TrackingBeacons          int    `json:"tracking_beacons,omitempty"`
	AgentTraps               int    `json:"agent_traps,omitempty"`
	FingerprintShimInjected  bool   `json:"fingerprint_shim_injected,omitempty"`
	SVGForeignObjects        int    `json:"svg_foreign_objects,omitempty"`
	SVGEventHandlers         int    `json:"svg_event_handlers,omitempty"`
	SVGExternalReferences    int    `json:"svg_external_references,omitempty"`
	SVGHiddenText            int    `json:"svg_hidden_text,omitempty"`
	SVGAnimationInjections   int    `json:"svg_animation_injections,omitempty"`
	BodyBytes                int    `json:"body_bytes,omitempty"`
	ScannedBytes             int    `json:"scanned_bytes,omitempty"`
	Partial                  bool   `json:"partial,omitempty"`
	AdaptiveSignalsRecorded  int    `json:"adaptive_signals_recorded,omitempty"`
	AdaptiveSignalMaxPerBody int    `json:"adaptive_signal_max_per_body,omitempty"`
}

// envelope is the flat ActionReceipt v1 envelope. Ext is unsigned.
type envelope struct {
	Version      int             `json:"version"`
	ActionRecord ActionRecord    `json:"action_record"`
	Signature    string          `json:"signature"`
	SignerKey    string          `json:"signer_key"`
	Ext          json.RawMessage `json:"ext,omitempty"`
}

// validActionTypes is Pipelock's closed ActionType set.
var validActionTypes = map[string]bool{
	"read": true, "derive": true, "write": true, "delegate": true, "authorize": true,
	"spend": true, "commit": true, "actuate": true, "unclassified": true,
}

// canonical is the v1 signing input: json.Marshal in declaration order with
// Go's � escape written as the raw rune, as Pipelock does.
func canonical(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return normalizeReplacementEscapes(b), nil
}

var replacementEscape = []byte(`�`)

func normalizeReplacementEscapes(b []byte) []byte {
	if !bytes.Contains(b, replacementEscape) {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			out = append(out, b[i])
			continue
		}
		if bytes.HasPrefix(b[i:], replacementEscape) {
			out = append(out, "�"...)
			i += len(replacementEscape) - 1
			continue
		}
		out = append(out, b[i], b[i+1])
		i++
	}
	return out
}

// sessionOpenGenesis is Pipelock's ComputeSessionOpenGenesis: the "g1:"
// chain_prev_hash a bound session_open genesis receipt must carry.
func sessionOpenGenesis(o SessionOpen) string {
	h := sha256.New()
	frame := func(b []byte) {
		var l [8]byte
		binary.BigEndian.PutUint64(l[:], uint64(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	frame([]byte("pipelock.receipt.session_open.v1"))
	frame([]byte(o.RunNonce))
	frame([]byte(o.OpenNonce))
	frame([]byte(o.RecorderSession))
	frame([]byte(o.PolicyHash))
	frame([]byte(o.SignerKeyEpoch))
	hb := o.HeartbeatSeconds
	if hb < 0 {
		hb = 0
	}
	var hbb [8]byte
	binary.BigEndian.PutUint64(hbb[:], uint64(hb))
	frame(hbb[:])
	frame([]byte(o.GenesisAnchorHead))
	frame([]byte(o.GenesisAnchorLog))
	frame([]byte(o.PostureCapsuleSHA256))
	frame([]byte(o.ContainmentNonce))
	frame([]byte(o.ContainedUID))
	return "g1:" + hex.EncodeToString(h.Sum(nil))
}
