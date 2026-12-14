package yarasub

import "embed"

// rules/ is a byte-for-byte copy of rules/upstream/yara, refreshed by
// scripts/sync-packs.sh (//go:embed cannot reach outside the package).
// TestEmbeddedRulesMatchVendored fails the build if the two drift.
//
//go:embed rules/*.yar
var upstreamFS embed.FS

// Upstream compiles the vendored ThreatDefence rules.
func Upstream() (*Ruleset, error) { return ParseFS(upstreamFS, "rules/*.yar") }
