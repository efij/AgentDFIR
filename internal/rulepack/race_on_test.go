//go:build race

package rulepack

// The race detector's instrumentation allocates, so allocation counts are
// only meaningful without -race.
const raceEnabled = true
