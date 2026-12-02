//go:build windows

package cli

// freeSpace is not measured on Windows; a full disk shows up as a failed
// copy, which the build reports as FAILED or INCOMPLETE.
func freeSpace(string) (int64, bool) { return 0, false }
