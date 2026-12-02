package detect

// SensitivePath reports whether s names a well-known credential or secret
// location (the pattern the sensitive-read rules use) and the part that
// matched. It reads the path only, never the file.
func SensitivePath(s string) (string, bool) { return containsSensitivePath(s) }
