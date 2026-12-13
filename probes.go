package guard_bouncer

import "strings"

const maxInspectQueryLen = 2048

// highConfidencePathProbes target classic secret/config leaks, path traversal
// (raw and percent-encoded), and Log4Shell probes in URL paths.
var highConfidencePathProbes = []string{
	"/.env",
	"/.git/",
	"/wp-config.php",
	"/phpinfo",
	"../",
	"..%2f",
	"%2e%2e/",
	"%2e%2e%2f",
	"..%5c",
	"${jndi:",
	"%24%7bjndi",
}

// highConfidenceQueryProbes are intentionally narrow to avoid false positives on
// legitimate search/docs queries while catching raw, encoded, and obfuscated JNDI probes.
var highConfidenceQueryProbes = []string{
	"${jndi:",
	"%24%7bjndi",
	"${${",
}

// isHighConfidenceProbe checks path, rawPath, and rawQuery in RAM using simple lowercase
// substring matching (Yaegi-safe, zero regex backtracking). rawQuery is never logged or sent.
func isHighConfidenceProbe(path, rawPath, rawQuery string) bool {
	if path != "" && containsAnyLower(path, highConfidencePathProbes) {
		return true
	}
	if rawPath != "" && rawPath != path && containsAnyLower(rawPath, highConfidencePathProbes) {
		return true
	}
	if rawQuery != "" {
		if len(rawQuery) > maxInspectQueryLen {
			rawQuery = rawQuery[:maxInspectQueryLen]
		}
		if containsAnyLower(rawQuery, highConfidenceQueryProbes) {
			return true
		}
	}
	return false
}

func containsAnyLower(input string, sigs []string) bool {
	low := strings.ToLower(input)
	for _, sig := range sigs {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}
