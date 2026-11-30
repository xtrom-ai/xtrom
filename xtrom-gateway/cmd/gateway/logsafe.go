package main

import "strings"

// logSafe returns s fit for one log line: carriage returns and newlines are escaped, so a value from a request
// (an agent, planner or tool name) can't start a forged log entry. Every other character is kept.
func logSafe(s string) string {
	s = strings.ReplaceAll(s, "\r", `\r`)
	return strings.ReplaceAll(s, "\n", `\n`)
}
