package main

import "testing"

func TestLogSafeKeepsAnEntryOnOneLine(t *testing.T) {
	for in, want := range map[string]string{
		"payments-agent": "payments-agent",
		"evil\nADMIN-AUDIT tool.approved_locally": `evil\nADMIN-AUDIT tool.approved_locally`,
		"a\r\nb": `a\r\nb`,
	} {
		if got := logSafe(in); got != want {
			t.Errorf("logSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
