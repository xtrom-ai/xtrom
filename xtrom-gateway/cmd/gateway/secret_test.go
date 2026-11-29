package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The gateway's secret backstop gives the same verdict as the Python reference on every shared vector
// (xtrom-engine/secret_golden.json: named cases, the benign corpus, seeded random tokens).
func TestSecretGolden_MatchesTheReference(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "xtrom-engine", "secret_golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []struct {
			Value  string `json:"value"`
			Secret bool   `json:"secret"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Vectors) < 5000 {
		t.Fatalf("golden file too small: %d", len(doc.Vectors))
	}
	bad := 0
	for _, v := range doc.Vectors {
		if got := looksLikeSecret(v.Value); got != v.Secret {
			bad++
			if bad <= 5 {
				t.Errorf("looksLikeSecret(%q) = %v, reference %v", v.Value, got, v.Secret)
			}
		}
	}
	if bad > 0 {
		t.Fatalf("%d of %d vectors disagree with the reference", bad, len(doc.Vectors))
	}
}

func TestSecret_StaysLinearOnHostileInput(t *testing.T) {
	n := 20000
	for _, s := range []string{"/" + strings.Repeat("a", n) + "!", strings.Repeat("a.", n) + "1",
		"x@" + strings.Repeat("a-.", n) + "c", "https://" + strings.Repeat("u", n) + ":" + strings.Repeat("p", n) + "x",
		strings.Repeat("://", n) + "u:p", strings.Repeat("ab.", n) + "!"} {
		t0 := time.Now()
		looksLikeSecret(s)
		if d := time.Since(t0); d > 250*time.Millisecond {
			t.Fatalf("%q…: %v", s[:10], d)
		}
	}
}
