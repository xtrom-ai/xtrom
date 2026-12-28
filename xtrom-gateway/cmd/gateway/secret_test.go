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

// The secret scan must stay linear on hostile input. A fixed wall-clock budget flakes on slow, shared CI runners
// (and more so under -race), so this compares each input at n and 4n: linear work takes about 4x as long, a
// backtracking pattern about 16x. Each timing is the fastest of three runs, to drop scheduler noise.
func TestSecret_StaysLinearOnHostileInput(t *testing.T) {
	hostile := []func(n int) string{
		func(n int) string { return "/" + strings.Repeat("a", n) + "!" },
		func(n int) string { return strings.Repeat("a.", n) + "1" },
		func(n int) string { return "x@" + strings.Repeat("a-.", n) + "c" },
		func(n int) string { return "https://" + strings.Repeat("u", n) + ":" + strings.Repeat("p", n) + "x" },
		func(n int) string { return strings.Repeat("://", n) + "u:p" },
		func(n int) string { return strings.Repeat("ab.", n) + "!" },
	}
	fastest := func(s string) time.Duration {
		best := time.Duration(1<<63 - 1)
		for i := 0; i < 3; i++ {
			t0 := time.Now()
			looksLikeSecret(s)
			if d := time.Since(t0); d < best {
				best = d
			}
		}
		return best
	}
	const n = 5000
	for _, mk := range hostile {
		small, large := mk(n), mk(4*n)
		ts, tl := fastest(small), fastest(large)
		if tl > 2*time.Second { // a backstop far above any runner: only something pathological gets here
			t.Fatalf("%q…: %v at %d bytes", large[:10], tl, len(large))
		}
		// under 0.2 ms the ratio is noise; linear growth keeps the larger input under 10x the smaller (measured 3-5x)
		if ts > 200*time.Microsecond && tl > 10*ts {
			t.Fatalf("%q…: %v at %d bytes but %v at %d: grows faster than linear", large[:10], tl, len(large), ts, len(small))
		}
	}
}
