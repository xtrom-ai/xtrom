package main

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The prompt scan (dlp.go): what each class finds, what it must not find, and how masking rewrites a prompt.

func TestDLPFindsEachClassAndNotItsLookalikes(t *testing.T) {
	dicts, err := compileDictionaries([]policyDictionary{{Name: "codenames", Action: "mask", Terms: []string{"Project Apollo", "Apollo", "Zürich-7"}}})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, text string
		want       []string // the classes found, in text order
	}{
		{"aws key id", "key AKIAIOSFODNN7EXAMPLE here", []string{"secrets"}},
		{"github token", "use ghp_0123456789abcdefghijABCDEFGHIJ", []string{"secrets"}},
		{"openai project key", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx", []string{"secrets"}},
		{"private key block", "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----", []string{"secrets"}},
		{"credentials in a url", "connect to postgres://admin:hunter2pass@db.internal:5432/app", []string{"secrets"}},
		{"secret-looking assignment", "password=Xk9#mQ2vLp7zR", []string{"secrets"}},
		{"assignment in prose is not a secret", "the api key: please explain how it rotates", nil},
		{"word token is not a secret", "token: placeholder-value", nil},
		{"commit hash is not a secret", "fixed in 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39", nil},
		{"uuid is not a secret", "request 123e4567-e89b-12d3-a456-426614174000 failed", nil},
		{"card", "card 4111 1111 1111 1111 exp 12/29", []string{"card"}},
		{"card failing luhn", "order 4111 1111 1111 1112", nil},
		{"ssn", "SSN 123-45-6789", []string{"ssn"}},
		{"invalid ssn area", "ref 000-12-3456 and 666-12-3456", nil},
		{"iban spaced", "pay GB82 WEST 1234 5698 7654 32 today", []string{"iban"}},
		{"iban compact", "DE89370400440532013000", []string{"iban"}},
		{"iban with a bad check", "GB82 WEST 1234 5698 7654 33", nil},
		{"iban of the wrong length", "GB82WEST123456987654", nil},
		{"international phone", "call +44 20 7946 0958", []string{"phone"}},
		{"north american phone", "or (415) 555-0132", []string{"phone"}},
		{"bare digits are not a phone", "order 4155550132 shipped", nil},
		{"email", "write to jane.doe@corp.example", []string{"emails"}},
		{"dictionary term, any case, longest first", "about project apollo and apollo again", []string{"codenames", "codenames"}},
		{"dictionary term inside a word is not a match", "apollonian sounds", nil},
		{"non-ascii term with whole-word bounds", "office Zürich-7, not Zürich-70", []string{"codenames"}},
		{"secret wins over a card in the same span", "token=4111111111111111Xk9#", []string{"secrets"}},
	}
	for _, c := range cases {
		var got []string
		for _, s := range dlpFind(c.text, dicts) {
			got = append(got, s.class)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %q → %v, want %v", c.name, c.text, got, c.want)
		}
	}
}

func TestDLPMasksWithStablePlaceholdersAndBlocksSecretsByDefault(t *testing.T) {
	p := dlpPolicy{classes: map[string]string{"card": "mask", "emails": "mask"}}
	texts := []string{"refund 4111 1111 1111 1111 to jane@corp.example", "again 4111-1111-1111-1111? no: 5500 0000 0000 0004; cc jane@corp.example"}
	out, res := dlpScan(texts, p)
	if res.verdict != "mask" {
		t.Fatalf("masked, not blocked: %+v", res)
	}
	if out[0] != "refund [CARD-1] to [EMAIL-1]" {
		t.Fatalf("placeholders: %q", out[0])
	}
	if out[1] != "again [CARD-2]? no: [CARD-3]; cc [EMAIL-1]" {
		t.Fatalf("the same address keeps its number; a differently written card is another value: %q", out[1])
	}
	if res.masked["card"] != 3 || res.found["emails"] != 2 {
		t.Fatalf("counts: %+v", res)
	}
	// Secrets block when the policy says nothing; an explicit choice wins.
	if _, r := dlpScan([]string{"key AKIAIOSFODNN7EXAMPLE"}, dlpPolicy{}); r.verdict != "block" || !reflect.DeepEqual(r.blockBy, []string{"secrets"}) {
		t.Fatalf("a secret is blocked by default: %+v", r)
	}
	if o, r := dlpScan([]string{"key AKIAIOSFODNN7EXAMPLE"}, dlpPolicy{classes: map[string]string{"secrets": "mask"}}); r.verdict != "mask" || o[0] != "key [SECRET-1]" {
		t.Fatalf("masking secrets when chosen: %q %+v", o[0], r)
	}
	// Other classes pass unchanged by default, and are still counted.
	if o, r := dlpScan([]string{"call +44 20 7946 0958"}, dlpPolicy{}); r.verdict != "allow" || o[0] != "call +44 20 7946 0958" || r.found["phone"] != 1 {
		t.Fatalf("allowed by default: %q %+v", o[0], r)
	}
	// Block wins over mask in one prompt.
	if _, r := dlpScan([]string{"4111 1111 1111 1111 and AKIAIOSFODNN7EXAMPLE"}, p); r.verdict != "block" {
		t.Fatalf("a blocked class blocks the prompt even when another is masked: %+v", r)
	}
}

func TestDLPDictionariesAreBounded(t *testing.T) {
	for _, bad := range [][]policyDictionary{
		{{Name: "Bad Name", Action: "mask", Terms: []string{"x1"}}},
		{{Name: "card", Action: "mask", Terms: []string{"x1"}}}, // a built-in class name
		{{Name: "a", Action: "redact", Terms: []string{"x1"}}},
		{{Name: "a", Action: "mask", Terms: []string{"x"}}},     // too short
		{{Name: "a", Action: "mask", Terms: []string{"-dash"}}}, // must start with a letter or digit
		{{Name: "a", Action: "mask", Terms: []string{strings.Repeat("y", 65)}}},
		{{Name: "a", Action: "mask", Terms: []string{"ok1"}}, {Name: "a", Action: "mask", Terms: []string{"ok2"}}},
	} {
		if _, err := compileDictionaries(bad); err == nil {
			t.Fatalf("refused: %+v", bad)
		}
	}
	many := make([]string, dlpMaxTerms+1)
	for i := range many {
		many[i] = "term" + strings.Repeat("z", i%5) + string(rune('a'+i%26))
	}
	if _, err := compileDictionaries([]policyDictionary{{Name: "big", Action: "mask", Terms: many}}); err == nil {
		t.Fatal("more terms than the cap is refused")
	}
	// Terms are literal: regex characters match themselves, never as a pattern.
	d, err := compileDictionaries([]policyDictionary{{Name: "lit", Action: "block", Terms: []string{"a.b*c"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := dlpFind("axbbbc and a.b*c", d); len(got) != 1 || got[0].start != 11 {
		t.Fatalf("a literal term: %+v", got)
	}
}

// No unscanned tail: a secret after a megabyte of padding is still found.
func TestDLPScansTheWholeText(t *testing.T) {
	padded := strings.Repeat("lorem ipsum ", 200_000) + "AKIAIOSFODNN7EXAMPLE"
	if _, r := dlpScan([]string{padded}, dlpPolicy{}); r.verdict != "block" {
		t.Fatalf("a secret past 2 MB of padding is still blocked: %+v", r)
	}
}

func TestIBANCheck(t *testing.T) {
	for _, ok := range []string{"GB82WEST12345698765432", "DE89370400440532013000", "FR1420041010050500013M02606", "NL91ABNA0417164300"} {
		if !ibanValid(ok) {
			t.Fatalf("valid: %s", ok)
		}
	}
	for _, bad := range []string{"GB82WEST12345698765433", "XX82WEST12345698765432", "GB82WEST1234569876543", "DE89 3704 0044 0532 0130 01"} {
		if ibanValid(bad) {
			t.Fatalf("invalid: %s", bad)
		}
	}
}

// The policy cache carries the prompt settings to the guard, and refuses a bundle whose dictionaries don't validate
// (the policy in force stays, rather than a scan missing terms the customer listed).
func TestDLPPolicyCacheAppliesAndRefuses(t *testing.T) {
	good := `{"policy":{"tenant":"demo","agent":"svc-support","version":2,"capabilities":["send_email"],"env":"prod",
		"prompt_dlp":{"card":"mask","secrets":"allow","phone":"shred"},
		"dlp_dictionaries":[{"name":"codenames","action":"block","terms":["Project Apollo"]}],
		"untrusted_user_content":"after_first"}}`
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(good)) }))
	defer cp.Close()
	c, err := NewPolicyCache(cp.URL, "demo", "svc-support", "Bearer x", time.Minute, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tun := c.Tuning()
	if tun.dlp.action("card") != "mask" || tun.dlp.action("secrets") != "allow" || tun.dlp.action("phone") != "block" ||
		tun.dlp.action("codenames") != "block" || tun.untrustedUser != "after_first" {
		t.Fatalf("applied, an unknown action blocking: %+v", tun.dlp)
	}
	bad := strings.Replace(good, `"terms":["Project Apollo"]`, `"terms":["x"]`, 1)
	if err := c.apply([]byte(bad), time.Now()); err == nil || !strings.Contains(err.Error(), "dlp_dictionaries") {
		t.Fatalf("a bad dictionary refuses the bundle: %v", err)
	}
	if c.Tuning().dlp.action("codenames") != "block" {
		t.Fatal("the policy in force stays")
	}
}
