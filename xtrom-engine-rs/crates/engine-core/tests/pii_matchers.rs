//! The hand-written personal-data matchers (`engine_core::pii`) against the engine's regexes (`engine-inspect`, the
//! same patterns as `xtrom.core`): identical classes on hostile, near-miss and random text.

use engine_core::pii;

struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        let n = u64::try_from(xs.len()).unwrap_or(1);
        xs[usize::try_from(self.next() % n).unwrap_or(0)]
    }
}

fn check(text: &str) {
    let want = engine_inspect::pii_classes(text).unwrap_or_default();
    let got = pii::classes(text.as_bytes());
    assert_eq!(got, want, "text {text:?}");
}

#[test]
fn known_cases() {
    for t in [
        "card 4111 1111 1111 1111 exp 12/29",
        "4111-1111-1111-1112",
        "4111111111111111",
        "x4111111111111111",
        "4111 1111 1111 1111 1",
        "0000 0000 0000 0000",
        "4111 1111 1111 1111 2222 3333",
        "SSN 123-45-6789",
        "SSN 666-45-6789 or 900-12-3456 or 123-00-6789 or 123-45-0000 or 123-45-6789",
        "a123-45-6789",
        "a@x.io b@x.io c@x.io d@x.io e@x.io",
        "a@x.io A@X.IO b@x.io c@x.io d@x.io",
        "a@x.io b@x.io c@x.io d@x.io",
        "first.last+tag@sub.domain.example.co.uk x@y.zz q@w.ee r@t.yy u@i.oo",
        "a@b.c d@e.f g@h.i j@k.l m@n.o",
        "a@b.com.x1 c@d.c0m e@f.g h@i.jk l@m.no",
        "",
    ] {
        check(t);
    }
}

#[test]
fn random_text_from_a_hostile_alphabet() {
    let mut r = Lcg(7);
    let alphabet = [
        "0", "1", "4", "9", " ", "-", ".", "@", "a", "Z", "_", "%", "+", "x", "\n", "é", "6", "5",
        "3",
    ];
    for _ in 0..40_000 {
        let n = usize::try_from(r.next() % 80).unwrap_or(0);
        let text: String = (0..n).map(|_| r.pick(&alphabet)).collect();
        check(&text);
    }
}

#[test]
fn random_near_misses_built_from_tokens() {
    let mut r = Lcg(11);
    let tokens = [
        "4111",
        "1111",
        "4242",
        "0000",
        "1234",
        "5",
        " ",
        "-",
        "  ",
        "123-45-",
        "6789",
        "666",
        "-00-",
        "0000",
        "a",
        "b.c",
        "@",
        "x.io",
        ".",
        "co.uk",
        "example",
        "+tag",
        "first.last",
        "_",
        "%",
        "9",
        "é",
        "A",
        "\n",
    ];
    let mut hits = std::collections::BTreeMap::new();
    for _ in 0..60_000 {
        let n = usize::try_from(r.next() % 24).unwrap_or(0);
        let text: String = (0..n).map(|_| r.pick(&tokens)).collect();
        check(&text);
        for c in pii::classes(text.as_bytes()) {
            *hits.entry(c).or_insert(0u32) += 1;
        }
    }
    // Agreement must cover real matches of every class, not only text that matches nothing.
    for c in ["card", "ssn"] {
        assert!(
            hits.get(c).copied().unwrap_or(0) >= 50,
            "too few {c} matches: {hits:?}"
        );
    }
}

#[test]
fn random_address_lists() {
    // Address fragments, so lists of five or more distinct addresses (and near misses: dots, hyphens, digits and
    // case in the domain, long labels, a TLD that is too short or has a digit) come up often.
    let mut r = Lcg(13);
    let locals = [
        "a",
        "b",
        "Bob",
        "first.last",
        "x_y",
        "q+t",
        "z%9",
        "c-d",
        ".",
        "1",
    ];
    let domains = [
        "x.io",
        "y.co",
        "X.IO",
        "sub.y.example",
        "a-b.cd",
        "c0m.x1",
        "d.e",
        "very.long.chain.of.labels.here.ok",
        "x.toolongtldxxxxxxxxxxxxxxxx",
        "-.ab",
        "q.w",
        "z.example.",
    ];
    let seps = [" ", ", ", ";", "\n", "", " and ", "é"];
    let mut positives = 0u32;
    for _ in 0..40_000 {
        let n = usize::try_from(r.next() % 9).unwrap_or(0);
        let mut text = String::new();
        for _ in 0..n {
            text.push_str(r.pick(&locals));
            if !r.next().is_multiple_of(7) {
                text.push('@');
            }
            text.push_str(r.pick(&domains));
            text.push_str(r.pick(&seps));
        }
        check(&text);
        positives += u32::from(pii::classes(text.as_bytes()).contains(&"emails"));
    }
    assert!(
        positives >= 500,
        "too few address-list matches: {positives}"
    );
}

#[test]
fn long_runs_stay_fast_and_agree() {
    for t in [
        "1".repeat(20_000),
        "1 ".repeat(10_000),
        format!("{}@{}", "a".repeat(5_000), "b.".repeat(5_000)),
        "a@".repeat(8_000),
        "123-45-".repeat(3_000),
    ] {
        let start = std::time::Instant::now();
        check(&t);
        assert!(
            start.elapsed().as_millis() < 2_000,
            "slow on {} bytes",
            t.len()
        );
    }
}
