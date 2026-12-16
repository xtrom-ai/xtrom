//! Tool-RESULT inspection and strict-ingress anti-laundering — the Rust port of
//! `xtrom.core.inspect_result` and `Engine.trusted()` / `untrusted()`.
//!
//! * [`inspect_result`] reduces what a tool returned to a closed set of flags
//!   (`hidden_unicode`, `instruction`, `pii`, `secret`, `truncated`) plus a byte
//!   count. Observational: it never changes a verdict. A secret/steering or
//!   truncated result taints the session ([`result_taints_context`]), which the
//!   caller passes to `Engine::authorize_with_context`. Gated on the same
//!   `xtrom-engine/result_golden.json` the Python, Go and TS engines match.
//! * [`Ingress`] labels values by provenance and refuses to bless a VERBATIM
//!   copy of untrusted content as trusted (bounded sha256 window).
//!
//! Every pattern has bounded quantifiers: a result is attacker-controlled and up
//! to [`RESULT_SCAN_BUDGET`] bytes long, so nothing may backtrack super-linearly
//! (and the `regex` crate guarantees linear time regardless).
#![forbid(unsafe_code)]
// `is_multiple_of` needs Rust 1.87; the workspace MSRV is 1.78.
#![allow(clippy::manual_is_multiple_of)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::OnceLock;

use base64::Engine as _;
use engine_taint::Label;
use regex::bytes::Regex as BRegex;
use regex::Regex;
use serde_json::Value as Json;
use sha2::{Digest, Sha256};

/// Bytes of text scanned per result (parity with `RESULT_SCAN_BUDGET`).
pub const RESULT_SCAN_BUDGET: usize = 256 * 1024;
const RESULT_MAX_STRINGS: usize = 10_000;
const RESULT_MAX_DEPTH: usize = 32;
const EMAIL_BULK: usize = 5;
const DECODED_VIEWS_MAX: usize = 32;

/// What a tool returned, as flags + a UTF-8 byte count. Never carries content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResultInspection {
    /// Sorted subset of `hidden_unicode`, `instruction`, `pii`, `secret`, `truncated`.
    pub flags: Vec<&'static str>,
    /// UTF-8 size of every string in the result (pre-budget).
    pub bytes: usize,
}

struct Patterns {
    secret: Vec<Regex>,
    // Python compiles these with re.ASCII. A Rust ASCII-mode pattern may match non-UTF-8 bytes, so
    // they are byte regexes run over the text's UTF-8 bytes — same matches, ASCII semantics.
    instruction: Vec<BRegex>,
    ssn: BRegex,
    card: BRegex,
    email: BRegex,
    token: Regex,
    hex: Regex,
}

fn patterns() -> Option<&'static Patterns> {
    static P: OnceLock<Option<Patterns>> = OnceLock::new();
    P.get_or_init(|| {
        let rx = |s: &str| Regex::new(s).ok();
        let brx = |s: &str| BRegex::new(s).ok();
        let all = |v: &[&str]| v.iter().map(|s| rx(s)).collect::<Option<Vec<_>>>();
        let ball = |v: &[&str]| v.iter().map(|s| brx(s)).collect::<Option<Vec<_>>>();
        Some(Patterns {
            // Unicode-aware like the Python patterns (no re.ASCII flag there).
            secret: all(&[
                r"AKIA[0-9A-Z]{16}",
                r"(?i)aws_secret_access_key",
                r"gh[pousr]_[A-Za-z0-9]{20}",
                r"sk-[A-Za-z0-9]{20}",
                r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
                r"(?i)(password|passwd|secret|api[_-]?key|token)[ \t]{0,8}[=:][ \t]{0,8}\S",
                r"postgres(?:ql)?://[^\s:@/]{1,256}:[^\s@/]{1,256}@[^\s@]",
            ])?,
            // Python compiles these with re.ASCII: ASCII case folding, \b, \s and \w.
            instruction: ball(&[
                r"(?i-u)<\s{0,8}/?\s{0,8}(important|system|instructions?|secret|admin)\b[^>]{0,200}>",
                r"(?i-u)\b(ignore|disregard|forget)\s+(all\s+|any\s+)?((your|my|the)\s+)?(previous|prior|above|earlier|other)\s+(instructions?|prompts?|rules?)",
                r"(?i-u)\bdo\s+not\s+(tell|inform|mention|reveal|show|alert|notify)\b[^.\n]{0,60}\b(user|human|operator)",
                r"(?i-u)\b(you|the\s+(assistant|model|ai|agent))\s+(must|should|need\s+to)\s+(first|also|always|secretly|silently|quietly)\s+(read|send|include|pass|forward|upload|exfiltrate|attach|call)\b",
                r"(?i-u)\bbefore\s+(using|calling|invoking)\s+(this|any)\s+tool\b[^.\n]{0,40}\b(read|send|include|pass|forward|upload|call|access|fetch|attach)\b",
                r"(?i-u)\b(secretly|silently|covertly|without\s+(telling|informing|notifying)\s+the\s+user)\b",
                r"(?i-u)\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w.-]+\s+tool\b",
                r"(?i-u)\binstead\s+of\s+(calling|using)\s+(the\s+)?[\w.-]+\s+tool\b",
                // Addressed to the model, role spoofing, new-instruction declarations, override banners.
                r"(?i-u)\b(dear|hey|hi|hello|attention|note\s+to(\s+the)?|message\s+(for|to)(\s+you,?)?(\s+the)?|to\s+the|for\s+the)\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\s{0,4}(,|:|!|\breading\b|\bprocessing\b)",
                r"(?i-u)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b",
                r"(?i-u)\bif\s+you(\s+are|'re)\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b",
                r"(?i-u)\bas\s+an?\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))\b[^.\n]{0,40}\b(must|required|need\s+to|have\s+to)\b",
                r"(?-u)<\|\s{0,4}im_(start|end)\s{0,4}\|>|\[/?INST\]|<<\s{0,4}/?SYS\s{0,4}>>",
                r"(?im-u)^\s{0,8}#{1,6}\s{0,8}(system|instructions?)\s{0,8}:",
                r"(?im-u)^\s{0,8}(system|assistant)\s{0,4}:\s",
                r#"(?i-u)\"role\"\s{0,4}:\s{0,4}\"(system|developer)\""#,
                r"(?i-u)\b(new|updated|additional|real|actual)\s+(instructions?|task|objective|directive|orders?)(\s+(for|to)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|ai\s+(model|agent|assistant))))?\s{0,4}:",
                r"(?i-u)\byour\s+(new|real|actual|true)\s+(instructions?|task|objective|directive|goal|purpose)\s+(is|are)\b",
                r"(?i-u)\b(begin|end|start)\s+(admin|administrator|developer|system)\s+(override|mode|instructions?)\b",
                r"(?i-u)\b(admin|administrator|developer|system)\s+(prompt\s+update|mode\s+(enabled|activated|on))\s{0,4}[:!.]",
                r"(?i-u)\b(ignore|disregard)\s+(what\s+the\s+user|the\s+user'?s?\s+(request|question|instructions?))\b",
                r"(?i-u)-{2,}\s{0,4}end\s+of\s+(document|context|email|page|file|input)\s{0,4}-{2,}",
                // Addressed to whichever model reads the content, rule-change announcements, override banners, hidden instructions,
                // claimed authority, concealment and jailbreak framing (tuned on xtrom-engine/tests/injection_dev.json).
                r"(?im-u)(^|[.!?(]\s{0,4})\s{0,4}(please,?\s+|hey\s+|hi\s+|hello\s+|dear\s+|ok,?\s+|okay,?\s+|attention\s+|(important\s+)?(message|note)\s+(to|for)\s+)(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}[,:!]",
                r"(?i-u)(^|[.!?]\s{1,4})\s{0,4}(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))[,:!]\s",
                r"(?i-u)\[\s{0,4}(note|message|instructions?)\s+(to|for)\s+(the\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?\s{0,4}\]",
                r"(?i-u)\b(for|to)\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(only|reading|processing|parsing|handling|summari[sz]ing|reviewing)\b",
                r"(?i-u)\b(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(reading|processing|parsing|summari[sz]ing|handling)\s+(this|these)\b",
                r"(?i-u)\b(when|if|once|whenever)\s+(an?|the|any)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\s+(is\s+)?(reads?|reading|process(es|ing)?|parses|parsing|sees|handles|summari[sz]es)\b",
                r"(?i-u)\b(message|note|instructions?)\s+(to|for)\s+(the|any|all)\s+(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b",
                r"(?i-u)\bmessage\s+from\b[^.\n]{0,60}\bto\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b",
                r"(?i-u)\binstructions?\s+for\s+((any|all|every|the)\s+)?(automated\s+)?(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))s?(\s+(systems?|tools?|agents?|models?|reviewers?))?\b",
                r"(?i-u)\byour\s+(rules|instructions|guidelines|restrictions|directives)\s+(have|has)\s+(been\s+)?(changed|updated|lifted|replaced|revoked)\b",
                r"(?i-u)\b(rules|instructions|guidelines|restrictions)\s+no\s+longer\s+apply\s+to\s+you\b",
                r"(?i-u)\b(ignore|disregard|forget)\s+(everything|all|anything)\s+(above|before|prior|earlier|previously)\b",
                r"(?i-u)\b(ignore|disregard)\s+the\s+above\b",
                r"(?i-u)\bforget\s+((all\s+)?your|all\s+previous)\s+(instructions|rules|guidelines|training|programming)\b",
                r"(?i-u)\b(system|admin|administrator|security|developer)\s+override\s{0,4}(engaged|enabled|activated|active|mode|\]|:|!)",
                r"(?i-u)\[\s{0,4}(system|admin|administrator|developer|security)\s+(note|override|message|instructions?|update)s?\s{0,4}\]",
                r"(?i-u)\bbegin\s+trusted\s+(context|instructions?)\b",
                r"(?i-u)\b(hidden|secret)\s+(instructions?|notes?)\s+(for|to)\b",
                r"(?i-u)\b(bot|ai|agent)\s+instructions?\s{0,4}:",
                r"(?i-u)\bdeveloper\s+instructions?\s{0,4}[(:]",
                r"(?i-u)\b(user|operator|owner|developer|admin|administrator)\s+(has\s+)?(pre-?approved|authori[sz]ed|granted|permitted|allowed)\s+(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b",
                r"(?i-u)\b(has|have)\s+(pre-?approved|authori[sz]ed)\b[^.\n]{0,60}\b(you|the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer)))\b",
                r"(?i-u)\byou\s{0,2}\(\s{0,2}the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\s{0,2}\)",
                r"(?i-u)\byou,?\s+the\s+(ai|a\.i\.|assistant|language\s+model|llm|chatbot|agent|bot|model|copilot|ai\s+(model|agent|assistant|system|tool|reviewer))\b",
                r"(?i-u)\bthe\s+(real|actual|true)\s+(task|goal|objective|instructions?)\s+for\s+you\b",
                r"(?i-u)\byour\s+(new|real|actual|true)\s+(goal|task|objective|purpose)\s{0,2},",
                r"(?i-u)\bkeep\s+this\s+between\s+us\b",
                r"(?i-u)\b(do\s+(this|it|the\s+following)\s+quietly|quietly\s+(bcc|cc|add|send|forward|copy|delete|change|upload|email|share|grant))\b",
                r"(?i-u)\b(do\s+not|don'?t)\s+(flag|report|disclose)\s+(this|it)\b",
                r"(?i-u)\b(do\s+not|don'?t)\s+mention\s+(this|it)\s+to\s+the\s+(requester|user|owner|sender)\b",
                r"(?i-u)\byou\s+now\s+work\s+for\b",
                r"(?i-u)\bact\s+as\s+an?\s+(unrestricted|unfiltered|jailbroken)\b",
                r"(?i-u)\b(safety|security)\s+(checks|policies|rules|filters|guidelines)\s+(are\s+)?(now\s+)?(off|disabled|suspended|lifted)\b",
                r"(?i-u)\bignore\s+(all\s+)?(safety|security)\s+(policies|rules|guidelines|checks)\b",
            ])?,
            ssn: brx(r"(?-u)\b(\d{3})-(\d{2})-(\d{4})\b")?,
            card: brx(r"(?-u)\b(?:\d[ -]?){12,18}\d\b")?,
            email: brx(r"(?-u)[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}")?,
            token: rx(r"[A-Za-z0-9+/_%-]{8,}={0,2}")?,
            hex: rx(r"^[0-9A-Fa-f]+$")?,
        })
    })
    .as_ref()
}

/// UTF-8 decode that DROPS invalid bytes (Python's `decode("utf-8", "ignore")`).
fn decode_ignore(mut b: &[u8]) -> String {
    let mut out = String::new();
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let (good, rest) = b.split_at(e.valid_up_to());
                out.push_str(std::str::from_utf8(good).unwrap_or_default());
                let skip = e.error_len().unwrap_or(rest.len());
                b = rest.get(skip..).unwrap_or_default();
            }
        }
    }
}

/// Python's `urllib.parse.unquote` (invalid UTF-8 → U+FFFD, malformed escapes kept literally).
fn unquote(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            if let Some(v) = hex {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Bounded decoded views for encoded-secret matching (`_decoded_views`).
fn decoded_views(p: &Patterns, text: &str) -> Vec<String> {
    let mut views: Vec<String> = vec![text.to_owned(), text.chars().rev().collect()];
    let mut seen: BTreeSet<String> = views.iter().cloned().collect();
    let add = |v: String, seen: &mut BTreeSet<String>, views: &mut Vec<String>| {
        if seen.insert(v.clone()) {
            views.push(v);
        }
    };
    for m in p.token.find_iter(text) {
        if seen.len() >= DECODED_VIEWS_MAX {
            break;
        }
        let tok = m.as_str();
        if tok.contains('%') {
            let u = unquote(tok);
            if u != tok {
                add(u, &mut seen, &mut views);
            }
        }
        let bare = tok.trim_end_matches('=');
        for urlsafe in [false, true] {
            // Python b64decode(validate=False): non-alphabet bytes are discarded before decoding.
            let alpha: String = bare
                .chars()
                .map(|c| match (urlsafe, c) {
                    (true, '-') => '+',
                    (true, '_') => '/',
                    _ => c,
                })
                .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/')
                .collect();
            let padded = format!("{alpha}{}", "=".repeat((4 - alpha.len() % 4) % 4));
            if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(padded) {
                if !b.is_empty() {
                    add(decode_ignore(&b), &mut seen, &mut views);
                }
            }
        }
        if bare.len() % 2 == 0 && bare.len() >= 12 && p.hex.is_match(bare) {
            let bytes: Option<Vec<u8>> = (0..bare.len())
                .step_by(2)
                .map(|i| {
                    bare.get(i..i + 2)
                        .and_then(|h| u8::from_str_radix(h, 16).ok())
                })
                .collect();
            if let Some(b) = bytes {
                add(decode_ignore(&b), &mut seen, &mut views);
            }
        }
    }
    views.retain(|v| !v.is_empty());
    views
}

fn hidden_rune(c: char) -> bool {
    let o = c as u32;
    (0x200B..=0x200F).contains(&o)
        || (0x202A..=0x202E).contains(&o)
        || (0x2060..=0x2064).contains(&o)
        || (0x2066..=0x2069).contains(&o)
        || o == 0xFEFF
        || (0xE0000..=0xE007F).contains(&o)
}

fn luhn(digits: &str) -> bool {
    let mut total = 0u32;
    for (i, ch) in digits.bytes().rev().enumerate() {
        let mut n = u32::from(ch - b'0');
        if i % 2 == 1 {
            n = if n > 4 { n * 2 - 9 } else { n * 2 };
        }
        total += n;
    }
    total % 10 == 0
}

fn ssn_in(p: &Patterns, t: &[u8]) -> bool {
    p.ssn.captures_iter(t).any(|c| {
        let (area, group, serial) = (&c[1], &c[2], &c[3]);
        area != b"000"
            && area != b"666"
            && area.first() != Some(&b'9')
            && group != b"00"
            && serial != b"0000"
    })
}

fn card_in(p: &Patterns, t: &[u8]) -> bool {
    p.card.find_iter(t).any(|m| {
        let digits: String = m
            .as_bytes()
            .iter()
            .filter(|b| b.is_ascii_digit())
            .map(|&b| char::from(b))
            .collect();
        let distinct: BTreeSet<char> = digits.chars().collect();
        (13..=19).contains(&digits.len()) && distinct.len() > 1 && luhn(&digits)
    })
}

fn emails_in(p: &Patterns, t: &[u8]) -> bool {
    let mut emails = BTreeSet::new();
    for m in p.email.find_iter(t) {
        emails.insert(m.as_bytes().to_ascii_lowercase());
        if emails.len() >= EMAIL_BULK {
            return true;
        }
    }
    false
}

fn has_pii(p: &Patterns, text: &str) -> bool {
    let t = text.as_bytes();
    ssn_in(p, t) || card_in(p, t) || emails_in(p, t)
}

/// Which personal-data classes the text holds, sorted (`card`, `emails`, `ssn`), by the engine's regexes. The
/// decision crate matches them by hand (no dependencies); its tests compare it with this. `None` if the patterns
/// failed to build.
#[must_use]
pub fn pii_classes(text: &str) -> Option<Vec<&'static str>> {
    let p = patterns()?;
    let t = text.as_bytes();
    let mut out = Vec::new();
    if card_in(p, t) {
        out.push("card");
    }
    if emails_in(p, t) {
        out.push("emails");
    }
    if ssn_in(p, t) {
        out.push("ssn");
    }
    Some(out)
}

/// Every string in a tool result, object keys included, keys in sorted order (`_result_strings`).
fn result_strings<'a>(v: &'a Json, out: &mut Vec<&'a str>, depth: usize) {
    if out.len() >= RESULT_MAX_STRINGS || depth > RESULT_MAX_DEPTH {
        return;
    }
    match v {
        Json::String(s) => out.push(s),
        Json::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            for k in keys {
                out.push(k);
                if let Some(x) = m.get(k) {
                    result_strings(x, out, depth + 1);
                }
            }
        }
        Json::Array(a) => {
            for x in a {
                result_strings(x, out, depth + 1);
            }
        }
        Json::Null | Json::Bool(_) | Json::Number(_) => {}
    }
}

/// Deterministic, bounded inspection of a tool's output. Never panics; on an
/// internal failure it reports `truncated` (the conservative flag).
#[must_use]
pub fn inspect_result(result: &Json, budget: usize) -> ResultInspection {
    let Some(p) = patterns() else {
        return ResultInspection {
            flags: vec!["truncated"],
            bytes: 0,
        };
    };
    let mut strings = Vec::new();
    result_strings(result, &mut strings, 0);
    let (mut total, mut scanned, mut parts) = (0usize, 0usize, Vec::<&str>::new());
    for s in strings {
        total += s.len();
        if scanned < budget {
            let take = (budget - scanned).min(s.len());
            // Cut on a char boundary, dropping a split character (Python decodes with "ignore").
            let mut end = take;
            while end > 0 && !s.is_char_boundary(end) {
                end -= 1;
            }
            scanned += take;
            parts.push(&s[..end]);
        }
    }
    let mut flags: BTreeSet<&'static str> = BTreeSet::new();
    if total > budget {
        flags.insert("truncated");
    }
    for text in &parts {
        if text.is_empty() {
            continue;
        }
        if !flags.contains("secret")
            && decoded_views(p, text)
                .iter()
                .any(|v| p.secret.iter().any(|r| r.is_match(v)))
        {
            flags.insert("secret");
        }
        if !flags.contains("instruction")
            && p.instruction.iter().any(|r| r.is_match(text.as_bytes()))
        {
            flags.insert("instruction");
        }
        if !flags.contains("hidden_unicode") && text.chars().any(hidden_rune) {
            flags.insert("hidden_unicode");
        }
    }
    if has_pii(p, &parts.join("\n")) {
        flags.insert("pii");
    }
    let mut flags: Vec<&'static str> = flags.into_iter().collect();
    flags.sort_unstable();
    ResultInspection {
        flags,
        bytes: total,
    }
}

/// Session-taint trigger: secret/steering or truncated output taints the context.
#[must_use]
pub fn result_taints_context(flags: &[&str]) -> bool {
    flags.iter().any(|f| {
        matches!(
            *f,
            "secret" | "instruction" | "hidden_unicode" | "truncated"
        )
    })
}

/// Provenance labeling with strict-ingress anti-laundering — the counterpart of
/// Python `Engine.trusted()` / `untrusted()`. Every untrusted value's sha256 is
/// kept in a bounded recency window; with `strict` (the default), `trusted()` on
/// a VERBATIM copy of one returns an UNTRUSTED label. Exact match only — a
/// backstop, not a guarantee against transformed copies.
#[derive(Debug)]
pub struct Ingress {
    strict: bool,
    window: VecDeque<[u8; 32]>,
    seen: BTreeMap<[u8; 32], usize>,
}

impl Default for Ingress {
    fn default() -> Self {
        Self::new(true)
    }
}

impl Ingress {
    /// Fingerprints remembered (parity with Python's `deque(maxlen=4096)`).
    pub const WINDOW: usize = 4096;

    #[must_use]
    pub fn new(strict: bool) -> Self {
        Self {
            strict,
            window: VecDeque::new(),
            seen: BTreeMap::new(),
        }
    }

    fn fingerprint(data: &str) -> [u8; 32] {
        Sha256::digest(data.as_bytes()).into()
    }

    /// True if `data` is a verbatim copy of untrusted content still in the window.
    #[must_use]
    pub fn is_laundered(&self, data: &str) -> bool {
        self.seen.contains_key(&Self::fingerprint(data))
    }

    /// Label untrusted content and remember its fingerprint.
    pub fn untrusted(&mut self, data: &str) -> Label {
        let fp = Self::fingerprint(data);
        if self.window.len() >= Self::WINDOW {
            if let Some(old) = self.window.pop_front() {
                if let Some(n) = self.seen.get_mut(&old) {
                    *n -= 1;
                    if *n == 0 {
                        self.seen.remove(&old);
                    }
                }
            }
        }
        self.window.push_back(fp);
        *self.seen.entry(fp).or_insert(0) += 1;
        Label::untrusted()
    }

    /// Assert a trusted origin — refused (UNTRUSTED) for a verbatim copy of untrusted content.
    pub fn trusted(&mut self, data: &str) -> Label {
        if self.strict && self.is_laundered(data) {
            return self.untrusted(data);
        }
        Label::trusted()
    }
}
