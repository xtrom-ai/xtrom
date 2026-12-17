//! Personal data in a call's arguments (`xtrom.core.arg_data_classes`), for `Policy::pii_egress`.
//!
//! The decision crate has no third-party dependencies, so the engine's three patterns are matched by hand with the
//! exact semantics of a backtracking regex (leftmost match, greedy repetition tried before fewer, ASCII word
//! boundaries, the search resuming after each match as `re.finditer` does):
//!
//! * ssn   `\b(\d{3})-(\d{2})-(\d{4})\b`, area not 000/666/9xx, group not 00, serial not 0000
//! * card  `\b(?:\d[ -]?){12,18}\d\b`, 13 to 19 digits, not all the same digit, Luhn-valid
//! * emails `[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}`, five or more
//!   distinct addresses (case-insensitive)
//!
//! Every matcher is linear in the text (memoised), and at most `ARG_SCAN_BUDGET` bytes of argument text are read.
//! Tests compare it against `engine-inspect`'s regex detector on random inputs (a dev-dependency only).

use crate::Value;

/// Bytes of argument text scanned (`xtrom.core.ARG_SCAN_BUDGET`).
pub const ARG_SCAN_BUDGET: usize = 16 * 1024;
const EMAIL_BULK: usize = 5;

const fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

const fn is_local(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

const fn is_label(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// The argument text the engine scans: values of non-destination arguments in key order, each cut to what is left
/// of the budget (a cut multi-byte character dropped), joined with newlines.
#[must_use]
pub fn arg_text(args: &[(&str, &Value<'_>)], is_destination: impl Fn(&str) -> bool) -> Vec<u8> {
    let mut sorted: Vec<&(&str, &Value<'_>)> = args.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut scanned = 0usize;
    for (k, v) in sorted {
        if is_destination(k) {
            continue;
        }
        if scanned >= ARG_SCAN_BUDGET {
            break;
        }
        let bytes = v.data.as_bytes();
        let take = bytes.len().min(ARG_SCAN_BUDGET - scanned);
        scanned += take;
        let cut = bytes.get(..take).unwrap_or_default();
        let valid = match core::str::from_utf8(cut) {
            Ok(_) => cut,
            Err(e) => cut.get(..e.valid_up_to()).unwrap_or_default(),
        };
        parts.push(valid);
    }
    parts.join(&b'\n')
}

/// Which classes the text holds, sorted: `card`, `emails`, `ssn`.
#[must_use]
pub fn classes(text: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    if has_card(text) {
        out.push("card");
    }
    if has_bulk_emails(text) {
        out.push("emails");
    }
    if has_ssn(text) {
        out.push("ssn");
    }
    out
}

fn at(t: &[u8], i: usize) -> Option<u8> {
    t.get(i).copied()
}

fn boundary_before(t: &[u8], i: usize) -> bool {
    i == 0 || at(t, i - 1).is_none_or(|b| !is_word(b))
}

fn boundary_after(t: &[u8], end: usize) -> bool {
    at(t, end).is_none_or(|b| !is_word(b))
}

fn digit(t: &[u8], i: usize) -> bool {
    at(t, i).is_some_and(|b| b.is_ascii_digit())
}

fn has_ssn(t: &[u8]) -> bool {
    let shape = |i: usize| {
        (0..3).all(|j| digit(t, i + j))
            && at(t, i + 3) == Some(b'-')
            && (4..6).all(|j| digit(t, i + j))
            && at(t, i + 6) == Some(b'-')
            && (7..11).all(|j| digit(t, i + j))
    };
    let mut i = 0;
    while i + 11 <= t.len() {
        if boundary_before(t, i) && shape(i) && boundary_after(t, i + 11) {
            let (area, group, serial) = (&t[i..i + 3], &t[i + 4..i + 6], &t[i + 7..i + 11]);
            if area != b"000"
                && area != b"666"
                && area[0] != b'9'
                && group != b"00"
                && serial != b"0000"
            {
                return true;
            }
            i += 11; // resume after the match, as finditer does
        } else {
            i += 1;
        }
    }
    false
}

/// `(?:\d[ -]?){12,18}\d\b` from `pos` after `k` repetitions: the end of the first match in backtracking order.
fn card_from(t: &[u8], pos: usize, k: usize, memo: &mut [u32]) -> Option<usize> {
    let slot = pos * 19 + k;
    match memo.get(slot).copied() {
        Some(0) => {}
        Some(e) if e >= 2 => return Some(e as usize - 2),
        _ => return None, // 1 = no match from here (memoised); out of range never happens
    }
    let more = |memo: &mut [u32]| -> Option<usize> {
        if !digit(t, pos) {
            return None;
        }
        if matches!(at(t, pos + 1), Some(b' ' | b'-')) {
            if let Some(e) = card_from(t, pos + 2, k + 1, memo) {
                return Some(e);
            }
        }
        card_from(t, pos + 1, k + 1, memo)
    };
    let found = if k < 12 {
        more(memo)
    } else {
        let again = if k < 18 { more(memo) } else { None };
        again.or_else(|| (digit(t, pos) && boundary_after(t, pos + 1)).then_some(pos + 1))
    };
    if let Some(m) = memo.get_mut(slot) {
        *m = found.map_or(1, |e| u32::try_from(e + 2).unwrap_or(u32::MAX));
    }
    found
}

fn luhn(d: &[u8]) -> bool {
    let mut total = 0u32;
    for (i, &c) in d.iter().rev().enumerate() {
        let mut n = u32::from(c - b'0');
        if i % 2 == 1 {
            n = if n > 4 { n * 2 - 9 } else { n * 2 };
        }
        total += n;
    }
    total.is_multiple_of(10)
}

fn has_card(t: &[u8]) -> bool {
    let mut memo = vec![0u32; (t.len() + 3) * 19];
    let mut i = 0;
    while i < t.len() {
        if digit(t, i) && boundary_before(t, i) {
            if let Some(end) = card_from(t, i, 0, &mut memo) {
                let d: Vec<u8> = t[i..end]
                    .iter()
                    .copied()
                    .filter(u8::is_ascii_digit)
                    .collect();
                if (13..=19).contains(&d.len()) && d.iter().any(|&c| c != d[0]) && luhn(&d) {
                    return true;
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    false
}

fn run(t: &[u8], from: usize, ok: fn(u8) -> bool, cap: usize) -> usize {
    let mut n = 0;
    while n < cap && at(t, from + n).is_some_and(ok) {
        n += 1;
    }
    n
}

/// `(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}` from `q` after `g` middle labels: the end, in backtracking order.
fn domain_rest(
    t: &[u8],
    q: usize,
    g: usize,
    memo: &mut Vec<(usize, usize, Option<usize>)>,
) -> Option<usize> {
    if let Some(&(_, _, r)) = memo.iter().find(|(mq, mg, _)| *mq == q && *mg == g) {
        return r;
    }
    let mut found = None;
    if at(t, q) == Some(b'.') {
        if g < 8 {
            let m = run(t, q + 1, is_label, 63);
            for len in (1..=m).rev() {
                if let Some(e) = domain_rest(t, q + 1 + len, g + 1, memo) {
                    found = Some(e);
                    break;
                }
            }
        }
        if found.is_none() {
            let tld = run(t, q + 1, |b| b.is_ascii_alphabetic(), 24);
            if tld >= 2 {
                found = Some(q + 1 + tld);
            }
        }
    }
    memo.push((q, g, found));
    found
}

fn email_at(t: &[u8], s: usize) -> Option<usize> {
    let local = run(t, s, is_local, 64);
    if local == 0 || at(t, s + local) != Some(b'@') {
        return None; // a shorter local part would end on a local character, never on '@'
    }
    let p = s + local + 1;
    let mut memo = Vec::new();
    let first = run(t, p, is_label, 63);
    (1..=first)
        .rev()
        .find_map(|len| domain_rest(t, p + len, 0, &mut memo))
}

fn has_bulk_emails(t: &[u8]) -> bool {
    let mut seen: Vec<Vec<u8>> = Vec::new();
    let mut s = 0;
    while s < t.len() {
        if let Some(end) = email_at(t, s) {
            let addr = t[s..end].to_ascii_lowercase();
            if !seen.contains(&addr) {
                seen.push(addr);
                if seen.len() >= EMAIL_BULK {
                    return true;
                }
            }
            s = end;
        } else {
            s += 1;
        }
    }
    false
}

/// The strictest action the policy sets for the classes present: 0 allow, 1 `step_up`, 2 block. A class with no
/// entry allows; an entry that isn't a known action blocks (`xtrom.core.pii_egress_verdict`). With repeated keys the
/// last one counts, as a JSON object read into a map.
#[must_use]
pub fn verdict(policy: &[(String, String)], classes: &[&str]) -> u8 {
    let mut worst = 0u8;
    for c in classes {
        if let Some((_, v)) = policy.iter().rev().find(|(k, _)| k == c) {
            let r = match v.as_str() {
                "allow" => 0,
                "step_up" => 1,
                _ => 2,
            };
            worst = worst.max(r);
        }
    }
    worst
}
