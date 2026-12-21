//! Host strings read the way the four Xtrom engines must agree on: IPv4 in the forms HTTP clients accept
//! (shortened, hex, octal, one number), IPv6 with IPv4 carried inside it, and cloud instance-metadata
//! destinations. Mirrors `xtrom.core` (`_ipv4_int`, `_v6_hextets`, `_embedded_v4`, `is_cloud_metadata`)
//! character for character; `fuzz_golden.json` gates the parity.
//!
//! Written out by hand rather than with `std::net` on purpose: each language's standard parser accepts and
//! rejects different strings, and a decision must not depend on which runtime made it.

const HEX: &str = "0123456789abcdefABCDEF";

fn digit_val(c: char) -> u64 {
    u64::from(c.to_digit(16).unwrap_or(0))
}

/// The IPv4 address a host string names, read like the WHATWG URL parser and `inet_aton`: one to four
/// dot-separated parts, each decimal, `0x` hex or `0`-prefixed octal, the last part filling the remaining bytes.
pub(crate) fn ipv4(h: &str) -> Option<u64> {
    if h.is_empty() || h.chars().count() > 64 {
        return None;
    }
    let parts: Vec<&str> = h.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let mut nums: Vec<u64> = Vec::with_capacity(4);
    for p in parts {
        let (digits, base, ok) = if p.starts_with("0x") || p.starts_with("0X") {
            (&p[2..], 16, HEX)
        } else if p.len() > 1 && p.starts_with('0') {
            (&p[1..], 8, "01234567")
        } else {
            if p.is_empty() {
                return None;
            }
            (p, 10, "0123456789")
        };
        let mut n: u64 = 0;
        for c in digits.chars() {
            if !ok.contains(c) {
                return None;
            }
            n = n * base + digit_val(c);
            if n > 0xFFFF_FFFF {
                return None;
            }
        }
        nums.push(n);
    }
    let last = nums.pop()?;
    if nums.iter().any(|&n| n > 255) || last >= 1u64 << (8 * (4 - nums.len())) {
        return None;
    }
    let mut out = last;
    for (i, n) in nums.iter().enumerate() {
        out += n << (8 * (3 - i));
    }
    Some(out)
}

/// A strict dotted quad (no leading zeros): the only IPv4 form allowed inside IPv6.
fn dotted_v4(s: &str) -> Option<u64> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u64 = 0;
    for p in parts {
        if p.is_empty()
            || p.len() > 3
            || !p.chars().all(|c| c.is_ascii_digit())
            || (p.len() > 1 && p.starts_with('0'))
        {
            return None;
        }
        let n: u64 = p.parse().ok()?;
        if n > 255 {
            return None;
        }
        out = (out << 8) | n;
    }
    Some(out)
}

fn v6_groups(x: &str) -> Option<Vec<u64>> {
    if x.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    for g in x.split(':') {
        let len = g.chars().count();
        if !(1..=4).contains(&len) || !g.chars().all(|c| HEX.contains(c)) {
            return None;
        }
        out.push(g.chars().fold(0u64, |acc, c| acc * 16 + digit_val(c)));
    }
    Some(out)
}

/// An IPv6 literal expanded to 8 hextets. A zone (`%eth0`) is ignored.
pub(crate) fn v6_hextets(s: &str) -> Option<[u64; 8]> {
    if !s.contains(':') || s.chars().count() > 64 {
        return None;
    }
    let s = s.split('%').next().unwrap_or("");
    let mut owned = s.to_owned();
    let mut tail: Option<(u64, u64)> = None;
    let last_colon = owned.rfind(':')?;
    if owned[last_colon + 1..].contains('.') {
        let n = dotted_v4(&owned[last_colon + 1..])?;
        tail = Some((n >> 16, n & 0xFFFF));
        owned = format!("{}0:0", &owned[..=last_colon]);
    }
    let halves: Vec<&str> = owned.split("::").collect();
    if halves.len() > 2 {
        return None;
    }
    let head = v6_groups(halves[0])?;
    let rest = if halves.len() == 2 {
        v6_groups(halves[1])?
    } else {
        Vec::new()
    };
    let used = head.len() + rest.len();
    if (halves.len() == 2 && used > 7) || (halves.len() == 1 && used != 8) {
        return None;
    }
    let mut out = [0u64; 8];
    for (i, v) in head.iter().enumerate() {
        out[i] = *v;
    }
    for (i, v) in rest.iter().enumerate() {
        out[8 - rest.len() + i] = *v;
    }
    if let Some((hi, lo)) = tail {
        out[6] = hi;
        out[7] = lo;
    }
    Some(out)
}

/// The IPv4 address an IPv6 address carries: IPv4-mapped, NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) or
/// Teredo (`2001:0::/32`, client address inverted).
fn embedded_v4(x: &[u64; 8]) -> Option<u64> {
    let low = (x[6] << 16) | x[7];
    if x[..5].iter().all(|&v| v == 0) && x[5] == 0xFFFF {
        return Some(low);
    }
    if x[0] == 0x64 && x[1] == 0xFF9B && x[2..6].iter().all(|&v| v == 0) {
        return Some(low);
    }
    if x[0] == 0x2002 {
        return Some((x[1] << 16) | x[2]);
    }
    if x[0] == 0x2001 && x[1] == 0 {
        return Some(low ^ 0xFFFF_FFFF);
    }
    None
}

/// The providers' instance-metadata host names.
pub(crate) const CLOUD_METADATA_NAMES: [&str; 3] = [
    "metadata.google.internal",
    "metadata.goog",
    "instance-data.ec2.internal",
];

/// The host a destination value names: lower-cased, without scheme, user-info, path, port, brackets, zone or
/// trailing dot. Reads raw values (`169.254.169.254:80/latest`) as well as URLs.
pub(crate) fn host_key(v: &str) -> String {
    let lower = v.trim().to_lowercase();
    let mut s: &str = &lower;
    if let Some(r) = s.strip_prefix("http://") {
        s = r;
    } else if let Some(r) = s.strip_prefix("https://") {
        s = r;
    }
    s = s.split(['/', '\\', '?', '#']).next().unwrap_or("");
    if let Some(i) = s.rfind('@') {
        s = &s[i + 1..];
    }
    if let Some(r) = s.strip_prefix('[') {
        s = r.split(']').next().unwrap_or("");
    } else if s.matches(':').count() == 1 {
        s = s.split(':').next().unwrap_or("");
    }
    s.split('%')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_owned()
}

/// True if a destination is a cloud instance-metadata service or a link-local address, however it is
/// written. Mirrors `xtrom.core.is_cloud_metadata`.
#[must_use]
pub fn is_cloud_metadata(host: &str) -> bool {
    let h = host_key(host);
    if CLOUD_METADATA_NAMES.contains(&h.as_str()) {
        return true;
    }
    let n = if let Some(n) = ipv4(&h) {
        n
    } else {
        let Some(x) = v6_hextets(&h) else {
            return false;
        };
        if x[0] & 0xFFC0 == 0xFE80 {
            return true;
        }
        if x == [0xFD00, 0xEC2, 0, 0, 0, 0, 0, 0x254] {
            return true; // fd00:ec2::254 (AWS IPv6 IMDS)
        }
        let Some(n) = embedded_v4(&x) else {
            return false;
        };
        n
    };
    n >> 16 == 0xA9FE || n == 0x6464_64C8 // 169.254.0.0/16, 100.100.100.200 (Alibaba Cloud)
}

#[cfg(test)]
mod tests {
    use super::is_cloud_metadata;

    #[test]
    fn metadata_forms_and_look_alikes() {
        for h in [
            "169.254.169.254",
            "http://2852039166/",
            "0xa9fea9fe",
            "0251.0376.0251.0376",
            "169.254.43518",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::a9fe:a9fe]",
            "[2002:a9fe:a9fe::1]",
            "[fe80::1%25eth0]",
            "[fd00:ec2::254]",
            "100.100.100.200",
            "METADATA.Google.Internal.",
            "http://u:p@169.254.170.2:80/v2/credentials",
        ] {
            assert!(is_cloud_metadata(h), "{h}");
        }
        for h in [
            "169.255.169.254",
            "https://169.254.169.254.nip.io/",
            "metadata",
            "1.2.3.4.5",
            "[2001:db8::a9fe:a9fe]",
            "https://ok.example\\@169.254.169.254/",
            "",
        ] {
            assert!(!is_cloud_metadata(h), "{h}");
        }
    }
}
