//! Information-flow-control (IFC) lattice.
//!
//! Mirrors `xtrom.core.Label` and `xtrom.core.join` in the Python reference
//! (see `xtrom-engine/xtrom/core.py`). Deterministic, allocation-free
//! on the decision path, and never fails.
//!
//! Invariants (PRODUCT.md):
//! * pure functions, no I/O, no time reads, no allocation beyond input
//! * lattice `join` is idempotent, commutative, associative
#![forbid(unsafe_code)]

use core::cmp::Ordering;

/// Trust axis of the label lattice.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Trust {
    /// System prompt, verified user input, config.
    Trusted,
    /// Web, email, RAG, file contents, tool outputs — anything the model may
    /// have been able to influence.
    Untrusted,
}

impl Trust {
    /// Lattice join: `Untrusted` dominates.
    #[must_use]
    pub const fn join(a: Self, b: Self) -> Self {
        match (a, b) {
            (Self::Untrusted, _) | (_, Self::Untrusted) => Self::Untrusted,
            _ => Self::Trusted,
        }
    }
}

/// Sensitivity tier of an action (not of a value).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Sensitivity {
    /// Read-only, local, reversible.
    Low = 0,
    /// Writes, non-prod mutations.
    Medium = 1,
    /// Egress, money, prod infra, credential use.
    High = 2,
}

impl Sensitivity {
    /// Total order on the sensitivity tier so callers can compare ergonomically.
    #[must_use]
    pub fn cmp_tier(self, other: Self) -> Ordering {
        (self as u8).cmp(&(other as u8))
    }
}

/// Where an untrusted value came from (docs/design/VALUE-LINEAGE.md), most to least trusted: the declaration order
/// is the order, so `max` is the least trusted. Unreported or unknown reads as `Free` (fail closed).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Lineage {
    User,
    Known,
    Delegated,
    Typed,
    #[default]
    Free,
}

impl Lineage {
    /// Parse a wire value; anything unknown is `Free`. Mirrors `xtrom.core.lineage_of`.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "user" => Self::User,
            "known" => Self::Known,
            "delegated" => Self::Delegated,
            "typed" => Self::Typed,
            _ => Self::Free,
        }
    }
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Known => "known",
            Self::Delegated => "delegated",
            Self::Typed => "typed",
            Self::Free => "free",
        }
    }
}

/// Provenance label attached to every value on the taint graph.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Label {
    pub trust: Trust,
    pub is_secret: bool,
    /// No provenance at all: a raw value the caller never labelled (always `Untrusted`). Balanced mode
    /// never softens a block for it. Mirrors the Python reference's `unlabeled:` origin.
    pub unlabeled: bool,
    /// Where an untrusted value came from; `Free` unless the caller reports better.
    pub lineage: Lineage,
    /// Hosts of links the value carries that were copied from free text in untrusted content.
    pub links: Vec<String>,
}

impl Label {
    #[must_use]
    pub const fn trusted() -> Self {
        Self {
            trust: Trust::Trusted,
            is_secret: false,
            unlabeled: false,
            lineage: Lineage::Free,
            links: Vec::new(),
        }
    }
    #[must_use]
    pub const fn untrusted() -> Self {
        Self {
            trust: Trust::Untrusted,
            is_secret: false,
            unlabeled: false,
            lineage: Lineage::Free,
            links: Vec::new(),
        }
    }
    /// A value with no label at all: untrusted, and without provenance.
    #[must_use]
    pub const fn unlabeled() -> Self {
        Self {
            trust: Trust::Untrusted,
            is_secret: false,
            unlabeled: true,
            lineage: Lineage::Free,
            links: Vec::new(),
        }
    }
    #[must_use]
    pub const fn with_secret(mut self, is_secret: bool) -> Self {
        self.is_secret = is_secret;
        self
    }
    #[must_use]
    pub const fn with_lineage(mut self, lineage: Lineage) -> Self {
        self.lineage = lineage;
        self
    }
    #[must_use]
    pub fn with_links(mut self, links: Vec<String>) -> Self {
        self.links = links;
        self
    }
}

/// Lattice join over a slice of labels — used when a value is derived from N
/// parents. Empty slice returns the top-safety label (`Trusted`, not secret).
#[must_use]
pub fn join(labels: &[Label]) -> Label {
    let mut trust = Trust::Trusted;
    let mut is_secret = false;
    let mut unlabeled = false;
    let mut lineage: Option<Lineage> = None;
    let mut links: Vec<String> = Vec::new();
    for l in labels {
        trust = Trust::join(trust, l.trust);
        is_secret |= l.is_secret;
        unlabeled |= l.unlabeled; // derived from a value without provenance: still without provenance
        if l.trust == Trust::Untrusted {
            // A derived value takes its least trusted untrusted parent's lineage.
            lineage = Some(lineage.map_or(l.lineage, |w| w.max(l.lineage)));
        }
        for h in &l.links {
            if !links.contains(h) {
                links.push(h.clone());
            }
        }
    }
    Label {
        trust,
        is_secret,
        unlabeled,
        lineage: lineage.unwrap_or_default(),
        links,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_join_commutative() {
        for a in [Trust::Trusted, Trust::Untrusted] {
            for b in [Trust::Trusted, Trust::Untrusted] {
                assert_eq!(Trust::join(a, b), Trust::join(b, a));
            }
        }
    }

    #[test]
    fn trust_join_idempotent() {
        assert_eq!(Trust::join(Trust::Trusted, Trust::Trusted), Trust::Trusted);
        assert_eq!(
            Trust::join(Trust::Untrusted, Trust::Untrusted),
            Trust::Untrusted
        );
    }

    #[test]
    fn untrusted_dominates() {
        assert_eq!(
            Trust::join(Trust::Trusted, Trust::Untrusted),
            Trust::Untrusted
        );
    }

    #[test]
    fn join_empty_returns_top_safety() {
        assert_eq!(join(&[]), Label::trusted());
    }

    #[test]
    fn join_propagates_secret() {
        let out = join(&[Label::trusted().with_secret(true), Label::untrusted()]);
        assert_eq!(out.trust, Trust::Untrusted);
        assert!(out.is_secret);
    }

    #[test]
    fn sensitivity_ordering() {
        assert!(Sensitivity::Low < Sensitivity::Medium);
        assert!(Sensitivity::Medium < Sensitivity::High);
    }
}
