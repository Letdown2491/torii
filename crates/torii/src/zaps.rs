//! What a zap brought, as its event says: a Lightning zap receipt (NIP-57),
//! a nutzap (NIP-61) or a Scruple eCash zap (kind 9322, nips#2579). torii
//! reads the amounts when the dashboard asks and never stores them.
//!
//! A receipt's amount comes from its invoice, which the wallet service was
//! paid. eCash amounts are what the sender wrote: torii can't redeem the
//! tokens, only the recipient's wallet can, so it can't tell whether they
//! hold what they claim.

use std::collections::BTreeMap;

use nostr::prelude::*;
use serde::Serialize;

use crate::kinds;

/// One amount in one unit: sats, XSL grains (100,000,000 to the XSL), or a
/// nutzap mint's own unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Amount {
    pub unit: String,
    pub value: u64,
}

/// The unit Lightning zaps, and nutzaps in sats, are counted in.
pub const SAT: &str = "sat";
/// The unit Scruple zaps are counted in: grains, shown as XSL.
pub const XSL: &str = "xsl";

/// What `ev` brought, if it's a zap that says.
pub fn amount(ev: &Event) -> Option<Amount> {
    let k = ev.kind.as_u16();
    let value = |unit: &str, value: u64| {
        (value > 0).then(|| Amount {
            unit: unit.to_string(),
            value,
        })
    };
    match k {
        kinds::ZAP_RECEIPT => {
            let msat = tag(ev, "bolt11")
                .and_then(bolt11_msat)
                .or_else(|| tag(ev, "description").and_then(request_msat))?;
            value(SAT, msat / 1000)
        }
        kinds::NUTZAP => {
            let unit = tag(ev, "unit").unwrap_or(SAT).trim().to_ascii_lowercase();
            let mut sum: u64 = 0;
            for t in ev.tags.iter() {
                let s = t.as_slice();
                if s.len() >= 2 && s[0] == "proof" {
                    let proof: serde_json::Value = serde_json::from_str(&s[1]).ok()?;
                    sum = sum.checked_add(proof["amount"].as_u64()?)?;
                }
            }
            match unit.as_str() {
                "msat" => value(SAT, sum / 1000),
                u if u.is_empty() || u.len() > 16 => None,
                u => value(u, sum),
            }
        }
        kinds::SCRUPLE_ZAP => value(XSL, tag(ev, "amount")?.trim().parse().ok()?),
        _ => None,
    }
}

/// Sums of `amounts` by unit, sats first, then by unit name. Nothing is
/// converted: sats and XSL are never added together.
pub fn totals(amounts: impl IntoIterator<Item = Amount>) -> Vec<Amount> {
    let mut by: BTreeMap<(bool, String), u64> = BTreeMap::new();
    for a in amounts {
        let sum = by.entry((a.unit != SAT, a.unit)).or_default();
        *sum = sum.saturating_add(a.value);
    }
    by.into_iter()
        .map(|((_, unit), value)| Amount { unit, value })
        .collect()
}

/// The first value of a tag named `name`.
fn tag<'a>(ev: &'a Event, name: &str) -> Option<&'a str> {
    ev.tags.iter().find_map(|t| {
        let s = t.as_slice();
        (s.len() >= 2 && s[0] == name).then(|| s[1].as_str())
    })
}

/// An invoice's amount in millisats, from the human-readable part before
/// its last "1": `ln`, the network, then the amount and its multiplier. An
/// invoice for any amount has none.
fn bolt11_msat(invoice: &str) -> Option<u64> {
    let inv = invoice.trim().to_ascii_lowercase();
    let inv = inv.strip_prefix("lightning:").unwrap_or(&inv);
    let hrp = &inv[..inv.rfind('1')?];
    let rest = hrp.strip_prefix("ln")?;
    let digits_at = rest.find(|c: char| c.is_ascii_digit())?;
    let amount = &rest[digits_at..];
    let (num, mult) = match amount.char_indices().last()? {
        (i, c) if c.is_ascii_alphabetic() => (&amount[..i], Some(c)),
        _ => (amount, None),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = num.parse().ok()?;
    // One bitcoin is 100,000,000,000 millisats.
    match mult {
        None => n.checked_mul(100_000_000_000),
        Some('m') => n.checked_mul(100_000_000),
        Some('u') => n.checked_mul(100_000),
        Some('n') => n.checked_mul(100),
        // A pico-bitcoin is a tenth of a millisat; BOLT 11 requires the
        // amount to be a whole number of millisats.
        Some('p') => (n % 10 == 0).then_some(n / 10),
        Some(_) => None,
    }
}

/// The amount a zap request (the receipt's description) asked for, in
/// millisats: the fallback when the invoice can't be read.
fn request_msat(description: &str) -> Option<u64> {
    let req: serde_json::Value = serde_json::from_str(description).ok()?;
    req["tags"].as_array()?.iter().find_map(|t| {
        let t = t.as_array()?;
        (t.first()?.as_str()? == "amount").then(|| t.get(1)?.as_str()?.parse().ok())?
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: u16, tags: Vec<Vec<&str>>) -> Event {
        let tags = tags
            .into_iter()
            .map(|t| Tag::parse(t).unwrap())
            .collect::<Vec<_>>();
        EventBuilder::new(Kind::from(kind), "")
            .tags(tags)
            .finalize(&Keys::generate())
            .unwrap()
    }

    fn sats(v: u64) -> Option<Amount> {
        Some(Amount {
            unit: SAT.into(),
            value: v,
        })
    }

    #[test]
    fn invoices_read_in_every_multiplier() {
        assert_eq!(bolt11_msat("lnbc210n1pjqxyz"), Some(21_000));
        assert_eq!(bolt11_msat("lnbc2500u1pvjluez"), Some(250_000_000));
        assert_eq!(bolt11_msat("lnbc1m1abc"), Some(100_000_000));
        assert_eq!(bolt11_msat("lnbc1p1abc"), None, "a tenth of a millisat");
        assert_eq!(bolt11_msat("lnbc10p1abc"), Some(1));
        assert_eq!(bolt11_msat("lntb5u1abc"), Some(500_000), "testnet");
        assert_eq!(bolt11_msat("lnbcrt1u1abc"), Some(100_000), "regtest");
        assert_eq!(bolt11_msat("LIGHTNING:LNBC210N1PJQ"), Some(21_000));
        assert_eq!(bolt11_msat("lnbc1pvjluez"), None, "any amount");
        assert_eq!(bolt11_msat("lnbc99999999999999999999m1x"), None);
        assert_eq!(bolt11_msat("lnbcx1abc"), None);
        assert_eq!(bolt11_msat("nope"), None);
        assert_eq!(bolt11_msat(""), None);
    }

    #[test]
    fn a_zap_receipt_counts_its_invoice() {
        let r = ev(9735, vec![vec!["bolt11", "lnbc210n1pjqxyz"]]);
        assert_eq!(amount(&r), sats(21));
        // Without a readable invoice, the request's amount.
        let req = r#"{"kind":9734,"tags":[["amount","5000"]]}"#;
        let r = ev(
            9735,
            vec![vec!["bolt11", "garbage"], vec!["description", req]],
        );
        assert_eq!(amount(&r), sats(5));
        assert_eq!(amount(&ev(9735, vec![])), None);
    }

    #[test]
    fn a_nutzap_sums_its_proofs_in_its_unit() {
        let p = |n: u64| format!(r#"{{"amount":{n},"id":"00","secret":"s","C":"02"}}"#);
        let (a, b) = (p(64), p(36));
        let z = ev(9321, vec![vec!["proof", &a], vec!["proof", &b]]);
        assert_eq!(amount(&z), sats(100), "sat is the default unit");
        let z = ev(9321, vec![vec!["proof", &a], vec!["unit", "usd"]]);
        assert_eq!(
            amount(&z),
            Some(Amount {
                unit: "usd".into(),
                value: 64
            })
        );
        let big = p(5_000);
        let z = ev(9321, vec![vec!["proof", &big], vec!["unit", "msat"]]);
        assert_eq!(amount(&z), sats(5));
        // A malformed proof makes the whole amount unknown, not smaller.
        let z = ev(9321, vec![vec!["proof", &a], vec!["proof", "{"]]);
        assert_eq!(amount(&z), None);
        let z = ev(9321, vec![vec!["proof", r#"{"amount":-1}"#]]);
        assert_eq!(amount(&z), None);
        let huge = p(u64::MAX);
        let z = ev(9321, vec![vec!["proof", &huge], vec!["proof", &a]]);
        assert_eq!(amount(&z), None, "an overflowing sum");
    }

    #[test]
    fn a_scruple_zap_counts_its_grains() {
        let z = ev(9322, vec![vec!["amount", "150000"]]);
        assert_eq!(
            amount(&z),
            Some(Amount {
                unit: XSL.into(),
                value: 150_000
            })
        );
        assert_eq!(amount(&ev(9322, vec![vec!["amount", "lots"]])), None);
        assert_eq!(amount(&ev(9322, vec![vec!["amount", "0"]])), None);
        assert_eq!(amount(&ev(9322, vec![])), None);
    }

    #[test]
    fn totals_keep_each_unit_apart() {
        let a = |unit: &str, value| Amount {
            unit: unit.into(),
            value,
        };
        let t = totals([
            a(XSL, 5),
            a(SAT, 21),
            a("usd", 3),
            a(SAT, 79),
            a(XSL, u64::MAX),
        ]);
        assert_eq!(t, vec![a(SAT, 100), a("usd", 3), a(XSL, u64::MAX)]);
        assert!(totals([]).is_empty());
    }
}
