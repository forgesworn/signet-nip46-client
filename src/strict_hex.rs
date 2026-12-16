//! The hex length checks the nostr crate no longer makes.
//!
//! nostr 0.45 decodes hex without checking its length. With faster-hex 2.x a
//! short value is zero-padded (an empty key becomes the all-zero key); with
//! faster-hex 0.10 anything past the expected length is dropped, so an event
//! with extra hex on its id, pubkey or sig still verifies. nostr 0.44 required
//! the exact length, so keys and events from a signer or a stored session
//! are checked here first.

use nostr::prelude::{Event, PublicKey};
use serde_json::Value;

/// `s` is exactly `len` hex digits, in either case (as nostr 0.44 accepted).
fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A public key, only from exactly 64 hex digits.
pub(crate) fn public_key(s: &str) -> Option<PublicKey> {
    if is_hex(s, 64) { PublicKey::from_hex(s).ok() } else { None }
}

/// An event from JSON, only if its id, pubkey and sig are hex of exactly the
/// right length.
pub(crate) fn event(json: &str) -> Option<Event> {
    let v: Value = serde_json::from_str(json).ok()?;
    let exact = |field: &str, len: usize| v.get(field).and_then(Value::as_str).is_some_and(|s| is_hex(s, len));
    if exact("id", 64) && exact("pubkey", 64) && exact("sig", 128) {
        serde_json::from_value(v).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::{EventBuilder, FinalizeEvent, Keys, Kind};

    fn bad_forms(good: &str) -> Vec<String> {
        let len = good.len();
        vec![
            String::new(),
            good[..len - 2].to_string(),
            format!("{good}ab"),
            format!("{good}{good}"),
            format!("{}zz", &good[..len - 2]),
        ]
    }

    #[test]
    fn keys_must_be_exactly_64_hex_digits() {
        let k = Keys::generate().public_key();
        assert_eq!(public_key(&k.to_hex()), Some(k));
        assert_eq!(public_key(&k.to_hex().to_uppercase()), Some(k));
        for bad in bad_forms(&k.to_hex()) {
            assert!(public_key(&bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn events_need_exact_length_id_pubkey_and_sig() {
        let ev = EventBuilder::new(Kind::TextNote, "x").finalize(&Keys::generate()).unwrap();
        let v = serde_json::to_value(&ev).unwrap();
        assert_eq!(event(&v.to_string()).map(|e| e.id), Some(ev.id));
        for field in ["id", "pubkey", "sig"] {
            for bad in bad_forms(v[field].as_str().unwrap()) {
                let mut w = v.clone();
                w[field] = bad.clone().into();
                assert!(event(&w.to_string()).is_none(), "{field} = {bad:?}");
            }
        }
    }
}
