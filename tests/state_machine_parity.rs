//! Pins 1:1 parity between `siwx_oidc::state::CanonicalState` and `spec/tla/Types.tla`.
//!
//! If a canonical state is added, removed, or renamed in TLA+ without updating Rust
//! (or vice versa), this test fails loudly.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use siwx_oidc::state::{CanonicalState, StateOwnership};

fn parse_tla_set(source: &str, name: &str) -> BTreeSet<String> {
    let needle = format!("{name} ==");
    let start = source
        .find(&needle)
        .unwrap_or_else(|| panic!("missing `{needle}` in spec/tla/Types.tla"));
    let after = &source[start + needle.len()..];
    let open = after.find('{').expect("missing opening brace");
    let close = after[open..].find('}').expect("missing closing brace");
    let body = &after[open + 1..open + close];

    let mut ids = BTreeSet::new();
    let mut rest = body;
    while let Some(q1) = rest.find('"') {
        let after_q1 = &rest[q1 + 1..];
        let q2 = after_q1.find('"').expect("unterminated string literal");
        let id = &after_q1[..q2];
        assert!(
            ids.insert(id.to_string()),
            "duplicate state ID `{id}` inside `{name}`"
        );
        rest = &after_q1[q2 + 1..];
    }
    assert!(!ids.is_empty(), "empty set `{name}` in spec/tla/Types.tla");
    ids
}

#[test]
fn canonical_states_match_types_tla_one_to_one() {
    let types_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("spec/tla/Types.tla");
    let source = std::fs::read_to_string(&types_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", types_path.display()));

    let mut tla_map: BTreeMap<String, StateOwnership> = BTreeMap::new();
    for (set_name, tier) in [
        ("OwnedStateIds", StateOwnership::Owned),
        ("ObservedStateIds", StateOwnership::Observed),
        ("OutStateIds", StateOwnership::Out),
    ] {
        for id in parse_tla_set(&source, set_name) {
            assert!(
                tla_map.insert(id.clone(), tier).is_none(),
                "state ID `{id}` appears in more than one tier in spec/tla/Types.tla"
            );
        }
    }

    let mut rust_map: BTreeMap<String, StateOwnership> = BTreeMap::new();
    for &st in CanonicalState::ALL {
        assert!(
            rust_map
                .insert(st.id().to_string(), st.ownership())
                .is_none(),
            "duplicate CanonicalState `{}` in CanonicalState::ALL",
            st.id()
        );
    }

    assert_eq!(
        rust_map, tla_map,
        "Rust CanonicalState::ALL drifted from spec/tla/Types.tla"
    );
}
