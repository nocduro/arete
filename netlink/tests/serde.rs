// Serialization tests, only meaningful with the serde feature:
//   cargo test --features serde
//
// These exist so the feature can't silently rot — see the CI note in
// todos.md about building the feature matrix.

#![cfg(feature = "serde")]

use netlink_arena::types::{BridgeVlanEntry, Mac, OperState};

#[test]
fn mac_serializes_as_display_string() {
    let mac = Mac([0x78, 0x55, 0x36, 0x00, 0x85, 0x90]);
    let json = serde_json::to_string(&mac).unwrap();
    assert_eq!(json, "\"78:55:36:00:85:90\"");
}

#[test]
fn optional_mac_serializes_as_null_or_string() {
    assert_eq!(serde_json::to_string(&None::<Mac>).unwrap(), "null");
    assert_eq!(
        serde_json::to_string(&Some(Mac([0, 0, 0, 0, 0, 1]))).unwrap(),
        "\"00:00:00:00:00:01\""
    );
}

#[test]
fn simple_types_serialize() {
    assert_eq!(serde_json::to_string(&OperState::Up).unwrap(), "\"Up\"");
    let entry = BridgeVlanEntry::access(10);
    let json = serde_json::to_string(&entry).unwrap();
    assert!(json.contains("\"vid\":10"));
}
