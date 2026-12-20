#[test]
fn evaluation_fixture_preserves_mapping_uncertainty() {
    let values: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/winget-evaluation.json")).unwrap();
    let entries = values.as_array().unwrap();
    assert_eq!(entries[0]["identifier"], "7zip.7zip");
    assert_eq!(entries[0]["version"], "23.01");
    assert_eq!(
        entries[0]["cpe"],
        "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*"
    );
    assert!(entries[1]["cpe"].is_null());
    assert!(entries[2]["version"].is_null());
}
