use serde::Deserialize;

#[derive(Deserialize)]
struct Example {
    identifier: String,
    version: Option<String>,
    cpe: Option<String>,
    expected: String,
}

#[test]
fn evaluation_fixture_preserves_mapping_uncertainty() {
    let rows: Vec<Example> =
        serde_json::from_str(include_str!("fixtures/winget-evaluation.json")).unwrap();
    // Reviewed public mapping plus a deliberately ambiguous synthetic product.
    let reviewed = [
        ("7zip.7zip", "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*"),
        ("Example.Ambiguous", "synthetic-candidate-a"),
        ("Example.Ambiguous", "synthetic-candidate-b"),
    ];
    let mut mapped = 0;
    for row in &rows {
        let mut candidates = reviewed.iter().filter(|(id, _)| *id == row.identifier);
        let (status, cpe) = match (row.version.as_deref(), candidates.next(), candidates.next()) {
            (None, _, _) => ("missing-version", None),
            (Some(_), None, _) => ("unmapped", None),
            (Some(_), Some(_), Some(_)) => ("ambiguous", None),
            (Some("23.01"), Some((_, cpe)), None) => {
                mapped += 1;
                ("mapped", Some(*cpe))
            }
            _ => ("unmapped", None),
        };
        assert_eq!(status, row.expected, "{}", row.identifier);
        assert_eq!(cpe, row.cpe.as_deref(), "{}", row.identifier);
    }
    assert_eq!((mapped, rows.len()), (1, 4));
}
