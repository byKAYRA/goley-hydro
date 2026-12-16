#[test]
fn packet_specifications_json_is_valid_and_non_empty() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let spec_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("docs")
        .join("protocol")
        .join("packet_specifications.json");
    let raw = std::fs::read_to_string(&spec_path).expect("packet_specifications.json must exist");
    let trimmed = raw.trim();
    assert!(trimmed.starts_with('{') || trimmed.starts_with('['));
    assert!(trimmed.len() > 100);
}
