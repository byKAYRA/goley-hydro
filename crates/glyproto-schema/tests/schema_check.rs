#[test]
fn goley_gly_schema_exists_and_is_non_empty() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let schema = manifest_dir.join("goley.gly");
    let raw = std::fs::read_to_string(&schema).expect("goley.gly must exist");
    assert!(!raw.trim().is_empty());
}
