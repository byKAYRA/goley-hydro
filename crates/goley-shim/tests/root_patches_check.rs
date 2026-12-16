#[test]
fn root_patches_toml_exists_and_is_non_empty() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let root_patches = manifest_dir.parent().unwrap().parent().unwrap().join("patches.toml");
    let raw = std::fs::read_to_string(&root_patches).expect("root patches.toml must exist");
    assert!(!raw.trim().is_empty());
}
