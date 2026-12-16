#[test]
fn card_data_id_map_csv_is_present() {
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let csv_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("docs")
        .join("evidence")
        .join("card_data_id_map.tr.csv");
    let raw = std::fs::read_to_string(&csv_path).expect("card_data_id_map.tr.csv must exist");
    assert!(raw.lines().count() > 1000);
}
