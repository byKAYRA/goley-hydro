#[test]
fn service_roles_include_entry_lobby_battle() {
    assert_eq!(goley_server::SERVICE_ROLES, &["entry", "lobby", "battle"]);
}
