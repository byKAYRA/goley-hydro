#[test]
fn exported_shop_and_reward_helpers_work_together() {
    let (mut gold, mut jp, mut level, mut exp) = (50_000, 0, 1, 0);
    let _r = goley_server::apply_match_rewards_to_balance(
        &mut gold,
        &mut jp,
        &mut level,
        &mut exp,
        goley_server::MatchOutcome::Win,
        false,
        1,
    );
    let pack = goley_server::shop::find_pack("TCP00051", 0);
    let cards = goley_server::try_purchase_pack(pack, &mut gold, &mut jp, 123).unwrap();
    assert!(!cards.is_empty());
}
