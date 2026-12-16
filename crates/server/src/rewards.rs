//! Match completion reward calculation for Gold, JoyPara, and Manager EXP.

/// Outcome of a completed match from the local player's perspective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOutcome {
    Win,
    Draw,
    Loss,
}

/// Calculated post-match rewards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchRewards {
    pub gold: u32,
    pub joypara: u32,
    pub exp: u32,
}

/// Calculates post-match rewards based on outcome, practice mode, and goal difference.
pub fn calculate_match_rewards(
    outcome: MatchOutcome,
    is_practice: bool,
    goal_diff: u32,
) -> MatchRewards {
    let base = match outcome {
        MatchOutcome::Win => (500, 10, 250),
        MatchOutcome::Draw => (250, 4, 150),
        MatchOutcome::Loss => (120, 2, 80),
    };

    let goal_bonus = goal_diff.min(5) * 30;
    let multiplier_num = if is_practice { 1 } else { 2 };
    let multiplier_den = if is_practice { 2 } else { 1 };

    MatchRewards {
        gold: ((base.0 + goal_bonus) * multiplier_num) / multiplier_den,
        joypara: (base.1 * multiplier_num) / multiplier_den,
        exp: (base.2 * multiplier_num) / multiplier_den,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranked_win_gives_full_rewards_and_goal_bonus() {
        let r = calculate_match_rewards(MatchOutcome::Win, false, 3);
        assert_eq!(r.gold, (500 + 90) * 2);
        assert_eq!(r.joypara, 20);
        assert_eq!(r.exp, 500);
    }

    #[test]
    fn practice_loss_scales_down_rewards() {
        let r = calculate_match_rewards(MatchOutcome::Loss, true, 0);
        assert_eq!(r.gold, 60);
        assert_eq!(r.joypara, 1);
        assert_eq!(r.exp, 40);
    }

    #[test]
    fn goal_bonus_is_capped_at_five_goals() {
        let r5 = calculate_match_rewards(MatchOutcome::Win, false, 5);
        let r10 = calculate_match_rewards(MatchOutcome::Win, false, 10);
        assert_eq!(r5, r10);
    }
}

#[cfg(test)]
mod extra_rewards_tests {
    use super::*;

    #[test]
    fn ranked_draw_rewards_match_expected_baseline() {
        let r = calculate_match_rewards(MatchOutcome::Draw, false, 0);
        assert_eq!(r.gold, 500);
        assert_eq!(r.joypara, 8);
        assert_eq!(r.exp, 300);
    }
}
/// Applies earned EXP to a manager's level and remaining EXP (1000 EXP per level).
pub fn apply_exp_progression(mut level: u32, mut exp: u32, earned_exp: u32) -> (u32, u32) {
    exp = exp.saturating_add(earned_exp);
    while exp >= 1000 {
        exp -= 1000;
        level = level.saturating_add(1);
    }
    (level, exp)
}

#[cfg(test)]
mod progression_tests {
    use super::*;

    #[test]
    fn apply_exp_progression_handles_multi_level_up() {
        assert_eq!(apply_exp_progression(1, 800, 1500), (3, 300));
    }
}
/// Applies calculated post-match rewards directly to mutable player balance and progression state.
pub fn apply_match_rewards_to_balance(
    gold: &mut u32,
    joypara: &mut u32,
    level: &mut u32,
    exp: &mut u32,
    outcome: MatchOutcome,
    is_practice: bool,
    goal_diff: u32,
) -> MatchRewards {
    let rewards = calculate_match_rewards(outcome, is_practice, goal_diff);
    *gold = gold.saturating_add(rewards.gold);
    *joypara = joypara.saturating_add(rewards.joypara);
    let (new_level, new_exp) = apply_exp_progression(*level, *exp, rewards.exp);
    *level = new_level;
    *exp = new_exp;
    rewards
}
#[cfg(test)]
mod balance_update_tests {
    use super::*;

    #[test]
    fn apply_match_rewards_to_balance_updates_currencies_and_levels_up() {
        let (mut gold, mut jp, mut level, mut exp) = (1000, 5, 1, 700);
        let r = apply_match_rewards_to_balance(&mut gold, &mut jp, &mut level, &mut exp, MatchOutcome::Win, false, 2);
        assert_eq!(gold, 1000 + r.gold);
        assert_eq!(jp, 5 + r.joypara);
        assert_eq!(level, 2);
        assert_eq!(exp, 200);
    }
}
#[cfg(test)]
mod u16_cap_tests {
    use super::*;

    #[test]
    fn u16_level_conversion_saturates_at_max() {
        let (lvl, _exp) = apply_exp_progression(u32::from(u16::MAX), 0, 2000);
        assert_eq!(u16::try_from(lvl).unwrap_or(u16::MAX), u16::MAX);
    }
}