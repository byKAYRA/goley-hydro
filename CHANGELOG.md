# Changelog

## [0.1.0] - 2026-12-16
### Added
- Unified goley-salgo, Gemini/goley-server, goley-calenton, and D:\goley protocol/evidence assets into goley-hydro.
- Added crates/server/src/rewards.rs (MatchRewards, calculate_match_rewards, pply_exp_progression).
- Added BattleTelemetry atomic RX/TX counters in crates/server/src/battle.rs.
- Added GitHub Actions Windows CI workflow (.github/workflows/ci.yml).
- Added conformance and unit tests across server, conformance, goley-shim, and glyproto-schema.

### Fixed
- Resolved unused variable and unnecessary mut compiler warnings in entry.rs, lobby.rs, oom.rs, and attle.rs.
