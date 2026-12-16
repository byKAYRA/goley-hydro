# Changelog

## [0.2.0] - 2026-12-16
### Added
- Added `try_purchase_pack` and `PurchaseError` in `crates/server/src/shop.rs` for Gold/JoyPara validation and deduction.
- Added `apply_match_rewards_to_balance` in `crates/server/src/rewards.rs`.
- Added `UdpSessionTracker` in `crates/server/src/battle.rs` for UDP peer heartbeat and staleness detection.
- Added end-to-end `roadmap_flow` integration test in `crates/server/tests/roadmap_flow.rs`.
- Added docstrings and markdown rendering test in `crates/goley-boot/src/report.rs`.

## [0.1.0] - 2026-12-16
### Added
- Unified `goley-salgo`, `Gemini/goley-server`, `goley-calenton`, and `D:\goley` protocol/evidence assets into `goley-hydro`.
- Added `crates/server/src/rewards.rs` (`MatchRewards`, `calculate_match_rewards`, `apply_exp_progression`).
- Added `BattleTelemetry` atomic RX/TX counters in `crates/server/src/battle.rs`.
- Added GitHub Actions Windows CI workflow (`.github/workflows/ci.yml`).
- Added conformance and unit tests across `server`, `conformance`, `goley-shim`, and `glyproto-schema`.

### Fixed
- Resolved unused variable and unnecessary `mut` compiler warnings in `entry.rs`, `lobby.rs`, `room.rs`, and `battle.rs`.
