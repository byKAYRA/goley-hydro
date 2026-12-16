//! Wiring boundary for the entry, lobby, and battle services.
//!
//! This crate composes transport, protocol, domain, and persistence layers
//! into server processes.

pub mod auth;
pub mod battle;
pub mod capture_replay_data;
pub mod chat;
pub mod entry;
pub mod lobby;
pub mod lobby_burst_data;
pub mod rewards;
pub mod room;
pub mod shop;
pub mod starter_rosters;

pub use auth::{AuthServer, AuthServerConfig};
pub use battle::{BattleServer, BattleServerConfig, BattleTelemetry, UdpSessionTracker};
pub use chat::{ChatManager, ChatMessage, ChatScope};
pub use entry::{EntryServer, EntryServerConfig, VariantChoice};
pub use lobby::{LobbyServer, LobbyServerConfig};
pub use rewards::{MatchOutcome, MatchRewards, apply_exp_progression, apply_match_rewards_to_balance, calculate_match_rewards};
pub use shop::{PurchaseError, try_purchase_pack};
pub use room::{MatchParams, Room, RoomManager, RoomState, TeamSide};

/// Logical service roles that will be hosted by the single server binary.
pub const SERVICE_ROLES: &[&str] = &["entry", "lobby", "battle"];
