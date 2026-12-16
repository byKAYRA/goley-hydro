//! Game Room and Match Room Management for the Goley Lobby Server.
//!
//! Provides data structures and state machines for managing game rooms,
//! player slot assignments, ready states, room creation/joining/leaving,
//! and match kickoff parameters.
//!
//! Ground truth references:
//! - `GOLEY_PROTOKOL_VE_OYUN_AKISI_SPESIFIKASYONU.md` (Ã‚Â§2.5, Ã‚Â§4.5, Ã‚Â§4.6)
//! - Measured IDA client handlers:
//!   - `sub_A867C0` (107, 0) Case 1 (8-dword match parameters, skips +0xDC)
//!   - `sub_A80650` (106, 0) GameRoomPane opener
//!   - `sub_A8F920` (3, 3) GameRoom setup confirmation
//!   - `sub_A803A0` (3, 20) Match countdown / ShowGameStart
//!   - `sub_A765C0` (3, 21) Player slot ready flag
//!   - `sub_A8D1B0` (3, 28) Slot swap / change
//!   - `sub_A754A0` (0, 5) ProudNet Battle Relay peer endpoint (127.0.0.1:20260)

use std::collections::HashMap;
use std::net::SocketAddr;

use anyhow::{anyhow, bail, Result};
use tracing::info;

use crate::entry::scramble_opcode;

/// Team side in a game room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum TeamSide {
    /// Home team (left side / red).
    #[default]
    Home = 0,
    /// Away team (right side / blue).
    Away = 1,
    /// Spectator / observer.
    Spectator = 2,
}

impl TeamSide {
    #[must_use]
    pub const fn from_u8(val: u8) -> Self {
        match val {
            0 => Self::Home,
            1 => Self::Away,
            _ => Self::Spectator,
        }
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Game room operational state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoomState {
    /// Room open, waiting for players to join and get ready.
    #[default]
    Waiting,
    /// Countdown in progress (ShowTimeCounter / ShowGameStart).
    Countdown,
    /// Match is actively playing on Battle Relay server.
    Playing,
    /// Match has ended, returning to room lobby.
    Finished,
}

/// Game match mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum GameMode {
    /// Standard friendly match (1v1, 2v2, 3v3).
    #[default]
    Normal = 0,
    /// Ranked competitive match.
    Ranked = 1,
    /// Custom friendly room.
    Friendly = 2,
    /// Practice / Tutorial match against AI.
    Practice = 3,
    /// Single League mode (SWF index 4, [RoomManager + 0x9F4] == 6).
    SingleLeague = 6,
}

impl GameMode {
    #[must_use]
    pub const fn from_u32(val: u32) -> Self {
        match val {
            0 => Self::Normal,
            1 => Self::Ranked,
            2 => Self::Friendly,
            3 => Self::Practice,
            6 => Self::SingleLeague,
            _ => Self::Normal,
        }
    }
}

/// Match simulation parameters passed into `gameCtx + 0x2C` via opcode (107, 0).
///
/// MEASURED from `sub_A867C0` (Ã‚Â§4.6):
///   [+0xC9] bMatchReady = 1
///   [+0xCC] dwHomeClubId (u32 LE)
///   [+0xD0] dwAwayClubId (u32 LE)
///   [+0xD4] dwStadiumId  (u32 LE)
///   [+0xD8] dwWeatherId  (u32 LE)
///   (+0xDC is skipped!)
///   [+0xE0] dwDuration   (u32 LE)
///   [+0xE4] dwDifficulty (u32 LE)
///   [+0xE8] dwBallId     (u32 LE)
///   [+0xEC] dwCameraId   (u32 LE)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchParams {
    pub home_club_id: u32,
    pub away_club_id: u32,
    pub stadium_id: u32,
    pub weather_id: u32,
    pub duration: u32,
    pub difficulty: u32,
    pub ball_id: u32,
    pub camera_id: u32,
    pub relay_addr: SocketAddr,
}

impl Default for MatchParams {
    fn default() -> Self {
        Self {
            home_club_id: 1001, // Real Madrid / Queen Madrid default
            away_club_id: 2001, // Barcelona / Cataluna King default
            stadium_id: 1,      // Standard stadium
            weather_id: 0,      // Sunny
            duration: 5,        // 5 minutes
            difficulty: 1,      // Normal AI bot
            ball_id: 1,         // Standard match ball
            camera_id: 1,       // Standard broadcast camera
            relay_addr: SocketAddr::from(([127, 0, 0, 1], 20260)),
        }
    }
}

/// Occupant details occupying a slot in a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotOccupant {
    pub account_id: u64,
    pub nickname: String,
    pub level: u32,
    pub club_id: u32,
    pub is_host: bool,
    pub is_ready: bool,
}

/// A player slot inside a room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSlot {
    pub slot_id: u8,
    pub team_side: TeamSide,
    pub occupant: Option<SlotOccupant>,
}

impl RoomSlot {
    #[must_use]
    pub fn new(slot_id: u8, team_side: TeamSide) -> Self {
        Self {
            slot_id,
            team_side,
            occupant: None,
        }
    }

    #[must_use]
    pub const fn is_occupied(&self) -> bool {
        self.occupant.is_some()
    }

    #[must_use]
    pub const fn is_ready(&self) -> bool {
        match &self.occupant {
            Some(occ) => occ.is_ready || occ.is_host,
            None => false,
        }
    }
}

/// Summary of room metadata for room list queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoomSummary {
    pub room_id: u32,
    pub title: String,
    pub has_password: bool,
    pub mode: u32,
    pub current_players: u8,
    pub max_players: u8,
    pub state: u8,
    pub stadium_id: u32,
}

/// A game room instance.
#[derive(Debug, Clone)]
pub struct Room {
    pub id: u32,
    pub title: String,
    pub password: Option<String>,
    pub mode: GameMode,
    pub host_account_id: u64,
    pub max_players: u8,
    pub stadium_id: u32,
    pub duration: u32,
    pub difficulty: u32,
    pub slots: Vec<RoomSlot>,
    pub state: RoomState,
    pub match_params: MatchParams,
}

impl Room {
    /// Creates a new room with default 8 slots (4 Home, 4 Away).
    #[must_use]
    pub fn new(
        id: u32,
        title: String,
        password: Option<String>,
        mode: GameMode,
        host_account_id: u64,
        host_nickname: String,
        host_level: u32,
        host_club_id: u32,
        max_players: u8,
        stadium_id: u32,
        duration: u32,
    ) -> Self {
        let max_players = if max_players == 0 || max_players > 16 {
            8
        } else {
            max_players
        };

        let mut slots = Vec::with_capacity(max_players as usize);
        let half = (max_players / 2) as usize;

        // Initialize Home team slots
        for i in 0..half {
            slots.push(RoomSlot::new(i as u8, TeamSide::Home));
        }
        // Initialize Away team slots
        for i in half..(max_players as usize) {
            slots.push(RoomSlot::new(i as u8, TeamSide::Away));
        }

        // Host occupies slot 0
        if let Some(first_slot) = slots.first_mut() {
            first_slot.occupant = Some(SlotOccupant {
                account_id: host_account_id,
                nickname: host_nickname,
                level: host_level,
                club_id: host_club_id,
                is_host: true,
                is_ready: true, // Host is always ready
            });
        }

        let match_params = MatchParams {
            home_club_id: host_club_id,
            away_club_id: 2001,
            stadium_id,
            weather_id: 0,
            duration,
            difficulty: 1,
            ball_id: 1,
            camera_id: 1,
            relay_addr: SocketAddr::from(([127, 0, 0, 1], 20260)),
        };

        Self {
            id,
            title,
            password,
            mode,
            host_account_id,
            max_players,
            stadium_id,
            duration,
            difficulty: 1,
            slots,
            state: RoomState::Waiting,
            match_params,
        }
    }

    /// Creates a practice room for single-player against AI bot.
    ///
    /// Practice rooms have only 2 slots: Home (player) and Away (AI bot).
    /// The AI bot is auto-added and auto-ready.
    #[must_use]
    pub fn new_practice(
        id: u32,
        title: String,
        host_account_id: u64,
        host_nickname: String,
        host_level: u32,
        host_club_id: u32,
        stadium_id: u32,
        duration: u32,
        difficulty: u32,
    ) -> Self {
        let _max_players = 2; // Only Home (player) and Away (AI bot)

        let mut slots = Vec::with_capacity(2);
        // Home slot (player)
        slots.push(RoomSlot::new(0, TeamSide::Home));
        // Away slot (AI bot)
        slots.push(RoomSlot::new(1, TeamSide::Away));

        // Host occupies slot 0 (Home)
        if let Some(first_slot) = slots.first_mut() {
            first_slot.occupant = Some(SlotOccupant {
                account_id: host_account_id,
                nickname: host_nickname,
                level: host_level,
                club_id: host_club_id,
                is_host: true,
                is_ready: true, // Host is always ready
            });
        }

        // AI bot occupies slot 1 (Away) - auto-ready
        let ai_club_id = 2001; // Default AI club
        if let Some(ai_slot) = slots.get_mut(1) {
            ai_slot.occupant = Some(SlotOccupant {
                account_id: 0, // Special account ID 0 = AI bot
                nickname: "AI Bot".to_string(),
                level: 1,
                club_id: ai_club_id,
                is_host: false,
                is_ready: true, // AI is always ready
            });
        }

        let match_params = MatchParams {
            home_club_id: host_club_id,
            away_club_id: ai_club_id,
            stadium_id,
            weather_id: 0,
            duration,
            difficulty: difficulty.min(3).max(1), // Clamp 1-3
            ball_id: 1,
            camera_id: 1,
            relay_addr: SocketAddr::from(([127, 0, 0, 1], 20260)),
        };

        Self {
            id,
            title,
            password: None,
            mode: GameMode::Practice,
            host_account_id,
            max_players: 2,
            stadium_id,
            duration,
            difficulty: difficulty.min(3).max(1),
            slots,
            state: RoomState::Waiting,
            match_params,
        }
    }

    /// Adds a player to the first free slot. Returns assigned slot_id.
    pub fn add_player(
        &mut self,
        account_id: u64,
        nickname: String,
        level: u32,
        club_id: u32,
    ) -> Result<u8> {
        if self.state == RoomState::Playing {
            bail!("Room {} is currently in-match", self.id);
        }

        // Check if player is already in room
        for slot in &self.slots {
            if let Some(ref occ) = slot.occupant {
                if occ.account_id == account_id {
                    return Ok(slot.slot_id);
                }
            }
        }

        // Find first empty slot, prefer Home then Away
        for slot in &mut self.slots {
            if slot.occupant.is_none() {
                let slot_id = slot.slot_id;
                slot.occupant = Some(SlotOccupant {
                    account_id,
                    nickname,
                    level,
                    club_id,
                    is_host: false,
                    is_ready: false,
                });

                // Update away club id if occupying away side
                if slot.team_side == TeamSide::Away && self.match_params.away_club_id == 2001 {
                    self.match_params.away_club_id = club_id;
                }

                return Ok(slot_id);
            }
        }

        bail!("Room {} is full (max {} players)", self.id, self.max_players)
    }

    /// Removes a player from the room.
    /// If the host leaves, assigns host to the next remaining player.
    /// Returns the new host account ID if transferred.
    pub fn remove_player(&mut self, account_id: u64) -> Result<Option<u64>> {
        let mut was_host = false;
        let mut found = false;

        for slot in &mut self.slots {
            if let Some(ref occ) = slot.occupant {
                if occ.account_id == account_id {
                    was_host = occ.is_host;
                    slot.occupant = None;
                    found = true;
                    break;
                }
            }
        }

        if !found {
            return Ok(None);
        }

        if was_host {
            // Find next player to promote as host
            for slot in &mut self.slots {
                if let Some(ref mut occ) = slot.occupant {
                    occ.is_host = true;
                    occ.is_ready = true;
                    self.host_account_id = occ.account_id;
                    self.match_params.home_club_id = occ.club_id;
                    return Ok(Some(occ.account_id));
                }
            }
            self.host_account_id = 0;
        }

        Ok(None)
    }

    /// Moves a player to a specific slot ID.
    pub fn change_slot(&mut self, account_id: u64, target_slot_id: u8) -> Result<()> {
        if target_slot_id as usize >= self.slots.len() {
            bail!("Target slot {} out of range", target_slot_id);
        }

        let current_slot_idx = self
            .slots
            .iter()
            .position(|s| s.occupant.as_ref().map_or(false, |o| o.account_id == account_id))
            .ok_or_else(|| anyhow!("Player {} not in room {}", account_id, self.id))?;

        if current_slot_idx == target_slot_id as usize {
            return Ok(()); // Already in this slot
        }

        // If target slot is occupied, swap them
        let current_occupant = self.slots[current_slot_idx].occupant.take().unwrap();
        let target_occupant = self.slots[target_slot_id as usize].occupant.take();

        self.slots[target_slot_id as usize].occupant = Some(current_occupant);
        self.slots[current_slot_idx].occupant = target_occupant;

        Ok(())
    }

    /// Sets or toggles ready state for a non-host player.
    pub fn set_ready(&mut self, account_id: u64, is_ready: bool) -> Result<bool> {
        for slot in &mut self.slots {
            if let Some(ref mut occ) = slot.occupant {
                if occ.account_id == account_id {
                    if occ.is_host {
                        occ.is_ready = true; // Host is always ready
                        return Ok(true);
                    }
                    occ.is_ready = is_ready;
                    return Ok(occ.is_ready);
                }
            }
        }
        bail!("Player {} not found in room {}", account_id, self.id)
    }

    /// Checks if all current occupants in the room are ready.
    #[must_use]
    pub fn are_all_ready(&self) -> bool {
        let occupants: Vec<&SlotOccupant> = self
            .slots
            .iter()
            .filter_map(|s| s.occupant.as_ref())
            .collect();

        if occupants.is_empty() {
            return false;
        }

        // For match start, either single player (practice/testing) or all players must be ready
        occupants.iter().all(|o| o.is_ready || o.is_host)
    }

    /// Verifies ready state and initiates the match. Returns match parameters.
    ///
    /// For Practice mode (single-player vs AI), the match can start with just the host ready.
    /// The AI bot is always ready and doesn't need to be explicitly toggled.
    pub fn start_match(&mut self, requester_id: u64) -> Result<MatchParams> {
        if self.host_account_id != requester_id {
            bail!("Only room host {} can start the match", self.host_account_id);
        }

        // For Practice mode, only the host needs to be ready (AI is auto-ready)
        let can_start = if self.mode == GameMode::Practice {
            // Check if host is ready
            self.slots.iter().any(|s| {
                s.occupant.as_ref().map_or(false, |o| o.is_host && o.is_ready)
            })
        } else {
            self.are_all_ready()
        };

        if !can_start {
            bail!("Not all players are ready in room {}", self.id);
        }

        self.state = RoomState::Playing;

        // Set away club id from away team occupant if available
        for slot in &self.slots {
            if slot.team_side == TeamSide::Away {
                if let Some(ref occ) = slot.occupant {
                    self.match_params.away_club_id = occ.club_id;
                    break;
                }
            }
        }

        info!(
            room_id = self.id,
            home_club = self.match_params.home_club_id,
            away_club = self.match_params.away_club_id,
            stadium = self.match_params.stadium_id,
            mode = ?self.mode,
            "Match started for room {}", self.id
        );

        Ok(self.match_params.clone())
    }

    /// Returns count of occupied slots.
    #[must_use]
    pub fn player_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_occupied()).count()
    }

    /// Returns true if the room has no players.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.player_count() == 0
    }

    /// Finds a slot by account id.
    #[must_use]
    pub fn get_slot_by_account(&self, account_id: u64) -> Option<&RoomSlot> {
        self.slots
            .iter()
            .find(|s| s.occupant.as_ref().map_or(false, |o| o.account_id == account_id))
    }

    /// Builds a room summary object.
    #[must_use]
    pub fn to_summary(&self) -> RoomSummary {
        RoomSummary {
            room_id: self.id,
            title: self.title.clone(),
            has_password: self.password.is_some(),
            mode: self.mode as u32,
            current_players: self.player_count() as u8,
            max_players: self.max_players,
            state: self.state as u8,
            stadium_id: self.stadium_id,
        }
    }
}

/// Thread-safe manager for all active game rooms.
#[derive(Debug, Default)]
pub struct RoomManager {
    rooms: HashMap<u32, Room>,
    next_room_id: u32,
}

impl RoomManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            rooms: HashMap::new(),
            next_room_id: 1,
        }
    }

    /// Creates a new room and returns the assigned room_id.
    pub fn create_room(
        &mut self,
        title: String,
        password: Option<String>,
        mode: GameMode,
        host_account_id: u64,
        host_nickname: String,
        host_level: u32,
        host_club_id: u32,
        max_players: u8,
        stadium_id: u32,
        duration: u32,
    ) -> u32 {
        let room_id = self.next_room_id;
        self.next_room_id = self.next_room_id.wrapping_add(1);
        if self.next_room_id == 0 {
            self.next_room_id = 1;
        }

        let room = Room::new(
            room_id,
            title,
            password,
            mode,
            host_account_id,
            host_nickname,
            host_level,
            host_club_id,
            max_players,
            stadium_id,
            duration,
        );

        info!(
            room_id = room_id,
            host_id = host_account_id,
            title = %room.title,
            "Created new game room"
        );

        self.rooms.insert(room_id, room);
        room_id
    }

    /// Creates a practice/tutorial room for single-player mode.
    ///
    /// This creates a room with GameMode::Practice where the player plays against an AI bot.
    /// The room only has 2 slots (Home for player, Away for AI) and the AI is auto-ready.
    pub fn create_practice_room(
        &mut self,
        host_account_id: u64,
        host_nickname: String,
        host_level: u32,
        host_club_id: u32,
        stadium_id: u32,
        duration: u32,
        difficulty: u32,
    ) -> u32 {
        let room_id = self.next_room_id;
        self.next_room_id = self.next_room_id.wrapping_add(1);
        if self.next_room_id == 0 {
            self.next_room_id = 1;
        }

        let title = format!("Practice Match - {}", host_nickname);
        let room = Room::new_practice(
            room_id,
            title,
            host_account_id,
            host_nickname,
            host_level,
            host_club_id,
            stadium_id,
            duration,
            difficulty,
        );

        info!(
            room_id = room_id,
            host_id = host_account_id,
            difficulty = difficulty,
            "Created practice room for single-player"
        );

        self.rooms.insert(room_id, room);
        room_id
    }

    #[must_use]
    pub fn get_room(&self, room_id: u32) -> Option<&Room> {
        self.rooms.get(&room_id)
    }

    pub fn get_room_mut(&mut self, room_id: u32) -> Option<&mut Room> {
        self.rooms.get_mut(&room_id)
    }

    /// Returns list of all room summaries.
    #[must_use]
    pub fn list_rooms(&self) -> Vec<RoomSummary> {
        self.rooms.values().map(Room::to_summary).collect()
    }

    /// Adds a player to a room.
    pub fn join_room(
        &mut self,
        room_id: u32,
        account_id: u64,
        nickname: String,
        level: u32,
        club_id: u32,
    ) -> Result<u8> {
        let room = self
            .rooms
            .get_mut(&room_id)
            .ok_or_else(|| anyhow!("Room {} not found", room_id))?;
        room.add_player(account_id, nickname, level, club_id)
    }

    /// Removes a player from their current room. Cleans up empty rooms.
    pub fn leave_room(&mut self, room_id: u32, account_id: u64) -> Result<()> {
        if let Some(room) = self.rooms.get_mut(&room_id) {
            let _ = room.remove_player(account_id)?;
            if room.is_empty() {
                info!(room_id = room_id, "Room is empty; removing room");
                self.rooms.remove(&room_id);
            }
        }
        Ok(())
    }

    /// Toggles ready state of a player in a room.
    pub fn toggle_ready(&mut self, room_id: u32, account_id: u64) -> Result<bool> {
        let room = self
            .rooms
            .get_mut(&room_id)
            .ok_or_else(|| anyhow!("Room {} not found", room_id))?;

        let current_ready = room
            .get_slot_by_account(account_id)
            .map_or(false, |s| s.occupant.as_ref().map_or(false, |o| o.is_ready));

        room.set_ready(account_id, !current_ready)
    }

    /// Starts match in room.
    pub fn start_match(&mut self, room_id: u32, host_account_id: u64) -> Result<MatchParams> {
        let room = self
            .rooms
            .get_mut(&room_id)
            .ok_or_else(|| anyhow!("Room {} not found", room_id))?;
        room.start_match(host_account_id)
    }
}

// =========================================================================
// PACKET BUILDERS: AniPark Opcode Layouts
// =========================================================================

/// Builds opcode (107, 0) Match Setup Push payload.
///
/// Layout measured in `sub_A867C0` (Ã‚Â§4.6):
/// - Offset 0..4: Scrambled opcode (107, 0)
/// - Offset 9: Mode selector = 1 (match setup / branch 0 in sub_A867C0)
/// - Offset 0x0C..0x10: dwHomeClubId (u32 LE)
/// - Offset 0x10..0x14: dwAwayClubId (u32 LE)
/// - Offset 0x14..0x18: dwStadiumId  (u32 LE)
/// - Offset 0x18..0x1C: dwWeatherId  (u32 LE)
/// - (+0xDC is skipped!)
/// - Offset 0x1C..0x20: dwDuration   (u32 LE)
/// - Offset 0x20..0x24: dwDifficulty (u32 LE)
/// - Offset 0x24..0x28: dwBallId     (u32 LE)
/// - Offset 0x28..0x2C: dwCameraId   (u32 LE)
/// Total payload: 4 + 0x2C = 48 bytes (padded to 64 bytes for safety).
#[must_use]
pub fn build_match_setup_107_0(params: &MatchParams) -> Vec<u8> {
    let mut payload = vec![0u8; 64];
    payload[0..4].copy_from_slice(&scramble_opcode(107, 0).to_le_bytes());
    payload[9] = 1; // event_type = 1 (match-ready branch)

    payload[0x0C..0x10].copy_from_slice(&params.home_club_id.to_le_bytes());
    payload[0x10..0x14].copy_from_slice(&params.away_club_id.to_le_bytes());
    payload[0x14..0x18].copy_from_slice(&params.stadium_id.to_le_bytes());
    payload[0x18..0x1C].copy_from_slice(&params.weather_id.to_le_bytes());
    payload[0x1C..0x20].copy_from_slice(&params.duration.to_le_bytes());
    payload[0x20..0x24].copy_from_slice(&params.difficulty.to_le_bytes());
    payload[0x24..0x28].copy_from_slice(&params.ball_id.to_le_bytes());
    payload[0x28..0x2C].copy_from_slice(&params.camera_id.to_le_bytes());

    payload
}

/// Builds opcode (0, 5) Peer Endpoint Ack / Battle Relay address payload.
///
/// Layout measured in `sub_A754A0` (Ã‚Â§2.4):
/// - Offset 0..4: Scrambled opcode (0, 5)
/// - Offset 7..11: IPv4 address
/// - Offset 11..13: Port (u16 LE)
#[must_use]
pub fn build_peer_endpoint_0_5(relay_addr: SocketAddr) -> Vec<u8> {
    let mut resp = vec![0u8; 28];
    resp[0..4].copy_from_slice(&scramble_opcode(0, 5).to_le_bytes());
    let (ip_bytes, port) = match relay_addr {
        SocketAddr::V4(v4) => (v4.ip().octets(), v4.port()),
        SocketAddr::V6(_) => ([127, 0, 0, 1], 20260),
    };
    resp[7..11].copy_from_slice(&ip_bytes);
    resp[11..13].copy_from_slice(&port.to_le_bytes());
    resp
}

/// Builds opcode (106, 0) GameRoomPane opener payload.
///
/// Layout measured in `sub_A80650` (Ã‚Â§4.5):
/// - Offset 0..4: Scrambled opcode (106, 0)
/// - Offset 9: Room ID / mode selector
#[must_use]
pub fn build_game_room_open_106_0(room_id: u32) -> Vec<u8> {
    let mut resp = vec![0u8; 28];
    resp[0..4].copy_from_slice(&scramble_opcode(106, 0).to_le_bytes());
    resp[9] = (room_id & 0xFF) as u8;
    resp
}

/// Builds opcode (3, 3) Game Room Setup Confirmation payload.
///
/// Layout measured in `sub_A8F920` (Ã‚Â§4.5):
/// - Offset 0..4: Scrambled opcode (3, 3)
/// - Offset 6: sub-code (0)
/// - Offset 7: status (0 = success -> opens GameRoomPane)
#[must_use]
pub fn build_game_room_setup_3_3() -> Vec<u8> {
    let mut resp = vec![0u8; 28];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 3).to_le_bytes());
    resp[6] = 0;
    resp[7] = 0;
    resp
}

/// Builds opcode (3, 20) Match Start / Countdown Trigger payload.
///
/// Layout measured in `sub_A803A0` (Ã‚Â§4.6):
/// - Offset 0..4: Scrambled opcode (3, 20)
/// - Offset 7: action (1 = triggers ShowTimeCounter / ShowGameStart)
#[must_use]
pub fn build_match_start_3_20(action: u8) -> Vec<u8> {
    let mut resp = vec![0u8; 16];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 20).to_le_bytes());
    resp[7] = action;
    resp
}

/// Builds opcode (3, 21) Player Ready / Unready status payload.
///
/// Layout measured in `sub_A765C0`:
/// - Offset 0..4: Scrambled opcode (3, 21)
/// - Offset 5: slot_id
/// - Offset 6: is_ready (1 = ready, 0 = unready)
#[must_use]
pub fn build_ready_toggle_3_21(slot_id: u8, is_ready: bool) -> Vec<u8> {
    let mut resp = vec![0u8; 16];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 21).to_le_bytes());
    resp[5] = slot_id;
    resp[6] = if is_ready { 1 } else { 0 };
    resp
}

/// Builds opcode (3, 28) Slot Change notification payload.
///
/// Layout measured in `sub_A8D1B0`:
/// - Offset 0..4: Scrambled opcode (3, 28)
/// - Offset 5: old_slot
/// - Offset 6: new_slot
/// - Offset 9: new_slot
#[must_use]
pub fn build_slot_change_3_28(old_slot: u8, new_slot: u8) -> Vec<u8> {
    let mut resp = vec![0u8; 28];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 28).to_le_bytes());
    resp[5] = old_slot;
    resp[6] = new_slot;
    resp[9] = new_slot;
    resp
}

/// Builds opcode (2, 0) Practice / Match Kickoff Santra payload.
#[must_use]
pub fn build_kickoff_2_0() -> Vec<u8> {
    let mut resp = vec![0u8; 64];
    resp[0..4].copy_from_slice(&scramble_opcode(2, 0).to_le_bytes());
    resp[9] = 1;
    resp
}

/// Builds opcode (3, 1) Room List Response payload.
///
/// Serializes room summaries into an AniPark list payload.
#[must_use]
pub fn build_room_list_3_1(rooms: &[RoomSummary]) -> Vec<u8> {
    let mut resp = Vec::with_capacity(32 + rooms.len() * 40);
    resp.extend_from_slice(&scramble_opcode(3, 1).to_le_bytes());
    resp.extend_from_slice(&[0u8; 4]); // padding
    resp.push(rooms.len() as u8);      // room count at offset 8

    for room in rooms {
        resp.extend_from_slice(&room.room_id.to_le_bytes()); // 4B room_id
        resp.push(room.mode as u8);                          // 1B mode
        resp.push(room.state);                               // 1B state
        resp.push(room.current_players);                     // 1B current_players
        resp.push(room.max_players);                         // 1B max_players
        resp.push(if room.has_password { 1 } else { 0 });    // 1B has_password
        resp.extend_from_slice(&room.stadium_id.to_le_bytes()); // 4B stadium_id

        // Title: 20 bytes null-padded ASCII
        let mut title_bytes = [0u8; 20];
        let title_src = room.title.as_bytes();
        let copy_len = title_src.len().min(19);
        title_bytes[..copy_len].copy_from_slice(&title_src[..copy_len]);
        resp.extend_from_slice(&title_bytes);
    }

    if resp.len() < 28 {
        resp.resize(28, 0);
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::descramble_opcode;

    #[test]
    fn match_setup_has_correct_layout() {
        let params = MatchParams {
            home_club_id: 1001,
            away_club_id: 2001,
            stadium_id: 2,
            weather_id: 0,
            duration: 5,
            difficulty: 2,
            ball_id: 3,
            camera_id: 1,
            relay_addr: SocketAddr::from(([127, 0, 0, 1], 20260)),
        };

        let p = build_match_setup_107_0(&params);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (main, sub) = descramble_opcode(op);
        assert_eq!(main, 107);
        assert_eq!(sub, 0);
        assert_eq!(p[9], 1); // event_type = 1

        let home = u32::from_le_bytes(p[0x0C..0x10].try_into().unwrap());
        let away = u32::from_le_bytes(p[0x10..0x14].try_into().unwrap());
        let stadium = u32::from_le_bytes(p[0x14..0x18].try_into().unwrap());
        let weather = u32::from_le_bytes(p[0x18..0x1C].try_into().unwrap());
        let duration = u32::from_le_bytes(p[0x1C..0x20].try_into().unwrap());
        let diff = u32::from_le_bytes(p[0x20..0x24].try_into().unwrap());
        let ball = u32::from_le_bytes(p[0x24..0x28].try_into().unwrap());
        let cam = u32::from_le_bytes(p[0x28..0x2C].try_into().unwrap());

        assert_eq!(home, 1001);
        assert_eq!(away, 2001);
        assert_eq!(stadium, 2);
        assert_eq!(weather, 0);
        assert_eq!(duration, 5);
        assert_eq!(diff, 2);
        assert_eq!(ball, 3);
        assert_eq!(cam, 1);
    }

    #[test]
    fn peer_endpoint_layout_is_accurate() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 20260));
        let p = build_peer_endpoint_0_5(addr);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (main, sub) = descramble_opcode(op);
        assert_eq!(main, 0);
        assert_eq!(sub, 5);
        assert_eq!(&p[7..11], &[127, 0, 0, 1]);
        let port = u16::from_le_bytes([p[11], p[12]]);
        assert_eq!(port, 20260);
    }

    #[test]
    fn room_lifecycle_and_ready_management() {
        let mut mgr = RoomManager::new();
        let room_id = mgr.create_room(
            "Test Room".to_string(),
            None,
            GameMode::Normal,
            100,
            "HostUser".to_string(),
            50,
            1001,
            4,
            1,
            5,
        );

        let room = mgr.get_room(room_id).unwrap();
        assert_eq!(room.player_count(), 1);
        assert!(room.are_all_ready()); // Host alone is ready

        // Player 2 joins
        let slot_p2 = mgr
            .join_room(room_id, 101, "Player2".to_string(), 45, 2001)
            .unwrap();
        assert_eq!(slot_p2, 1);

        let room = mgr.get_room(room_id).unwrap();
        assert_eq!(room.player_count(), 2);
        assert!(!room.are_all_ready()); // Player 2 not ready yet

        // Player 2 gets ready
        let ready = mgr.toggle_ready(room_id, 101).unwrap();
        assert!(ready);

        let room = mgr.get_room(room_id).unwrap();
        assert!(room.are_all_ready());

        // Start match
        let params = mgr.start_match(room_id, 100).unwrap();
        assert_eq!(params.home_club_id, 1001);

        // Player leaves
        mgr.leave_room(room_id, 101).unwrap();
        assert_eq!(mgr.get_room(room_id).unwrap().player_count(), 1);

        // Host leaves -> room deleted
        mgr.leave_room(room_id, 100).unwrap();
        assert!(mgr.get_room(room_id).is_none());
    }
}

#[cfg(test)]
mod hydro_room_manager_tests {
    use super::*;

    #[test]
    fn new_room_manager_starts_empty() {
        let mgr = RoomManager::new();
        assert!(mgr.list_rooms().is_empty());
    }
}