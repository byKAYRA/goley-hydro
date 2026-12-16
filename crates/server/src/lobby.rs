//! Lobby and GameRoom server: handles connections on port 2271.
//!
//! After the entry server completes team creation or login, the client
//! connects to port 2271 for lobby operations:
//! - Channel & lobby initialization (cipher setup, LOGIN-OK, channel init, burst frames)
//! - Room management (list rooms, create room, join room, leave room)
//! - Room slot / position selection (Home / Away / Spectator)
//! - Ready state toggling and Match Start sequencing
//! - Match parameters dispatch (dwHomeClubId, dwAwayClubId, dwStadiumId, dwWeatherId,
//!   dwDuration, dwDifficulty, dwBallId, dwCameraId) + Battle Relay address (127.0.0.1:20260)
//! - Chat management (Lobby chat, Room chat, notices, announcements, and commands)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use proudnet::ServerRsaKeys;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, error, info, warn};

use crate::auth::{
    build_auth_response_frame, decrypt_payload, remove_dummy, wire_len_for,
};
use crate::chat::{
    build_chat_notice_3_16, build_chat_refresh_3_26, ChatCommand, ChatManager, ChatMessage,
    ChatScope,
};
use crate::entry::{descramble_opcode, scramble_opcode, VariantChoice};
use crate::lobby_burst_data::{
    PKT_31_CHANNEL_OPT, PKT_33_CARD_8_4, PKT_34_CARD_8_6,
    PKT_35_MULTI_LEAGUE, PKT_36_LEAGUE_CLUBS, PKT_38_GAME_103_2,
    PKT_39_GAME_103_10, PKT_40_CHANNEL_0, PKT_41_CHANNEL_1, PKT_42_CHANNEL_2,
    PKT_43_CHANNEL_3, PKT_44_CHANNEL_4, PKT_45_CHANNEL_5,
};
use crate::room::{
    build_game_room_open_106_0, build_game_room_setup_3_3, build_kickoff_2_0,
    build_match_setup_107_0, build_match_start_3_20, build_peer_endpoint_0_5,
    build_ready_toggle_3_21, build_room_list_3_1, build_slot_change_3_28, GameMode,
    RoomManager, TeamSide,
};

/// Lobby server configuration.
#[derive(Debug, Clone)]
pub struct LobbyServerConfig {
    pub bind_addr: SocketAddr,
    pub variant: VariantChoice,
}

/// Global shared name of the last team created in the wizard.
pub static LAST_CREATED_TEAM_NAME: std::sync::RwLock<Option<String>> = std::sync::RwLock::new(None);

/// Global shared club ID of the last team created in the wizard (e.g. 71301 for FenerbahÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â§e, 71302 for Galatasaray, etc.).
pub static LAST_CREATED_CLUB_ID: std::sync::RwLock<Option<u32>> = std::sync::RwLock::new(None);

/// Active user session in the lobby.
#[derive(Debug, Clone)]
pub struct UserSession {
    pub account_id: u64,
    pub nickname: String,
    pub level: u16,
    pub exp: u32, // Experience points (1000 per level)
    pub club_id: u32,
    pub peer_addr: SocketAddr,
    pub current_room_id: Option<u32>,
    pub slot_id: u8,
    pub team_side: TeamSide,
    pub is_ready: bool,
    pub cards_delivered: bool,
    pub gold: u32,
    pub joypara: u32,
    pub active_packs: HashMap<u64, (u32, usize)>,
    pub owned_cards: Vec<u32>,
}

/// Thread-safe shared lobby and room state.
pub struct LobbyState {
    pub next_account_id: AtomicU64,
    pub sessions: HashMap<u64, UserSession>,
    pub client_senders: HashMap<u64, mpsc::UnboundedSender<Vec<u8>>>,
    pub room_manager: RoomManager,
    pub chat_manager: ChatManager,
    pub relay_addr: SocketAddr,
}

impl LobbyState {
    #[must_use]
    pub fn new(relay_addr: SocketAddr) -> Self {
        Self {
            next_account_id: AtomicU64::new(1001),
            sessions: HashMap::new(),
            client_senders: HashMap::new(),
            room_manager: RoomManager::new(),
            chat_manager: ChatManager::new(500),
            relay_addr,
        }
    }

    /// Registers a newly connected client and assigns an account ID.
    pub fn register_client(
        &mut self,
        peer_addr: SocketAddr,
        nickname: String,
        club_id: u32,
        tx: mpsc::UnboundedSender<Vec<u8>>,
    ) -> u64 {
        let account_id = self.next_account_id.fetch_add(1, Ordering::SeqCst);
        let session = UserSession {
            account_id,
            nickname: nickname.clone(),
            level: 1,
            exp: 0,
            club_id,
            peer_addr,
            current_room_id: None,
            slot_id: 0,
            team_side: TeamSide::Home,
            is_ready: false,
            cards_delivered: false,
            gold: 5_000,
            joypara: 5_000,
            active_packs: HashMap::new(),
            owned_cards: Vec::new(),
        };
        self.sessions.insert(account_id, session);
        self.client_senders.insert(account_id, tx);
        info!(
            event_type = "lobby_client_registered",
            account_id = account_id,
            nickname = %nickname,
            peer_addr = %peer_addr,
            "Registered new client session in lobby"
        );
        account_id
    }

    /// Unregisters a client on disconnect and frees any occupied room slot.
    pub fn unregister_client(&mut self, account_id: u64) {
        if let Some(session) = self.sessions.get(&account_id) {
            if let Some(room_id) = session.current_room_id {
                let _ = self.room_manager.leave_room(room_id, account_id);
                info!(
                    event_type = "lobby_client_left_room_on_disconnect",
                    account_id = account_id,
                    room_id = room_id,
                    "Client left room due to disconnect"
                );
            }
        }
        self.sessions.remove(&account_id);
        self.client_senders.remove(&account_id);
        info!(
            event_type = "lobby_client_unregistered",
            account_id = account_id,
            "Unregistered client session from lobby"
        );
    }

    /// Sends a plain packet to a specific client.
    pub fn send_to(&self, account_id: u64, payload: Vec<u8>) {
        if let Some(tx) = self.client_senders.get(&account_id) {
            let _ = tx.send(payload);
        }
    }

    /// Broadcasts a plain packet to all clients connected to the lobby.
    pub fn broadcast_lobby(&self, payload: &[u8]) {
        for tx in self.client_senders.values() {
            let _ = tx.send(payload.to_vec());
        }
    }

    /// Broadcasts a plain packet to all occupants of a specific room.
    pub fn broadcast_room(&self, room_id: u32, payload: &[u8]) {
        if let Some(room) = self.room_manager.get_room(room_id) {
            for slot in &room.slots {
                if let Some(occ) = &slot.occupant {
                    if let Some(tx) = self.client_senders.get(&occ.account_id) {
                        let _ = tx.send(payload.to_vec());
                    }
                }
            }
        }
    }
}

/// Lobby server instance.
pub struct LobbyServer {
    config: LobbyServerConfig,
    rsa_keys: Arc<ServerRsaKeys>,
    state: Arc<RwLock<LobbyState>>,
}

impl LobbyServer {
    #[must_use]
    pub fn new(config: LobbyServerConfig, rsa_keys: Arc<ServerRsaKeys>) -> Self {
        let relay_addr = SocketAddr::new(config.bind_addr.ip(), 20260);
        let state = Arc::new(RwLock::new(LobbyState::new(relay_addr)));
        Self {
            config,
            rsa_keys,
            state,
        }
    }

    /// Overrides default battle relay address.
    #[must_use]
    pub fn with_relay_addr(self, relay_addr: SocketAddr) -> Self {
        let state = Arc::new(RwLock::new(LobbyState::new(relay_addr)));
        Self {
            config: self.config,
            rsa_keys: self.rsa_keys,
            state,
        }
    }

    /// Returns a reference to the shared lobby state.
    #[must_use]
    pub fn state(&self) -> Arc<RwLock<LobbyState>> {
        Arc::clone(&self.state)
    }

    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .with_context(|| format!("Failed to bind lobby server to {}", self.config.bind_addr))?;

        info!(
            event_type = "lobby_server_started",
            bind_addr = %self.config.bind_addr,
            "Lobby server listening on {}", self.config.bind_addr
        );

        loop {
            let (stream, peer_addr) = listener
                .accept()
                .await
                .context("Failed to accept TCP connection on lobby server")?;

            let rsa_keys = Arc::clone(&self.rsa_keys);
            let variant = self.config.variant;
            let state = Arc::clone(&self.state);

            tokio::spawn(async move {
                if let Err(err) =
                    handle_lobby_connection(stream, peer_addr, variant, rsa_keys, state).await
                {
                    error!(
                        event_type = "lobby_connection_error",
                        peer_addr = %peer_addr,
                        error = %err,
                        "Error handling lobby client connection"
                    );
                }
            });
        }
    }
}

/// Dedicated asynchronous writer task per client connection.
///
/// Ensures sequential, monotonic `response_seq` increments and thread-safe frame transmission.
async fn connection_writer_task(
    mut writer: tokio::net::tcp::OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    peer_addr: SocketAddr,
) {
    let mut response_seq = 0u8;

    while let Some(plain) = rx.recv().await {
        let wire_len = wire_len_for(plain.len());
        let frame = build_auth_response_frame(&plain, response_seq, wire_len);

        if let Err(e) = writer.write_all(&frame).await {
            warn!(
                event_type = "lobby_writer_error",
                peer_addr = %peer_addr,
                error = %e,
                "Failed to write frame to lobby client"
            );
            break;
        }

        if let Err(e) = writer.flush().await {
            warn!(
                event_type = "lobby_flush_error",
                peer_addr = %peer_addr,
                error = %e,
                "Failed to flush frame to lobby client"
            );
            break;
        }

        let (opcode_main, opcode_sub) = if plain.len() >= 4 {
            let dword = u32::from_le_bytes([plain[0], plain[1], plain[2], plain[3]]);
            descramble_opcode(dword)
        } else {
            (0, 0)
        };

        debug!(
            event_type = "lobby_frame_transmitted",
            peer_addr = %peer_addr,
            seq = response_seq,
            plain_len = plain.len(),
            wire_len = wire_len,
            frame_len = frame.len(),
            opcode_main = opcode_main,
            opcode_sub = opcode_sub,
            "Transmitted encrypted AniPark frame on lobby connection"
        );

        response_seq = response_seq.wrapping_add(1);
    }
}

/// Helper function to extract chat text (UTF-16LE or ASCII/UTF-8) from decrypted payload.
fn extract_chat_text(payload: &[u8]) -> Option<String> {
    if payload.len() <= 4 {
        return None;
    }
    let body = &payload[4..];

    // Check for UTF-16LE encoding (every second byte null in Latin text)
    if body.len() >= 4 && body[1] == 0 && body[3] == 0 {
        let u16s: Vec<u16> = body
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .take_while(|&c| c != 0)
            .collect();
        if let Ok(s) = String::from_utf16(&u16s) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    // Fallback to UTF-8 / ASCII
    let s = String::from_utf8_lossy(body);
    let trimmed = s.trim_matches('\0').trim();
    if !trimmed.is_empty() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Builds EditTeamPane activation message (100, 15).
/// MEASURED at 0x00A75750 / 0x00A93A95:
///   [payload+9] = formation ID (byte, 1 = 4-4-2)
///   [payload+10] = tactic ID (byte, 1)
///   [payload+11] = slot ID (byte, 1)
/// Calls 0xbeb060 on EditTeamPane to initialize and render the formation & squad.
pub fn build_edit_team_pane_100_15(formation: u8, tactic: u8, slot: u8) -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&scramble_opcode(100, 15).to_le_bytes());
    p[9] = formation;
    p[10] = tactic;
    p[11] = slot;
    p
}

/// Handles a single lobby client connection.
async fn handle_lobby_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    _variant: VariantChoice,
    _rsa_keys: Arc<ServerRsaKeys>,
    state: Arc<RwLock<LobbyState>>,
) -> Result<()> {
    let (mut reader, writer) = stream.into_split();
    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();

    // Spawn dedicated writer loop
    tokio::spawn(connection_writer_task(writer, rx, peer_addr));

    let mut buf = vec![0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let mut setup_sent = false;
    let mut account_id: Option<u64> = None;
    let mut current_nickname = "RealMadrid".to_string();

    info!(
        event_type = "lobby_client_connected",
        peer_addr = %peer_addr,
        "Accepted incoming connection on lobby port"
    );

    loop {
        let n = reader
            .read(&mut buf)
            .await
            .context("Failed to read from lobby connection")?;

        if n == 0 {
            info!(
                event_type = "lobby_client_eof",
                peer_addr = %peer_addr,
                account_id = ?account_id,
                "Client closed the lobby connection"
            );
            break;
        }

        pending.extend_from_slice(&buf[..n]);

        while pending.len() >= 4 {
            if pending[0] != 0x32 {
                warn!(
                    event_type = "lobby_bad_magic",
                    peer_addr = %peer_addr,
                    first_byte = format!("0x{:02x}", pending[0]),
                    "Frame does not start with AniPark magic 0x32; dropping buffer"
                );
                pending.clear();
                break;
            }

            let payload_len = u16::from_le_bytes([pending[1], pending[2]]) as usize;
            let frame_total = 4 + payload_len;
            if pending.len() < frame_total {
                break;
            }

            let client_seq = pending[3];
            let clean = remove_dummy(&pending[4..frame_total], payload_len);
            let decrypted = decrypt_payload(&clean, client_seq);
            pending.drain(..frame_total);

            let opcode_dword = if decrypted.len() >= 4 {
                u32::from_le_bytes([decrypted[0], decrypted[1], decrypted[2], decrypted[3]])
            } else {
                0
            };
            let (main, sub) = descramble_opcode(opcode_dword);

            info!(
                event_type = "lobby_frame_received",
                peer_addr = %peer_addr,
                account_id = ?account_id,
                client_seq = client_seq,
                opcode_main = main,
                opcode_sub = sub,
                opcode_dword = format!("0x{opcode_dword:08x}"),
                decrypted_len = decrypted.len(),
                "Received lobby opcode ({main}, {sub})"
            );

            // 1. Initial Handshake / Cipher Setup
            if main == 0 && sub == 0 && !setup_sent {
                // Determine manager / team nickname
                let mut nick_opt: Option<String> = None;

                // 1. Check if client sent nickname in decrypted packet (UTF-16LE or ASCII)
                if decrypted.len() >= 20 {
                    for &offset in &[8, 12, 14, 16] {
                        if decrypted.len() >= offset + 4 {
                            let u16_chars: Vec<u16> = decrypted[offset..]
                                .chunks_exact(2)
                                .take(16)
                                .take_while(|c| c != &[0, 0])
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .collect();
                            if u16_chars.len() >= 2 && u16_chars.iter().all(|&c| (c >= 0x20 && c <= 0x7E) || c > 0xA0) {
                                let s = String::from_utf16_lossy(&u16_chars);
                                let clean = s.trim();
                                if !clean.is_empty() {
                                    nick_opt = Some(clean.to_string());
                                    break;
                                }
                            }
                        }
                    }
                    if nick_opt.is_none() {
                        for &offset in &[8, 12, 13, 14] {
                            if decrypted.len() >= offset + 3 {
                                let slice = &decrypted[offset..];
                                let bytes: Vec<u8> = slice.iter().copied().take(16).take_while(|&b| b != 0).collect();
                                if bytes.len() >= 2 && bytes.iter().all(|&b| b.is_ascii_graphic()) {
                                    if let Ok(s) = std::str::from_utf8(&bytes) {
                                        let clean = s.trim();
                                        if !clean.is_empty() {
                                            nick_opt = Some(clean.to_string());
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                // 2. If not found in packet, use the team name created in the wizard!
                if nick_opt.is_none() {
                    if let Ok(guard) = LAST_CREATED_TEAM_NAME.read() {
                        if let Some(ref saved) = *guard {
                            if !saved.is_empty() {
                                nick_opt = Some(saved.clone());
                            }
                        }
                    }
                }

                // 3. Fallback
                current_nickname = nick_opt.unwrap_or_else(|| "GoleyKaptan".to_string());

                // Read selected club_id from LAST_CREATED_CLUB_ID or fallback to FenerbahÃƒÆ’Ã†â€™Ãƒâ€šÃ‚Â§e (71301)
                let current_club_id = LAST_CREATED_CLUB_ID
                    .read()
                    .ok()
                    .and_then(|g| *g)
                    .unwrap_or(71301);

                // Register client session
                let aid = state.write().await.register_client(
                    peer_addr,
                    current_nickname.clone(),
                    current_club_id,
                    tx.clone(),
                );
                account_id = Some(aid);

                // Frame 1: Cipher Setup Reply
                let mut plain_setup = [0u8; 28];
                let nick_bytes = current_nickname.as_bytes();
                let copy_len = nick_bytes.len().min(10);
                plain_setup[13..13 + copy_len].copy_from_slice(&nick_bytes[..copy_len]);
                tx.send(plain_setup.to_vec())
                    .context("Failed to enqueue cipher-setup frame")?;

                // Frame 2: LOGIN-OK (0, 1)
                let mut plain_login = [0u8; 28];
                plain_login[0..4].copy_from_slice(&scramble_opcode(0, 0x01).to_le_bytes());
                plain_login[4..4 + copy_len].copy_from_slice(&nick_bytes[..copy_len]);
                plain_login[0x0F] = 0;
                tx.send(plain_login.to_vec())
                    .context("Failed to enqueue login-ok frame")?;

                // Frame 3: Channel Init (0, 3)
                let mut plain_channel = [0u8; 28];
                plain_channel[0..4].copy_from_slice(&scramble_opcode(0, 0x03).to_le_bytes());
                plain_channel[7] = 1;
                tx.send(plain_channel.to_vec())
                    .context("Failed to enqueue channel-init frame")?;

                // Frame 4: Options / Keybindings
                tx.send(PKT_31_CHANNEL_OPT.to_vec())
                    .context("Failed to enqueue channel options")?;

                // Channel status frames (PKT_40..PKT_45)
                tx.send(PKT_40_CHANNEL_0.to_vec())?;
                tx.send(PKT_41_CHANNEL_1.to_vec())?;
                tx.send(PKT_42_CHANNEL_2.to_vec())?;
                tx.send(PKT_43_CHANNEL_3.to_vec())?;
                tx.send(PKT_44_CHANNEL_4.to_vec())?;
                tx.send(PKT_45_CHANNEL_5.to_vec())?;

                // Player summary (5, 5): 5,000 AltÃƒÆ’Ã¢â‚¬ÂÃƒâ€šÃ‚Â±n, 5,000 JoyPara, Level 1
                tx.send(crate::entry::build_player_summary(5_000, 5_000, 1))?;

                // Multi-League & League Clubs (7, 0) and (5, 4)
                tx.send(PKT_35_MULTI_LEAGUE.to_vec())?;
                tx.send(PKT_36_LEAGUE_CLUBS.to_vec())?;

                // Game sound effects & state flags
                tx.send(PKT_38_GAME_103_2.to_vec())?;
                tx.send(PKT_39_GAME_103_10.to_vec())?;

                // Card batch (8, 1) + (8, 4) + (8, 6) for the user's active club
                // Always send full card batch on lobby handshake (new connection = new RB-tree)
                // Per-session cards_delivered flag prevents duplicates within same connection
                let card_batch = crate::entry::build_card_batch(current_club_id);
                let trimmed_batch = crate::entry::apply_card_batch_trim(card_batch);
                tx.send(trimmed_batch)?;
                tx.send(PKT_33_CARD_8_4.to_vec())?;
                tx.send(PKT_34_CARD_8_6.to_vec())?;

                // Card inventory (27, 0) with 11 starting + 5 reserve cards
                tx.send(crate::entry::build_card_inventory(current_club_id))?;

                // EditTeamPane activation (100, 15) to populate formation & squad
                tx.send(build_edit_team_pane_100_15(1, 1, 1))?;

                // Welcome notice and chat pane refresh
                tx.send(build_chat_notice_3_16(10049))?;
                tx.send(build_chat_refresh_3_26())?;

                // Initial Room List
                let rooms = state.read().await.room_manager.list_rooms();
                tx.send(build_room_list_3_1(&rooms))?;

                // Mark cards as delivered so future (8, 1) requests don't duplicate
                if let Some(s) = state.write().await.sessions.get_mut(&aid) {
                    s.cards_delivered = true;
                }

                setup_sent = true;
                info!(
                    event_type = "lobby_setup_completed",
                    peer_addr = %peer_addr,
                    account_id = aid,
                    club_id = current_club_id,
                    nickname = %current_nickname,
                    "Completed full authentic lobby handshake and burst sequence"
                );
                continue;
            }

            // 2. Main Opcode Dispatcher
            match (main, sub) {
                // (0, 5): Peer Endpoint / Battle Relay Ack
                (0, 5) => {
                    let relay_addr = state.read().await.relay_addr;
                    info!(
                        event_type = "peer_endpoint_requested",
                        peer_addr = %peer_addr,
                        relay_addr = %relay_addr,
                        "Replying with Battle Relay peer endpoint (0, 5)"
                    );
                    tx.send(build_peer_endpoint_0_5(relay_addr))?;
                }

                // (0, 6): Channel / Server Select options request
                (0, 6) => {
                    info!(
                        event_type = "channel_select_requested",
                        peer_addr = %peer_addr,
                        "Replying with channel options and room list"
                    );
                    tx.send(PKT_31_CHANNEL_OPT.to_vec())?;
                    tx.send(PKT_35_MULTI_LEAGUE.to_vec())?;
                    tx.send(PKT_36_LEAGUE_CLUBS.to_vec())?;
                    let aid = account_id.unwrap_or(1001);
                    let (gold, joypara, level) = {
                        let st = state.read().await;
                        st.sessions
                            .get(&aid)
                            .map(|s| (s.gold, s.joypara, s.level))
                            .unwrap_or((5_000, 5_000, 1))
                    };
                    // Send dynamic player summary with current AltÃƒÆ’Ã¢â‚¬ÂÃƒâ€šÃ‚Â±n, JoyPara, Level
                    tx.send(crate::entry::build_player_summary(gold, joypara, level))?;
                    tx.send(PKT_38_GAME_103_2.to_vec())?;
                    tx.send(PKT_39_GAME_103_10.to_vec())?;
                    tx.send(PKT_40_CHANNEL_0.to_vec())?;
                    tx.send(PKT_41_CHANNEL_1.to_vec())?;
                    tx.send(PKT_42_CHANNEL_2.to_vec())?;
                    tx.send(PKT_43_CHANNEL_3.to_vec())?;
                    tx.send(PKT_44_CHANNEL_4.to_vec())?;
                    tx.send(PKT_45_CHANNEL_5.to_vec())?;

                    let rooms = state.read().await.room_manager.list_rooms();
                    tx.send(build_room_list_3_1(&rooms))?;
                }

                // (5, 5): Player Summary Request
                (5, 5) => {
                    let aid = account_id.unwrap_or(1001);
                    let (gold, joypara, level) = {
                        let st = state.read().await;
                        st.sessions
                            .get(&aid)
                            .map(|s| (s.gold, s.joypara, s.level))
                            .unwrap_or((5_000, 5_000, 1))
                    };
                    info!(
                        event_type = "lobby_player_summary_requested",
                        peer_addr = %peer_addr,
                        account_id = aid,
                        gold = gold,
                        joypara = joypara,
                        level = level,
                        "Replying with dynamic player summary (5, 5)"
                    );
                    tx.send(crate::entry::build_player_summary(gold, joypara, level))?;
                }

                // (8, 1): Card Library Request (Deduplicated)
                (8, 1) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;
                    let cards_sent = st
                        .sessions
                        .get(&aid)
                        .map(|s| s.cards_delivered)
                        .unwrap_or(false);

                    if !cards_sent {
                        info!(
                            event_type = "lobby_card_batch_delivered",
                            peer_addr = %peer_addr,
                            account_id = aid,
                            "Delivering full card batch (8, 1)"
                        );
                        let club_id = st.sessions.get(&aid).map(|s| s.club_id).unwrap_or(71301);
                        let card_batch = crate::entry::build_card_batch(club_id);
                        let trimmed_batch = crate::entry::apply_card_batch_trim(card_batch);
                        tx.send(trimmed_batch)?;
                        tx.send(PKT_33_CARD_8_4.to_vec())?;
                        tx.send(PKT_34_CARD_8_6.to_vec())?;
                        if let Some(s) = st.sessions.get_mut(&aid) {
                            s.cards_delivered = true;
                        }
                    } else {
                        info!(
                            event_type = "lobby_card_batch_deduplicated",
                            peer_addr = %peer_addr,
                            account_id = aid,
                            "Replying with minimal empty ack for (8, 1) to protect client RB-tree"
                        );
                        let mut resp = vec![0u8; 11];
                        resp[0..4].copy_from_slice(&scramble_opcode(8, 1).to_le_bytes());
                        tx.send(resp)?;
                    }
                }

                // (8, 4) & (8, 6): Card records
                (8, 4) => {
                    tx.send(PKT_33_CARD_8_4.to_vec())?;
                }
                (8, 6) => {
                    tx.send(PKT_34_CARD_8_6.to_vec())?;
                }

                // (3, 1) & (3, 5): Room List Request
                (3, 1) | (3, 5) => {
                    let rooms = state.read().await.room_manager.list_rooms();
                    info!(
                        event_type = "room_list_requested",
                        peer_addr = %peer_addr,
                        rooms_count = rooms.len(),
                        "Replying with room list (3, 1)"
                    );
                    tx.send(build_room_list_3_1(&rooms))?;
                }

                // (3, 3) | (106, 0): Create Game Room Request
                (3, 3) | (106, 0) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    // Extract room title if provided
                    let room_title = if decrypted.len() > 8 {
                        let text = String::from_utf8_lossy(&decrypted[8..]);
                        let clean = text.trim_matches('\0').trim();
                        if !clean.is_empty() {
                            clean.to_string()
                        } else {
                            format!("Oda #{}", aid % 100)
                        }
                    } else {
                        format!("Oda #{}", aid % 100)
                    };

                    let room_id = st.room_manager.create_room(
                        room_title.clone(),
                        None,
                        GameMode::Friendly,
                        aid,
                        current_nickname.clone(),
                        1,
                        1001,
                        6,
                        1,
                        5,
                    );

                    if let Some(s) = st.sessions.get_mut(&aid) {
                        s.current_room_id = Some(room_id);
                        s.slot_id = 0;
                        s.team_side = TeamSide::Home;
                        s.is_ready = true;
                    }

                    info!(
                        event_type = "room_created",
                        peer_addr = %peer_addr,
                        account_id = aid,
                        room_id = room_id,
                        title = %room_title,
                        "Created new game room; sending GameRoomPane open frames"
                    );

                    // Send GameRoomPane activation
                    tx.send(build_game_room_open_106_0(room_id))?;
                    tx.send(build_game_room_setup_3_3())?;

                    // Broadcast updated room list to lobby
                    let rooms = st.room_manager.list_rooms();
                    st.broadcast_lobby(&build_room_list_3_1(&rooms));
                }

                // (3, 30): Create Practice Room Request (Single-player vs AI)
                (3, 30) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    // Extract parameters: stadium_id, duration, difficulty
                    let stadium_id = if decrypted.len() > 8 { decrypted[8] as u32 } else { 1 };
                    let duration = if decrypted.len() > 9 { decrypted[9] as u32 } else { 5 };
                    let difficulty = if decrypted.len() > 10 { decrypted[10] as u32 } else { 1 };

                    let room_id = st.room_manager.create_practice_room(
                        aid,
                        current_nickname.clone(),
                        1, // level
                        1001, // club_id - will be overridden by session's club
                        stadium_id,
                        duration,
                        difficulty,
                    );

                    // Update session with practice room info
                    let player_club_id = {
                        let session = st.sessions.get_mut(&aid).unwrap();
                        session.current_room_id = Some(room_id);
                        session.slot_id = 0;
                        session.team_side = TeamSide::Home;
                        session.is_ready = true;
                        session.club_id
                    };
                    // Update match params with player's actual club
                    if let Some(room) = st.room_manager.get_room_mut(room_id) {
                        room.match_params.home_club_id = player_club_id;
                    }

                    info!(
                        event_type = "practice_room_created",
                        peer_addr = %peer_addr,
                        account_id = aid,
                        room_id = room_id,
                        stadium_id = stadium_id,
                        duration = duration,
                        difficulty = difficulty,
                        "Created practice room for single-player vs AI"
                    );

                    // Send GameRoomPane activation
                    tx.send(build_game_room_open_106_0(room_id))?;
                    tx.send(build_game_room_setup_3_3())?;

                    // Broadcast updated room list to lobby
                    let rooms = st.room_manager.list_rooms();
                    st.broadcast_lobby(&build_room_list_3_1(&rooms));
                }

                // (3, 21): Ready / Unready Toggle
                (3, 21) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    if let Some(room_id) = st.sessions.get(&aid).and_then(|s| s.current_room_id) {
                        match st.room_manager.toggle_ready(room_id, aid) {
                            Ok(new_ready) => {
                                let slot_id = st.sessions.get(&aid).map(|s| s.slot_id).unwrap_or(0);
                                if let Some(s) = st.sessions.get_mut(&aid) {
                                    s.is_ready = new_ready;
                                }

                                info!(
                                    event_type = "player_ready_toggled",
                                    account_id = aid,
                                    room_id = room_id,
                                    slot_id = slot_id,
                                    is_ready = new_ready,
                                    "Player toggled ready state in room"
                                );

                                // Broadcast ready state change to room
                                let ready_pkt = build_ready_toggle_3_21(slot_id, new_ready);
                                st.broadcast_room(room_id, &ready_pkt);

                                // Broadcast notice
                                let notice = if new_ready { 10049 } else { 10050 };
                                st.broadcast_room(room_id, &build_chat_notice_3_16(notice));
                            }
                            Err(e) => {
                                warn!(
                                    event_type = "ready_toggle_error",
                                    account_id = aid,
                                    error = %e,
                                    "Failed to toggle ready state"
                                );
                            }
                        }
                    }
                }

                // (3, 28): Slot Switch / Position Change
                (3, 28) => {
                    let aid = account_id.unwrap_or(1001);
                    let target_slot_id = if decrypted.len() > 4 {
                        decrypted[4]
                    } else {
                        1
                    };

                    let mut st = state.write().await;
                    if let Some(room_id) = st.sessions.get(&aid).and_then(|s| s.current_room_id) {
                        let old_slot = st.sessions.get(&aid).map(|s| s.slot_id).unwrap_or(0);
                        if let Some(room) = st.room_manager.get_room_mut(room_id) {
                            if let Ok(()) = room.change_slot(aid, target_slot_id) {
                                if let Some(s) = st.sessions.get_mut(&aid) {
                                    s.slot_id = target_slot_id;
                                    s.team_side = match target_slot_id {
                                        0..=2 => TeamSide::Home,
                                        3..=5 => TeamSide::Away,
                                        _ => TeamSide::Spectator,
                                    };
                                }

                                info!(
                                    event_type = "player_slot_changed",
                                    account_id = aid,
                                    room_id = room_id,
                                    old_slot = old_slot,
                                    new_slot = target_slot_id,
                                    "Player changed slot in room"
                                );

                                let slot_pkt = build_slot_change_3_28(old_slot, target_slot_id);
                                st.broadcast_room(room_id, &slot_pkt);
                            }
                        }
                    }
                }

                // (3, 20) | (107, 0): Match Start Trigger
                (3, 20) | (107, 0) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    if let Some(room_id) = st.sessions.get(&aid).and_then(|s| s.current_room_id) {
                        match st.room_manager.start_match(room_id, aid) {
                            Ok(match_params) => {
                                info!(
                                    event_type = "lobby_match_started",
                                    account_id = aid,
                                    room_id = room_id,
                                    home_club_id = match_params.home_club_id,
                                    away_club_id = match_params.away_club_id,
                                    stadium_id = match_params.stadium_id,
                                    duration = match_params.duration,
                                    relay_addr = %st.relay_addr,
                                    "Match started! Broadcasting match parameters and battle relay address"
                                );

                                // 1. (3, 20) ShowGameStart countdown
                                let start_pkt = build_match_start_3_20(1);
                                st.broadcast_room(room_id, &start_pkt);

                                // 2. (107, 0) 8 DWORD match setup parameters
                                let setup_pkt = build_match_setup_107_0(&match_params);
                                st.broadcast_room(room_id, &setup_pkt);

                                // 3. (0, 5) Battle Relay address
                                let relay_pkt = build_peer_endpoint_0_5(st.relay_addr);
                                st.broadcast_room(room_id, &relay_pkt);

                                // 4. (2, 0) Kickoff
                                let kickoff_pkt = build_kickoff_2_0();
                                st.broadcast_room(room_id, &kickoff_pkt);
                            }
                            Err(e) => {
                                warn!(
                                    event_type = "match_start_rejected",
                                    account_id = aid,
                                    room_id = room_id,
                                    error = %e,
                                    "Cannot start match: not all players ready or unauthorized"
                                );
                                // Send 10078 notice (waiting for players)
                                tx.send(build_chat_notice_3_16(10078))?;
                            }
                        }
                    }
                }

                // (3, 16) | (3, 26): Chat / Notices
                (3, 16) | (3, 26) => {
                    if let Some(text) = extract_chat_text(&decrypted) {
                        info!(
                            event_type = "chat_message_received",
                            peer_addr = %peer_addr,
                            text = %text,
                            "Received chat message"
                        );

                        // Check for chat command
                        if let Some(cmd) = ChatCommand::parse(&text) {
                            let aid = account_id.unwrap_or(1001);
                            let mut st = state.write().await;

                            match cmd {
                                ChatCommand::Help => {
                                    tx.send(build_chat_notice_3_16(10049))?;
                                }
                                ChatCommand::Ready => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        if let Ok(ready) = st.room_manager.toggle_ready(room_id, aid) {
                                            let slot = st
                                                .sessions
                                                .get(&aid)
                                                .map(|s| s.slot_id)
                                                .unwrap_or(0);
                                            st.broadcast_room(
                                                room_id,
                                                &build_ready_toggle_3_21(slot, ready),
                                            );
                                        }
                                    }
                                }
                                ChatCommand::Start => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        if let Ok(params) =
                                            st.room_manager.start_match(room_id, aid)
                                        {
                                            st.broadcast_room(room_id, &build_match_start_3_20(1));
                                            st.broadcast_room(
                                                room_id,
                                                &build_match_setup_107_0(&params),
                                            );
                                            st.broadcast_room(
                                                room_id,
                                                &build_peer_endpoint_0_5(st.relay_addr),
                                            );
                                            st.broadcast_room(room_id, &build_kickoff_2_0());
                                        }
                                    }
                                }
                                ChatCommand::Leave => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        let _ = st.room_manager.leave_room(room_id, aid);
                                        if let Some(s) = st.sessions.get_mut(&aid) {
                                            s.current_room_id = None;
                                        }
                                        let rooms = st.room_manager.list_rooms();
                                        tx.send(build_room_list_3_1(&rooms))?;
                                    }
                                }
                                ChatCommand::Stadium(sid) => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        if let Some(room) = st.room_manager.get_room_mut(room_id) {
                                            room.match_params.stadium_id = sid;
                                        }
                                    }
                                }
                                ChatCommand::Duration(dur) => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        if let Some(room) = st.room_manager.get_room_mut(room_id) {
                                            room.match_params.duration = dur;
                                        }
                                    }
                                }
                                ChatCommand::Difficulty(diff) => {
                                    if let Some(room_id) =
                                        st.sessions.get(&aid).and_then(|s| s.current_room_id)
                                    {
                                        if let Some(room) = st.room_manager.get_room_mut(room_id) {
                                            room.match_params.difficulty = diff;
                                        }
                                    }
                                }
                                ChatCommand::Rooms => {
                                    let rooms = st.room_manager.list_rooms();
                                    tx.send(build_room_list_3_1(&rooms))?;
                                }
                                ChatCommand::Unknown(_) => {
                                    tx.send(build_chat_notice_3_16(10049))?;
                                }
                            }
                        } else {
                            let aid = account_id.unwrap_or(1001);
                            let st = state.read().await;
                            let in_room = st.sessions.get(&aid).and_then(|s| s.current_room_id);

                            let scope = match in_room {
                                Some(rid) => ChatScope::Room(rid),
                                None => ChatScope::Lobby,
                            };
                            let msg = ChatMessage::new(
                                aid,
                                current_nickname.clone(),
                                scope,
                                text.clone(),
                            );

                            match scope {
                                ChatScope::Room(rid) => {
                                    st.broadcast_room(rid, &build_chat_refresh_3_26());
                                }
                                ChatScope::Lobby => {
                                    st.broadcast_lobby(&build_chat_refresh_3_26());
                                }
                                _ => {}
                            }
                            drop(st);
                            state.write().await.chat_manager.post_message(msg);
                        }
                    } else {
                        tx.send(build_chat_refresh_3_26())?;
                    }
                }

                // (17, 0): Social / Friend Status Ack
                (17, 0) => {
                    let mut resp = vec![0u8; 16];
                    resp[0..4].copy_from_slice(&scramble_opcode(17, 0).to_le_bytes());
                    tx.send(resp)?;
                }

                // (103, 2): Game sound effect
                (103, 2) => {
                    tx.send(PKT_38_GAME_103_2.to_vec())?;
                }

                // (103, 10): Game state flag
                (103, 10) => {
                    tx.send(PKT_39_GAME_103_10.to_vec())?;
                }

                // (105, 0): Channel / Chat status
                (105, 0) => {
                    tx.send(PKT_40_CHANNEL_0.to_vec())?;
                }

                // (34, 0): Burst echo-ack
                (34, 0) => {
                    let mut resp = vec![0u8; 16];
                    resp[0..4].copy_from_slice(&scramble_opcode(34, 0).to_le_bytes());
                    tx.send(resp)?;
                }

                // (5, 6): Shop Quad-Pane Open (CardBookPane, EditCardPane, ItemShop, CardShopPane)
                (5, 6) => {
                    info!(
                        event_type = "shop_quad_pane_requested",
                        peer_addr = %peer_addr,
                        "Client requested shop quad-pane open (5, 6) ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â replying with 710B activator"
                    );
                    tx.send(crate::shop::build_shop_quad_pane_5_6())?;
                }

                // (100, 4): Shop Category Tabs Request -> replies with (100, 3)
                (100, 4) => {
                    info!(
                        event_type = "shop_categories_requested",
                        peer_addr = %peer_addr,
                        "Client requested shop category tabs (100, 4) ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â replying with (100, 3) categories"
                    );
                    tx.send(crate::shop::build_shop_categories_100_3())?;
                }

                // (100, 1): Shop Catalog Items Request -> replies with (100, 1)
                (100, 1) => {
                    info!(
                        event_type = "shop_catalog_requested",
                        peer_addr = %peer_addr,
                        "Client requested shop catalog items (100, 1) ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â replying with 55 authentic catalog items"
                    );
                    tx.send(crate::shop::build_shop_catalog_100_1())?;
                }

                // (100, 0): Pack / Item Purchase Request
                (100, 0) => {
                    let aid = account_id.unwrap_or(1001);
                    let sku_str = if decrypted.len() >= 24 {
                        let raw = &decrypted[8..decrypted.len().min(32)];
                        let end = raw.iter().position(|&b| b == 0 || b < 0x20 || b > 0x7E).unwrap_or(raw.len());
                        String::from_utf8_lossy(&raw[..end]).trim().to_string()
                    } else {
                        "TCP00021".to_string()
                    };

                    let req_pack_id = if decrypted.len() >= 20 {
                        u32::from_le_bytes(decrypted[16..20].try_into().unwrap_or([5, 0, 0, 0]))
                    } else {
                        5
                    };

                    let pack = crate::shop::find_pack(&sku_str, req_pack_id);
                    let mut st = state.write().await;
                    let next_inst = (st.next_account_id.fetch_add(1, Ordering::SeqCst) & 0x00FFFFFF) | 0x00FB6800;

                    if let Some(session) = st.sessions.get_mut(&aid) {
                        if crate::shop::try_purchase_pack(pack, &mut session.gold, &mut session.joypara, 0).is_ok() {
                            session.active_packs.insert(next_inst, (pack.pack_id, pack.card_count));

                            info!(
                                event_type = "pack_purchased",
                                account_id = aid,
                                sku = %pack.sku,
                                name = %pack.name_tr,
                                pack_id = pack.pack_id,
                                instance_id = next_inst,
                                gold_left = session.gold,
                                joypara_left = session.joypara,
                                "Purchased card pack successfully!"
                            );

                            // 1. Pack inventory update (27, 0)
                            tx.send(crate::shop::build_pack_purchase_ack_27_0(next_inst, pack.pack_id))?;
                            // 2. Purchase ACK (27, 2)
                            tx.send(crate::shop::build_purchase_success_27_2(next_inst))?;
                            // 3. Dynamic player summary update (5, 5)
                            tx.send(crate::entry::build_player_summary(session.gold, session.joypara, session.level))?;
                        } else {
                            warn!(
                                event_type = "pack_purchase_failed",
                                account_id = aid,
                                sku = %pack.sku,
                                gold = session.gold,
                                required_gold = pack.price_gold,
                                joypara = session.joypara,
                                required_joypara = pack.price_joypara,
                                "Insufficient funds to purchase pack"
                            );
                            let mut resp = vec![0u8; 16];
                            resp[0..4].copy_from_slice(&scramble_opcode(27, 2).to_le_bytes());
                            resp[4..8].copy_from_slice(&1u32.to_le_bytes()); // failure code
                            tx.send(resp)?;
                        }
                    }
                }

                // (27, 3): Pack Opening Request -> reveals cards
                (27, 3) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    let inst_id = if decrypted.len() >= 12 {
                        u64::from_le_bytes(decrypted[4..12].try_into().unwrap_or([0; 8]))
                    } else {
                        0
                    };

                    let (pack_id, _card_count) = if let Some(session) = st.sessions.get_mut(&aid) {
                        session.active_packs.remove(&inst_id).unwrap_or((5, 20))
                    } else {
                        (5, 20)
                    };

                    let pack = crate::shop::find_pack_by_id(pack_id);
                    let seed = inst_id ^ (aid << 16) ^ 0x5F16F898_u64;
                    let drawn_cards = crate::shop::generate_pack_drop(pack, seed);

                    info!(
                        event_type = "pack_opened",
                        account_id = aid,
                        pack_id = pack_id,
                        instance_id = inst_id,
                        card_count = drawn_cards.len(),
                        "Revealed cards for opened pack!"
                    );

                    if let Some(session) = st.sessions.get_mut(&aid) {
                        session.owned_cards.extend_from_slice(&drawn_cards);
                    }

                    // 1. (27, 3) Pack reveal with card animation triggers (828 bytes)
                    tx.send(crate::shop::build_pack_reveal_27_3(pack_id, &drawn_cards))?;
                    // 2. (27, 4) Pack consumed ACK (16 bytes)
                    tx.send(crate::shop::build_pack_consumed_27_4(inst_id))?;
                }

                // (27, 0): Card inventory request (e.g. opening TakÃƒÆ’Ã¢â‚¬ÂÃƒâ€šÃ‚Â±m/Team pane)
                (27, 0) => {
                    let aid = account_id.unwrap_or(1001);
                    let club_id = state
                        .read()
                        .await
                        .sessions
                        .get(&aid)
                        .map(|s| s.club_id)
                        .unwrap_or(71301);
                    info!(
                        event_type = "lobby_card_inventory_requested",
                        peer_addr = %peer_addr,
                        account_id = aid,
                        club_id = club_id,
                        "Replying with full card inventory (27, 0) for EditTeamPane"
                    );
                    tx.send(crate::entry::build_card_inventory(club_id))?;
                }

                // (27, 2) | (27, 4): Pack inventory / query ping
                (27, 2) | (27, 4) => {
                    let mut resp = vec![0u8; 16];
                    resp[0..4].copy_from_slice(&scramble_opcode(main, sub).to_le_bytes());
                    tx.send(resp)?;
                }

                // (5, 4): League clubs data request
                (5, 4) => {
                    info!(
                        event_type = "lobby_league_clubs_requested",
                        peer_addr = %peer_addr,
                        "Replying with PKT_36_LEAGUE_CLUBS"
                    );
                    tx.send(PKT_36_LEAGUE_CLUBS.to_vec())?;
                }

                // (7, 0): Multi-league records request
                (7, 0) => {
                    info!(
                        event_type = "lobby_multi_league_requested",
                        peer_addr = %peer_addr,
                        "Replying with PKT_35_MULTI_LEAGUE"
                    );
                    tx.send(PKT_35_MULTI_LEAGUE.to_vec())?;
                }

                // (108, 0): Match End Rewards Claim / Sync
                // Client sends this when returning to lobby after a match to sync rewards.
                // Payload: home_score (u32), away_score (u32), is_practice (u8), difficulty (u8)
                (108, 0) => {
                    let aid = account_id.unwrap_or(1001);
                    let mut st = state.write().await;

                    if decrypted.len() >= 12 {
                        let home_score = u32::from_le_bytes([
                            decrypted[4], decrypted[5], decrypted[6], decrypted[7]
                        ]);
                        let away_score = u32::from_le_bytes([
                            decrypted[8], decrypted[9], decrypted[10], decrypted[11]
                        ]);
                        let is_practice = if decrypted.len() > 12 { decrypted[12] } else { 0 };
                        let difficulty = if decrypted.len() > 13 { decrypted[13] as u32 } else { 1 };

                        let (earned_gold, earned_joypara, earned_exp) = if is_practice != 0 {
                            calculate_practice_rewards_lobby(home_score, away_score, difficulty)
                        } else {
                            calculate_match_rewards_lobby(home_score, away_score)
                        };

                        if let Some(session) = st.sessions.get_mut(&aid) {
                            session.gold = session.gold.saturating_add(earned_gold);
                            session.joypara = session.joypara.saturating_add(earned_joypara);
                            let _old_level = session.level;
                            let (new_level, new_exp) = crate::rewards::apply_exp_progression(u32::from(session.level), session.exp, earned_exp);
                            session.level = u16::try_from(new_level).unwrap_or(u16::MAX);
                            session.exp = new_exp;

                            info!(
                                event_type = "match_rewards_synced",
                                account_id = aid,
                                home_score = home_score,
                                away_score = away_score,
                                is_practice = is_practice,
                                earned_gold = earned_gold,
                                earned_joypara = earned_joypara,
                                earned_exp = earned_exp,
                                new_gold = session.gold,
                                new_joypara = session.joypara,
                                new_level = session.level,
                                "Synced match end rewards to lobby session"
                            );
                        }

                        // Send updated player summary
                        let (gold, joypara, level) = {
                            let s = st.sessions.get(&aid).unwrap();
                            (s.gold, s.joypara, s.level)
                        };
                        tx.send(crate::entry::build_player_summary(gold, joypara, level))?;
                    } else {
                        // Send error ack
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(108, 0).to_le_bytes());
                        resp[4] = 0xFF; // Error code
                        tx.send(resp)?;
                    }
                }

                // (100, 15): Edit team pane activation / formation update
                (100, 15) => {
                    let formation = if decrypted.len() > 9 { decrypted[9] } else { 1 };
                    let tactic = if decrypted.len() > 10 { decrypted[10] } else { 1 };
                    let slot = if decrypted.len() > 11 { decrypted[11] } else { 1 };
                    info!(
                        event_type = "edit_team_pane_100_15_req",
                        peer_addr = %peer_addr,
                        formation = formation,
                        tactic = tactic,
                        slot = slot,
                        "Replying to EditTeamPane (100, 15)"
                    );
                    tx.send(build_edit_team_pane_100_15(formation, tactic, slot))?;
                }

                // (100, 10): Shop sound / state ping
                (100, 10) => {
                    let mut resp = vec![0u8; 8];
                    resp[0..4].copy_from_slice(&scramble_opcode(100, 10).to_le_bytes());
                    tx.send(resp)?;
                }

                // No-op handlers (15, 7) / (18, 0) / (19, 0) / (21, 0)
                (15, 7) | (18, 0) | (19, 0) | (21, 0) => {
                    let mut resp = vec![0u8; 16];
                    resp[0..4].copy_from_slice(&scramble_opcode(main, sub).to_le_bytes());
                    tx.send(resp)?;
                }

                // Unmeasured opcodes ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â log for reverse engineering and reply with minimal ack
                _ => {
                    info!(
                        event_type = "lobby_unhandled_opcode",
                        peer_addr = %peer_addr,
                        opcode_main = main,
                        opcode_sub = sub,
                        decrypted_len = decrypted.len(),
                        "Lobby received opcode ({main}, {sub}) ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬ÃƒÂ¢Ã¢â€šÂ¬Ã‚Â echoing minimal frame"
                    );
                    let mut resp = vec![0u8; 16];
                    resp[0..4].copy_from_slice(&scramble_opcode(main, sub).to_le_bytes());
                    tx.send(resp)?;
                }
            }
        }
    }

    // Cleanup session on disconnect
    if let Some(aid) = account_id {
        state.write().await.unregister_client(aid);
    }

    Ok(())
}

/// Calculates rewards for practice mode matches (lobby version).
fn calculate_practice_rewards_lobby(home_score: u32, away_score: u32, difficulty: u32) -> (u32, u32, u32) {
    let base_gold = 500;
    let base_joypara = 100;
    let base_exp = 200;

    // Difficulty multiplier: 1=Easy (1.0x), 2=Normal (1.5x), 3=Hard (2.0x)
    let diff_mult = match difficulty {
        1 => 1.0,
        2 => 1.5,
        3 => 2.0,
        _ => 1.0,
    };

    // Win bonus
    let win_bonus = if home_score > away_score { 1.5 } else if home_score == away_score { 1.0 } else { 0.5 };

    // Goal bonus (up to 5 goals)
    let goal_bonus = 1.0 + (home_score.min(5) as f32 * 0.1);

    let total_mult = diff_mult * win_bonus * goal_bonus;

    (
        (base_gold as f32 * total_mult) as u32,
        (base_joypara as f32 * total_mult) as u32,
        (base_exp as f32 * total_mult) as u32,
    )
}

/// Calculates rewards for regular matches (lobby version).
fn calculate_match_rewards_lobby(home_score: u32, away_score: u32) -> (u32, u32, u32) {
    let base_gold = 1000;
    let base_joypara = 200;
    let base_exp = 500;

    // Win/draw/loss multiplier
    let result_mult = if home_score > away_score { 1.5 } else if home_score == away_score { 1.0 } else { 0.5 };

    // Goal bonus
    let goal_bonus = 1.0 + (home_score.min(5) as f32 * 0.1);

    let total_mult = result_mult * goal_bonus;

    (
        (base_gold as f32 * total_mult) as u32,
        (base_joypara as f32 * total_mult) as u32,
        (base_exp as f32 * total_mult) as u32,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lobby_state_client_lifecycle() {
        let relay_addr: SocketAddr = "127.0.0.1:20260".parse().unwrap();
        let mut state = LobbyState::new(relay_addr);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let peer_addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();

        let aid = state.register_client(peer_addr, "TestPlayer".to_string(), 1001, tx);
        assert_eq!(aid, 1001);
        assert_eq!(state.sessions.len(), 1);

        // Test sending packet to registered client
        state.send_to(aid, vec![1, 2, 3]);
        assert_eq!(rx.recv().await, Some(vec![1, 2, 3]));

        // Unregister
        state.unregister_client(aid);
        assert_eq!(state.sessions.len(), 0);
        assert_eq!(state.client_senders.len(), 0);
    }

    #[tokio::test]
    async fn lobby_room_and_match_start_flow() {
        let relay_addr: SocketAddr = "127.0.0.1:20260".parse().unwrap();
        let mut state = LobbyState::new(relay_addr);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let peer_addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let host_aid = state.register_client(peer_addr, "HostPlayer".to_string(), 1001, tx);

        // Create room
        let room_id = state.room_manager.create_room(
            "Championship".to_string(),
            None,
            GameMode::Friendly,
            host_aid,
            "HostPlayer".to_string(),
            1,
            1001,
            6,
            1,
            5,
        );

        // Host is ready by default
        assert!(state.room_manager.get_room(room_id).unwrap().are_all_ready());

        // Start match
        let params = state.room_manager.start_match(room_id, host_aid).unwrap();
        assert_eq!(params.home_club_id, 1001);

        // Broadcast match start to room
        let setup_pkt = build_match_setup_107_0(&params);
        state.broadcast_room(room_id, &setup_pkt);

        let received = rx.recv().await.unwrap();
        assert_eq!(received.len(), 64);
        assert_eq!(received[0..4], scramble_opcode(107, 0).to_le_bytes());
    }

    #[test]
    fn chat_text_extraction() {
        // Plain ASCII
        let mut plain = vec![0u8; 4];
        plain.extend_from_slice(b"/ready\0");
        assert_eq!(extract_chat_text(&plain), Some("/ready".to_string()));

        // UTF-16LE
        let mut utf16_bytes = vec![0u8; 4];
        for ch in "/start".encode_utf16() {
            utf16_bytes.extend_from_slice(&ch.to_le_bytes());
        }
        utf16_bytes.extend_from_slice(&[0, 0]);
        assert_eq!(extract_chat_text(&utf16_bytes), Some("/start".to_string()));
    }
}
