//! ProudNet Battle Server & P2P Relay Engine.
//!
//! Handles match-time networking for Goley clients via ProudNet transport:
//! - TCP connection listener on port 20260 (and UDP relay socket).
//! - 5-step ProudNet handshake state machine (Opcodes 4, 5, 6, 7, 10).
//! - Server-orchestrated P2P Mesh group creation and AES key distribution.
//! - Server-assisted P2P Relay fallback when UDP holepunching fails.
//! - Battle RMI message dispatcher:
//!   - C2S 5000+ (Match Ready, Kickoff, Pass, Shoot, Foul, Goal, TimeSync, MatchEnd)
//!   - S2C 6000+ (Match Start, Kickoff, Action Broadcast, Goal, TimeSync, MatchEnd Summary)
//!   - C2C 7000+ (P2P direct / relayed player input and ball physics sync)

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use rand::{random, Rng};
use proudnet::{
    ClientEncryptedSessionKeys, CoreMessage, CoreOpcode, Frame, FrameCodec,
    RmiMessage, ServerConnectionHint, ServerConnectionRequestData, ServerConnectSuccess,
    ServerRsaKeys, session_key_success_payload, NOTIFY_CS_ENCRYPTED_SESSION_KEY,
    NOTIFY_SERVER_CONNECTION_REQUEST_DATA,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, RwLock};
use tokio::time::interval;
use tokio_util::codec::{Decoder, Encoder};
use tracing::{debug, error, info, warn};

use crate::entry::VariantChoice;

// ============================================================================
// RMI Identifier Constants
// ============================================================================

/// Battle C2S (Client to Server) RMI Identifiers (5000-5999)
pub mod battle_c2s {
    pub const REQUEST_MATCH_READY: u16 = 5001;
    pub const REQUEST_KICKOFF: u16 = 5002;
    pub const REQUEST_PLAYER_INPUT: u16 = 5003;
    pub const REQUEST_PASS: u16 = 5004;
    pub const REQUEST_SHOOT: u16 = 5005;
    pub const REQUEST_TACKLE_FOUL: u16 = 5006;
    pub const NOTIFY_GOAL: u16 = 5007;
    pub const REQUEST_PAUSE_RESUME: u16 = 5008;
    pub const REQUEST_TIME_SYNC: u16 = 5009;
    pub const REQUEST_MATCH_END: u16 = 5010;
    pub const UPDATE_BALL_POSITION: u16 = 5011;
    pub const UPDATE_PLAYER_STATE: u16 = 5012;
    pub const REQUEST_HALF_TIME: u16 = 5013;
    pub const REQUEST_MATCH_STATS: u16 = 5014;
    pub const REQUEST_SURRENDER: u16 = 5015;
}

/// Battle S2C (Server to Client) RMI Identifiers (6000-6999)
pub mod battle_s2c {
    pub const NOTIFY_MATCH_START: u16 = 6001;
    pub const NOTIFY_KICKOFF: u16 = 6002;
    pub const BROADCAST_PLAYER_INPUT: u16 = 6003;
    pub const BROADCAST_PASS: u16 = 6004;
    pub const BROADCAST_SHOOT: u16 = 6005;
    pub const BROADCAST_FOUL: u16 = 6006;
    pub const BROADCAST_GOAL: u16 = 6007;
    pub const BROADCAST_PAUSE_RESUME: u16 = 6008;
    pub const BROADCAST_TIME_SYNC: u16 = 6009;
    pub const NOTIFY_MATCH_END: u16 = 6010;
    pub const BROADCAST_BALL_POSITION: u16 = 6011;
    pub const BROADCAST_PLAYER_STATE: u16 = 6012;
    pub const NOTIFY_HALF_TIME: u16 = 6013;
    pub const NOTIFY_MATCH_STATS: u16 = 6014;
    pub const NOTIFY_SURRENDER_RESULT: u16 = 6015;
}

/// Battle C2C (Client to Client via P2P / Relay) RMI Identifiers (7000-7999)
pub mod battle_c2c {
    pub const P2P_PING: u16 = 7001;
    pub const P2P_PONG: u16 = 7002;
    pub const P2P_INPUT_FRAME: u16 = 7003;
    pub const P2P_BALL_SYNC: u16 = 7004;
    pub const P2P_PLAYER_MOVE: u16 = 7005;
    pub const P2P_ACTION_TRIGGER: u16 = 7006;
    pub const P2P_GOAL_SYNC: u16 = 7007;
    pub const P2P_QUICK_CHAT: u16 = 7008;
}

/// ProudNet Internal RMI Identifiers (64000+)
pub mod proudnet_internal {
    pub const P2P_GROUP_CREATE: u16 = 64001;
    pub const P2P_GROUP_JOIN_MEMBER: u16 = 64002;
    pub const NOTIFY_P2P_GROUP_CREATE: u16 = 64501;
    pub const NOTIFY_P2P_GROUP_JOIN_MEMBER: u16 = 64502;
    pub const NOTIFY_P2P_GROUP_LEAVE_MEMBER: u16 = 64503;
    pub const NOTIFY_P2P_KEY_DISTRIBUTION: u16 = 64505;
    pub const NOTIFY_HOLEPUNCH: u16 = 64506;
    pub const NOTIFY_RELAY_FALLBACK: u16 = 64507;
}

// ============================================================================
// Match Simulation Constants
// ============================================================================

/// Match tick rate: 30 Hz (33.33 ms per tick)
pub const MATCH_TICK_RATE_HZ: u32 = 30;
pub const MATCH_TICK_INTERVAL_MS: u64 = 1000 / MATCH_TICK_RATE_HZ as u64; // 33 ms

/// Standard football pitch dimensions (meters)
pub const PITCH_HALF_LENGTH: f32 = 52.5; // Goal line at x = ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±52.5
pub const PITCH_HALF_WIDTH: f32 = 34.0;  // Touch line at y = ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±34.0

/// Ball physics constants
pub const BALL_FRICTION: f32 = 0.98;     // Velocity decay per tick
pub const BALL_MAX_SPEED: f32 = 30.0;    // Maximum ball speed (m/s equivalent)
pub const BALL_RADIUS: f32 = 0.11;       // Ball radius for collision
pub const GOAL_WIDTH_HALF: f32 = 3.66;   // Goal posts at y = ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±3.66

/// Match timing constants (seconds)
pub const MATCH_HALF_DURATION_SECS: u32 = 45 * 60; // 45 minutes per half
pub const MATCH_FULL_DURATION_SECS: u32 = 90 * 60; // 90 minutes total
pub const MAX_STOPPAGE_TIME_SECS: u32 = 5 * 60;    // Max 5 min stoppage per half

// ============================================================================
// Configuration & Server Types
// ============================================================================

/// Battle server configuration.
#[derive(Debug, Clone)]
pub struct BattleServerConfig {
    /// TCP and default UDP address to bind on (ProudNet TCP listener, default port 20260).
    pub bind_addr: SocketAddr,
    /// Optional separate UDP relay address (defaults to bind_addr).
    pub udp_bind_addr: Option<SocketAddr>,
    /// Opcode-4 layout variant.
    pub variant: VariantChoice,
}

impl BattleServerConfig {
    #[must_use]
    pub fn new(bind_addr: SocketAddr, variant: VariantChoice) -> Self {
        Self {
            bind_addr,
            udp_bind_addr: None,
            variant,
        }
    }

    #[must_use]
    pub fn tcp_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    #[must_use]
    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_bind_addr.unwrap_or(self.bind_addr)
    }
}

impl Default for BattleServerConfig {
    fn default() -> Self {
        let addr: SocketAddr = "127.0.0.1:20260".parse().expect("valid socket addr");
        Self {
            bind_addr: addr,
            udp_bind_addr: None,
            variant: VariantChoice::VariantA,
        }
    }
}

/// Connected peer session on the Battle Server.
pub struct PeerSession {
    /// ProudNet HostId assigned to this peer (e.g. 10001).
    pub host_id: u32,
    /// Remote TCP socket address.
    pub tcp_addr: SocketAddr,
    /// Remote UDP socket address (discovered via UDP ping/holepunch).
    pub udp_addr: RwLock<Option<SocketAddr>>,
    /// Decrypted AES session key from handshake Opcode 5 (16 or 32 bytes).
    pub aes_session_key: Vec<u8>,
    /// Fast key (RC4 key).
    pub fast_key: Vec<u8>,
    /// Client-supplied user data from Opcode 7.
    pub user_data: Bytes,
    /// Protocol version GUID reported by client.
    pub protocol_version_guid: [u8; 16],
    /// Client internal net version.
    pub internal_version: u32,
    /// Outgoing frame channel to client's TCP writer task.
    pub tx: mpsc::Sender<Frame>,
    /// Active battle room / match room ID if joined.
    pub room_id: RwLock<Option<u32>>,
}

/// P2P Mesh Group orchestrated by the server.
#[derive(Debug, Clone)]
pub struct P2PGroup {
    /// Unique group identifier.
    pub group_id: u32,
    /// HostIds of all group members.
    pub members: Vec<u32>,
    /// AES-128 key generated by server and distributed to all members.
    pub p2p_aes_key: [u8; 16],
}

/// Team statistics in a match.
#[derive(Debug, Clone, Default)]
pub struct TeamStats {
    pub club_id: u32,
    pub score: u32,
    pub shots: u32,
    pub shots_on_target: u32,
    pub passes_completed: u32,
    pub fouls: u32,
    pub yellow_cards: u32,
    pub red_cards: u32,
    pub possession_seconds: f32,
}

/// Match simulation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchPhase {
    Loading,
    FirstHalf,
    HalfTime,
    SecondHalf,
    ExtraTime,
    PenaltyShootout,
    Finished,
    /// Practice/Tutorial match phase (single-player vs AI)
    Practice,
}

/// Ball physics & position tracking.
#[derive(Debug, Clone, Default)]
pub struct BallState {
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub vx: f32,
    pub vy: f32,
    pub vz: f32,
    pub spin: f32,
    pub possessor_host_id: Option<u32>,
}

/// Live battle room instance hosting a match.
pub struct BattleRoom {
    pub room_id: u32,
    pub p2p_group: P2PGroup,
    pub phase: MatchPhase,
    pub home_host_id: u32,
    pub away_host_id: Option<u32>,
    pub home_stats: TeamStats,
    pub away_stats: TeamStats,
    pub ball_state: BallState,
    pub match_time_seconds: u32,
    pub ready_peers: Vec<u32>,
    pub start_time: Instant,
    /// True if this is a practice match (single-player vs AI)
    pub is_practice: bool,
    /// AI bot difficulty (1=Easy, 2=Normal, 3=Hard)
    pub ai_difficulty: u32,
    /// AI bot state for simulation
    pub ai_state: Option<AIBotState>,
    /// Server-authoritative match tick counter (increments at 30Hz)
    pub server_tick: u64,
    /// Stoppage time accumulated this half (seconds)
    pub stoppage_time_seconds: u32,
    /// Pending client inputs awaiting validation (host_id -> (input_params, tick_received))
    pub pending_inputs: HashMap<u32, (Bytes, u64)>,
    /// Last broadcast ball position tick
    pub last_ball_broadcast_tick: u64,
    /// Match tick task handle for cleanup
    pub tick_task_handle: Option<tokio::task::JoinHandle<()>>,
}

/// AI Bot state for practice match simulation.
#[derive(Debug, Clone, Default)]
pub struct AIBotState {
    /// Current action the AI is performing
    pub current_action: AIAction,
    /// Time until next AI decision (seconds)
    pub next_decision_time: u32,
    /// AI ball possession state
    pub has_ball: bool,
    /// AI team score
    pub score: u32,
    /// AI player positions (simplified)
    pub player_positions: [(f32, f32); 11],
    /// Ball position relative to AI
    pub ball_x: f32,
    pub ball_y: f32,
}

/// AI Bot possible actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AIAction {
    #[default]
    Idle,
    MoveToBall,
    Pass,
    Shoot,
    Tackle,
    Intercept,
    Defend,
    CounterAttack,
}

/// Shared state of the Battle Server.
pub struct BattleServerState {
    /// Connected peer sessions indexed by HostId.
    pub sessions: RwLock<HashMap<u32, Arc<PeerSession>>>,
    /// Active battle rooms indexed by room_id.
    pub rooms: RwLock<HashMap<u32, Arc<RwLock<BattleRoom>>>>,
    /// Next HostId generator (starts at 10001).
    pub next_host_id: AtomicU32,
    /// Next RoomId generator (starts at 1).
    pub next_room_id: AtomicU32,
    /// Next P2P GroupId generator (starts at 100).
    pub next_group_id: AtomicU32,
}

impl Default for BattleServerState {
    fn default() -> Self {
        Self::new()
    }
}

impl BattleServerState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            rooms: RwLock::new(HashMap::new()),
            next_host_id: AtomicU32::new(10001),
            next_room_id: AtomicU32::new(1),
            next_group_id: AtomicU32::new(100),
        }
    }

    /// Allocates a new unique HostId.
    pub fn allocate_host_id(&self) -> u32 {
        self.next_host_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Allocates a new unique RoomId.
    pub fn allocate_room_id(&self) -> u32 {
        self.next_room_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Allocates a new unique P2P GroupId.
    pub fn allocate_group_id(&self) -> u32 {
        self.next_group_id.fetch_add(1, Ordering::SeqCst)
    }
}

/// Asynchronous Battle Server service.
pub struct BattleServer {
    config: BattleServerConfig,
    rsa_keys: Arc<ServerRsaKeys>,
    state: Arc<BattleServerState>,
}

impl BattleServer {
    #[must_use]
    pub fn new(config: BattleServerConfig, rsa_keys: Arc<ServerRsaKeys>) -> Self {
        Self {
            config,
            rsa_keys,
            state: Arc::new(BattleServerState::new()),
        }
    }

    /// Returns a reference to the server configuration.
    #[must_use]
    pub fn config(&self) -> &BattleServerConfig {
        &self.config
    }

    /// Returns a reference to the shared battle server state.
    #[must_use]
    pub fn state(&self) -> &Arc<BattleServerState> {
        &self.state
    }

    /// Starts and runs the Battle Server (both TCP listener and UDP relay socket).
    pub async fn run(&self) -> Result<()> {
        let tcp_addr = self.config.tcp_addr();
        let udp_addr = self.config.udp_addr();

        let tcp_listener = TcpListener::bind(tcp_addr)
            .await
            .with_context(|| format!("Failed to bind Battle TCP server to {}", tcp_addr))?;

        let udp_socket = UdpSocket::bind(udp_addr)
            .await
            .with_context(|| format!("Failed to bind Battle UDP relay socket to {}", udp_addr))?;
        let udp_socket = Arc::new(udp_socket);

        info!(
            event_type = "battle_server_started",
            tcp_addr = %tcp_addr,
            udp_addr = %udp_addr,
            "Battle Server & P2P Relay listening on TCP/UDP {}",
            tcp_addr
        );

        // Spawn UDP Relay listener task
        let udp_sock_clone = Arc::clone(&udp_socket);
        let udp_state_clone = Arc::clone(&self.state);
        tokio::spawn(async move {
            run_udp_relay_listener(udp_sock_clone, udp_state_clone).await;
        });

        // Spawn periodic UDP ping task (0x21/0x22 keepalive)
        let ping_udp_sock = Arc::clone(&udp_socket);
        let ping_state = Arc::clone(&self.state);
        tokio::spawn(async move {
            run_udp_ping_task(ping_udp_sock, ping_state).await;
        });

        // Spawn match tick simulation task (30Hz ball physics, time sync)
        let tick_state = Arc::clone(&self.state);
        tokio::spawn(async move {
            run_match_tick_loop(tick_state).await;
        });

        // Main TCP connection accept loop
        loop {
            let (stream, peer_addr) = tcp_listener
                .accept()
                .await
                .context("Failed to accept Battle TCP connection")?;

            let rsa_keys = Arc::clone(&self.rsa_keys);
            let state = Arc::clone(&self.state);
            let variant = self.config.variant;
            let udp_sock = Arc::clone(&udp_socket);

            tokio::spawn(async move {
                if let Err(err) =
                    handle_battle_client(stream, peer_addr, variant, rsa_keys, state, udp_sock).await
                {
                    error!(
                        event_type = "battle_connection_error",
                        peer_addr = %peer_addr,
                        error = %err,
                        "Error in Battle connection handler"
                    );
                }
            });
        }
    }
}

// ============================================================================
// UDP Relay Protocol Constants (from live capture: battle-udp-relay-fan-20260916.md)
// ============================================================================

/// ProudNet UDP magic bytes (0x5713 little-endian)
const PROUDNET_UDP_MAGIC: [u8; 2] = [0x13, 0x57];

/// 8-byte outer header constants per direction
/// C->S: [varies][0x4c][varies][varies][0x1d][0x25][0x18][0x00] (tail: 1d 25 18 00)
/// S->C: [varies][0x4c][varies][varies][0x0d][0x13][0x15][0x00] (tail: 0d 13 15 00)
const UDP_HEADER_BYTE1: u8 = 0x4c; // Byte 1 always 0x4c
const UDP_HEADER_TAIL_CS: [u8; 4] = [0x1d, 0x25, 0x18, 0x00]; // C->S tail (bytes 4-7)
const UDP_HEADER_TAIL_SC: [u8; 4] = [0x0d, 0x13, 0x15, 0x00]; // S->C tail (bytes 4-7)

/// Core UDP opcodes (after outer header + ProudNet frame)
const UDP_OPCODE_GAME_STREAM: u8 = 0x13; // 19: Game stream (compact & nested)
const UDP_OPCODE_P2P_KEY_DIST: u8 = 0x1f; // 31: P2P group key distribution
const UDP_OPCODE_P2P_KEY_ACK: u8 = 0x20; // 32: P2P group key ack/repeat
const UDP_OPCODE_RELAY_PING: u8 = 0x21; // 33: Relay ping - 8-byte token
const UDP_OPCODE_RELAY_PONG: u8 = 0x22; // 34: Relay pong - exact token echo

/// Inner opcode for RC4-encrypted payload in 0x13 nested layout
const UDP_INNER_OPCODE_RC4: u8 = 0x25; // 37: RC4 flag 0x02 (Fast encryption)
const UDP_INNER_OPCODE_RMI: u8 = 0x01; // 1: RMI message inside RC4 layer

/// Minimum UDP packet size (8-byte header + 2-byte magic + 1-byte opcode)
const MIN_UDP_PACKET_SIZE: usize = 11;

// ============================================================================
// UDP Relay Listener Loop
// ============================================================================

async fn run_udp_relay_listener(socket: Arc<UdpSocket>, state: Arc<BattleServerState>) {
    let mut buf = [0u8; 4096];
    info!(
        event_type = "udp_relay_listener_running",
        "UDP Relay & Holepunch listener active (ProudNet UDP 0x5713)"
    );

    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, remote_addr)) => {
                if n < MIN_UDP_PACKET_SIZE {
                    continue;
                }
                debug!(
                    event_type = "udp_datagram_received",
                    remote_addr = %remote_addr,
                    len = n,
                    first_bytes = %hex::encode(&buf[..n.min(16)]),
                    "Received UDP packet on relay socket"
                );

                // Parse 8-byte outer header
                if let Some(parsed) = parse_udp_outer_header(&buf[..n], remote_addr) {
                    let (direction, payload_start, payload) = parsed;

                    // Verify ProudNet magic (0x5713)
                    if payload.len() < 3 || &payload[0..2] != PROUDNET_UDP_MAGIC {
                        debug!(
                            event_type = "udp_invalid_magic",
                            remote_addr = %remote_addr,
                            "Invalid ProudNet UDP magic, skipping"
                        );
                        continue;
                    }

                    let opcode = payload[2];

                    match opcode {
                        UDP_OPCODE_GAME_STREAM => {
                            handle_udp_game_stream(
                                &socket, &state, remote_addr, direction, &payload[3..]
                            ).await;
                        }
                        UDP_OPCODE_P2P_KEY_DIST => {
                            handle_udp_p2p_key_distribution(
                                &socket, &state, remote_addr, direction, &payload[3..]
                            ).await;
                        }
                        UDP_OPCODE_P2P_KEY_ACK => {
                            handle_udp_p2p_key_ack(
                                &socket, &state, remote_addr, direction, &payload[3..]
                            ).await;
                        }
                        UDP_OPCODE_RELAY_PING => {
                            handle_udp_relay_ping(
                                &socket, &state, remote_addr, direction, &payload[3..]
                            ).await;
                        }
                        UDP_OPCODE_RELAY_PONG => {
                            handle_udp_relay_pong(
                                &socket, &state, remote_addr, direction, &payload[3..]
                            ).await;
                        }
                        _ => {
                            debug!(
                                event_type = "udp_unknown_opcode",
                                remote_addr = %remote_addr,
                                opcode = opcode,
                                "Unknown UDP opcode received"
                            );
                        }
                    }
                }
            }
            Err(err) => {
                warn!(
                    event_type = "udp_recv_error",
                    error = %err,
                    "Error receiving UDP relay datagram"
                );
            }
        }
    }
}

/// Parses the 8-byte outer UDP header.
/// Returns (direction_is_cs, payload_start_offset, payload_bytes) or None if invalid.
fn parse_udp_outer_header(buf: &[u8], remote_addr: SocketAddr) -> Option<(bool, usize, &[u8])> {
    if buf.len() < 8 {
        return None;
    }

    // Byte 1 must be 0x4c
    if buf[1] != UDP_HEADER_BYTE1 {
        return None;
    }

    // Check tail bytes (4-7) to determine direction
    let tail = &buf[4..8];
    let direction_cs = tail == UDP_HEADER_TAIL_CS;
    let direction_sc = tail == UDP_HEADER_TAIL_SC;

    if !direction_cs && !direction_sc {
        debug!(
            event_type = "udp_invalid_tail",
            remote_addr = %remote_addr,
            tail = %hex::encode(tail),
            "Invalid UDP header tail bytes"
        );
        return None;
    }

    // Payload starts after 8-byte header
    Some((direction_cs, 8, &buf[8..]))
}

/// Handles UDP opcode 0x13: Game Stream (compact & nested layouts)
async fn handle_udp_game_stream(
    socket: &UdpSocket,
    state: &BattleServerState,
    remote_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    if payload.is_empty() {
        return;
    }

    debug!(
        event_type = "udp_game_stream",
        remote_addr = %remote_addr,
        direction_cs = direction_cs,
        len = payload.len(),
        "Processing UDP game stream"
    );

    // Check for nested layout: inner opcode 0x25 (RC4) followed by 0x01 (RMI)
    if payload.len() >= 2 && payload[0] == UDP_INNER_OPCODE_RC4 && payload[1] == UDP_INNER_OPCODE_RMI {
        // Nested layout: [0x25][0x01][RC4-encrypted RMI payload]
        if payload.len() < 3 {
            return;
        }

        // Find the peer session to get the group AES key for RC4 decryption
        let peer = find_peer_by_udp_addr(state, remote_addr).await;
        if let Some(peer) = peer {
            let room_id_opt = *peer.room_id.read().await;
            if let Some(room_id) = room_id_opt {
                let rooms = state.rooms.read().await;
                if let Some(room_lock) = rooms.get(&room_id) {
                    let room = room_lock.read().await;
                    let group_aes_key = room.p2p_group.p2p_aes_key;
                    drop(room);
                    drop(rooms);

                    // Decrypt the RC4 payload using group AES key
                    let mut rc4_payload = payload[2..].to_vec();
                    proudnet::rc4_with_group_key(&group_aes_key, &mut rc4_payload);

                    // Process decrypted RMI message
                    if let Ok(rmi) = proudnet::RmiMessage::decode(Bytes::from(rc4_payload)) {
                        // state is &BattleServerState here, need to pass Arc
                        // For UDP dispatch, we need to pass the Arc, but we only have a reference
                        // Since we can't clone BattleServerState, we'll just pass the reference
                        // and let the UDP handler work with the reference
                        dispatch_udp_rmi(&peer, rmi, state).await;
                    }
                }
            }
        }
    } else {
        // Compact layout: direct u32 groups (positions/timestamps)
        // Forward to other room members
        relay_udp_to_room_members(socket, state, remote_addr, direction_cs, payload).await;
    }
}

/// Handles UDP opcode 0x1f: P2P Group Key Distribution (16-byte key from ConnectSucc)
async fn handle_udp_p2p_key_distribution(
    socket: &UdpSocket,
    state: &BattleServerState,
    remote_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    // Payload should be 16 bytes (AES-128 key)
    if payload.len() < 16 {
        return;
    }

    debug!(
        event_type = "udp_p2p_key_dist",
        remote_addr = %remote_addr,
        direction_cs = direction_cs,
        "P2P group key distribution received"
    );

    // Find peer and their room
    let peer = find_peer_by_udp_addr(state, remote_addr).await;
    if let Some(peer) = peer {
        let room_id_opt = *peer.room_id.read().await;
        if let Some(room_id) = room_id_opt {
            let rooms = state.rooms.write().await;
            if let Some(room_lock) = rooms.get(&room_id) {
                let mut room = room_lock.write().await;
                // Update the P2P group AES key
                let mut new_key = [0u8; 16];
                new_key.copy_from_slice(&payload[..16]);
                room.p2p_group.p2p_aes_key = new_key;

                info!(
                    event_type = "p2p_group_key_updated",
                    room_id = room_id,
                    peer_host_id = peer.host_id,
                    "P2P group AES key updated via UDP"
                );

                // Send ack (0x20) back
                send_udp_p2p_key_ack(socket, remote_addr, direction_cs).await;
            }
        }
    }
}

/// Handles UDP opcode 0x20: P2P Group Key Ack/Repeat
async fn handle_udp_p2p_key_ack(
    socket: &UdpSocket,
    state: &BattleServerState,
    remote_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    debug!(
        event_type = "udp_p2p_key_ack",
        remote_addr = %remote_addr,
        direction_cs = direction_cs,
        len = payload.len(),
        "P2P group key ack received"
    );
    // Acknowledgment received - could track key sync status here
    // For now just log it
}

/// Handles UDP opcode 0x21: Relay Ping (8-byte token)
async fn handle_udp_relay_ping(
    socket: &UdpSocket,
    state: &BattleServerState,
    remote_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    // Payload: 8-byte token
    if payload.len() < 8 {
        return;
    }

    let mut token = [0u8; 8];
    token.copy_from_slice(&payload[..8]);

    debug!(
        event_type = "udp_relay_ping",
        remote_addr = %remote_addr,
        direction_cs = direction_cs,
        token = %hex::encode(token),
        "Relay ping received, sending pong"
    );

    // Echo back exact token as pong (opcode 0x22)
    send_udp_relay_pong(socket, remote_addr, direction_cs, &token).await;
}

/// Handles UDP opcode 0x22: Relay Pong (exact token echo)
async fn handle_udp_relay_pong(
    socket: &UdpSocket,
    state: &BattleServerState,
    remote_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    if payload.len() < 8 {
        return;
    }

    let token = &payload[..8];
    debug!(
        event_type = "udp_relay_pong",
        remote_addr = %remote_addr,
        direction_cs = direction_cs,
        token = %hex::encode(token),
        "Relay pong received"
    );
    // Pong received - connection health confirmed
}

/// Sends UDP P2P Key Ack (opcode 0x20)
async fn send_udp_p2p_key_ack(socket: &UdpSocket, remote_addr: SocketAddr, direction_cs: bool) {
    let mut buf = Vec::with_capacity(8 + 3);
    build_udp_outer_header(&mut buf, !direction_cs); // Reply in opposite direction
    buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
    buf.push(UDP_OPCODE_P2P_KEY_ACK);
    // No payload for ack
    let _ = socket.send_to(&buf, remote_addr).await;
}

/// Sends UDP Relay Pong (opcode 0x22) with exact token echo
async fn send_udp_relay_pong(socket: &UdpSocket, remote_addr: SocketAddr, direction_cs: bool, token: &[u8; 8]) {
    let mut buf = Vec::with_capacity(8 + 3 + 8);
    build_udp_outer_header(&mut buf, !direction_cs); // Reply in opposite direction
    buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
    buf.push(UDP_OPCODE_RELAY_PONG);
    buf.extend_from_slice(token);
    let _ = socket.send_to(&buf, remote_addr).await;
}

/// Builds the 8-byte outer UDP header
fn build_udp_outer_header(buf: &mut Vec<u8>, direction_cs: bool) {
    // Byte 0: varies (use 0 for server-to-client, 1 for client-to-server)
    buf.push(if direction_cs { 1 } else { 0 });
    // Byte 1: always 0x4c
    buf.push(UDP_HEADER_BYTE1);
    // Bytes 2-3: varies (use sequence/placeholder)
    buf.extend_from_slice(&[0x00, 0x00]);
    // Bytes 4-7: tail based on direction
    if direction_cs {
        buf.extend_from_slice(&UDP_HEADER_TAIL_CS);
    } else {
        buf.extend_from_slice(&UDP_HEADER_TAIL_SC);
    }
}

/// Finds a peer session by their registered UDP address
async fn find_peer_by_udp_addr(state: &BattleServerState, udp_addr: SocketAddr) -> Option<Arc<PeerSession>> {
    let sessions = state.sessions.read().await;
    for peer in sessions.values() {
        if *peer.udp_addr.read().await == Some(udp_addr) {
            return Some(Arc::clone(peer));
        }
    }
    None
}

/// Relays UDP payload to other members of the peer's room
async fn relay_udp_to_room_members(
    socket: &UdpSocket,
    state: &BattleServerState,
    src_addr: SocketAddr,
    direction_cs: bool,
    payload: &[u8],
) {
    let peer = find_peer_by_udp_addr(state, src_addr).await;
    if let Some(peer) = peer {
        let room_id_opt = *peer.room_id.read().await;
        if let Some(room_id) = room_id_opt {
            let rooms = state.rooms.read().await;
            if let Some(room_lock) = rooms.get(&room_id) {
                let room = room_lock.read().await;
                let members = room.p2p_group.members.clone();
                let group_aes_key = room.p2p_group.p2p_aes_key;
                drop(room);
                drop(rooms);

                let sessions = state.sessions.read().await;
                for member_id in members {
                    if member_id != peer.host_id {
                        if let Some(target_peer) = sessions.get(&member_id) {
                            if let Some(target_udp) = *target_peer.udp_addr.read().await {
                                // Build relay packet with proper outer header (server->client direction)
                                let mut relay_buf = Vec::with_capacity(8 + payload.len());
                                build_udp_outer_header(&mut relay_buf, false); // S->C
                                relay_buf.extend_from_slice(payload);
                                let _ = socket.send_to(&relay_buf, target_udp).await;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Dispatches a decrypted RMI message received via UDP
async fn dispatch_udp_rmi(peer: &PeerSession, rmi: proudnet::RmiMessage, state: &BattleServerState) {
    debug!(
        event_type = "udp_rmi_dispatched",
        host_id = peer.host_id,
        rmi_id = rmi.id,
        "Dispatching UDP RMI"
    );

    // Reuse existing TCP RMI handlers for consistency
    match rmi.id {
        // C2C messages (7000+): Player input, ball sync, etc.
        7000..=7999 => {
            relay_c2c_message(peer, rmi.id, rmi.parameters, state).await.ok();
        }
        // Other RMIs: forward to TCP handlers
        _ => {
            // For TCP handlers, we need Arc, but we only have a reference
            // Since we can't clone, we'll skip non-C2C messages for UDP
            // (They should come via TCP anyway)
        }
    }
}

/// Periodic UDP ping task (opcode 0x21/0x22) for relay keepalive
/// Sends 8-byte token ping every 5 seconds, expects exact echo pong
async fn run_udp_ping_task(socket: Arc<UdpSocket>, state: Arc<BattleServerState>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
    info!(
        event_type = "udp_ping_task_started",
        "UDP ping/pong keepalive task started (5s interval)"
    );

    loop {
        interval.tick().await;

        let sessions = state.sessions.read().await;
        for peer in sessions.values() {
            if let Some(udp_addr) = *peer.udp_addr.read().await {
                // Generate random 8-byte token
                let mut token = [0u8; 8];
                use rand::RngCore;
                rand::thread_rng().fill_bytes(&mut token);

                // Build ping packet (opcode 0x21)
                let mut buf = Vec::with_capacity(8 + 3 + 8);
                build_udp_outer_header(&mut buf, false); // S->C direction
                buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
                buf.push(UDP_OPCODE_RELAY_PING);
                buf.extend_from_slice(&token);

                let _ = socket.send_to(&buf, udp_addr).await;

                debug!(
                    event_type = "udp_ping_sent",
                    host_id = peer.host_id,
                    udp_addr = %udp_addr,
                    token = %hex::encode(token),
                    "Sent UDP relay ping"
                );
            }
        }
    }
}

/// Match tick simulation loop (30Hz) for ball physics, time sync, goal detection
async fn run_match_tick_loop(state: Arc<BattleServerState>) {
    const TICK_RATE_HZ: u64 = 30;
    const TICK_INTERVAL_MS: u64 = 1000 / TICK_RATE_HZ;
    const PITCH_HALF_LENGTH: f32 = 52.5; // Standard pitch half-length

    let mut interval = tokio::time::interval(std::time::Duration::from_millis(TICK_INTERVAL_MS));
    info!(
        event_type = "match_tick_loop_started",
        tick_rate_hz = TICK_RATE_HZ,
        "Match tick simulation loop started (30Hz)"
    );

    loop {
        interval.tick().await;

        // Snapshot rooms to avoid holding locks across awaits
        let room_snapshots: Vec<_> = {
            let rooms = state.rooms.read().await;
            rooms
                .iter()
                .filter_map(|(id, lock)| {
                    let room = lock.try_write().ok()?;
                    if matches!(
                        room.phase,
                        MatchPhase::FirstHalf | MatchPhase::SecondHalf | MatchPhase::ExtraTime
                    ) {
                        Some((*id, room.p2p_group.members.clone(), room.phase, room.server_tick,
                              room.ball_state.clone(), room.home_stats.score, room.away_stats.score,
                              room.home_host_id, room.start_time, room.stoppage_time_seconds))
                    } else {
                        None
                    }
                })
                .collect()
        };

        for (room_id, members, phase, server_tick, mut ball_state, home_score, away_score,
             home_host_id, start_time, stoppage_time_seconds) in room_snapshots {

            // Increment server tick
            let new_tick = server_tick + 1;

            // Update room tick in state
            {
                let rooms = state.rooms.read().await;
                if let Some(room_lock) = rooms.get(&room_id) {
                    if let Ok(mut room) = room_lock.try_write() {
                        room.server_tick = new_tick;
                    }
                }
            }

            // Ball physics update (simple Euler integration with friction)
            let mut goal_scored = false;
            let mut goal_scorer_side = "";

            if ball_state.possessor_host_id.is_none() {
                const FRICTION: f32 = 0.98;
                const PITCH_HALF_WIDTH: f32 = 34.0;
                const GOAL_Y_MIN: f32 = -7.32 / 2.0;
                const GOAL_Y_MAX: f32 = 7.32 / 2.0;

                ball_state.vx *= FRICTION;
                ball_state.vy *= FRICTION;
                ball_state.vz *= FRICTION;

                ball_state.x += ball_state.vx;
                ball_state.y += ball_state.vy;
                ball_state.z += ball_state.vz;

                // Wall collisions
                if ball_state.x > PITCH_HALF_LENGTH {
                    ball_state.x = PITCH_HALF_LENGTH;
                    ball_state.vx *= -0.5;
                } else if ball_state.x < -PITCH_HALF_LENGTH {
                    ball_state.x = -PITCH_HALF_LENGTH;
                    ball_state.vx *= -0.5;
                }

                if ball_state.y > PITCH_HALF_WIDTH {
                    ball_state.y = PITCH_HALF_WIDTH;
                    ball_state.vy *= -0.5;
                } else if ball_state.y < -PITCH_HALF_WIDTH {
                    ball_state.y = -PITCH_HALF_WIDTH;
                    ball_state.vy *= -0.5;
                }

                // Goal detection
                // Home goal (left side) - away team scores
                if ball_state.x <= -PITCH_HALF_LENGTH
                    && ball_state.y >= GOAL_Y_MIN
                    && ball_state.y <= GOAL_Y_MAX
                {
                    goal_scored = true;
                    goal_scorer_side = "away";
                }
                // Away goal (right side) - home team scores
                else if ball_state.x >= PITCH_HALF_LENGTH
                    && ball_state.y >= GOAL_Y_MIN
                    && ball_state.y <= GOAL_Y_MAX
                {
                    goal_scored = true;
                    goal_scorer_side = "home";
                }
            }

            // Update ball state in room (clone first since we need it for broadcast)
            let ball_state_for_broadcast = ball_state.clone();
            {
                let rooms = state.rooms.read().await;
                if let Some(room_lock) = rooms.get(&room_id) {
                    if let Ok(mut room) = room_lock.try_write() {
                        room.ball_state = ball_state;
                    }
                }
            }

            // Handle goal
            if goal_scored {
                let (new_home_score, new_away_score) = if goal_scorer_side == "away" {
                    (home_score, away_score + 1)
                } else {
                    (home_score + 1, away_score)
                };

                info!(
                    event_type = "match_goal_auto",
                    room_id = room_id,
                    scorer_side = goal_scorer_side,
                    home_score = new_home_score,
                    away_score = new_away_score,
                    "Auto-detected goal"
                );

                // Update scores in room
                {
                    let rooms = state.rooms.read().await;
                    if let Some(room_lock) = rooms.get(&room_id) {
                        if let Ok(mut room) = room_lock.try_write() {
                            if goal_scorer_side == "away" {
                                room.away_stats.score = new_away_score;
                            } else {
                                room.home_stats.score = new_home_score;
                            }
                        }
                    }
                }

                // Broadcast goal
                let mut goal_params = BytesMut::with_capacity(16);
                goal_params.put_u32_le(0);
                goal_params.put_u32_le(new_home_score);
                goal_params.put_u32_le(new_away_score);
                let goal_frame = build_rmi_frame(battle_s2c::BROADCAST_GOAL, goal_params.freeze());

                let sessions = state.sessions.read().await;
                for member_id in &members {
                    if let Some(member) = sessions.get(member_id) {
                        let _ = member.tx.send(goal_frame.clone()).await;
                    }
                }
            }

            // Periodic ball position broadcast (every 5 ticks = ~6Hz)
            if new_tick % 5 == 0 {
                let mut ball_params = BytesMut::with_capacity(16);
                ball_params.put_u32_le(ball_state_for_broadcast.x.to_bits());
                ball_params.put_u32_le(ball_state_for_broadcast.y.to_bits());
                ball_params.put_u32_le(ball_state_for_broadcast.z.to_bits());
                let ball_frame = build_rmi_frame(battle_s2c::BROADCAST_BALL_POSITION, ball_params.freeze());

                let sessions = state.sessions.read().await;
                for member_id in &members {
                    if let Some(member) = sessions.get(member_id) {
                        let _ = member.tx.send(ball_frame.clone()).await;
                    }
                }
            }

            // Time sync broadcast (every 30 ticks = 1Hz)
            if new_tick % 30 == 0 {
                let elapsed = start_time.elapsed().as_secs() as u32;
                let half = match phase {
                    MatchPhase::FirstHalf => 1,
                    MatchPhase::SecondHalf => 2,
                    MatchPhase::ExtraTime => 3,
                    _ => 1,
                };

                let mut sync_params = BytesMut::with_capacity(16);
                sync_params.put_u32_le(elapsed);
                sync_params.put_u32_le(half);
                sync_params.put_u32_le(stoppage_time_seconds);
                sync_params.put_u32_le(home_score);
                sync_params.put_u32_le(away_score);
                let sync_frame = build_rmi_frame(battle_s2c::BROADCAST_TIME_SYNC, sync_params.freeze());

                let sessions = state.sessions.read().await;
                for member_id in &members {
                    if let Some(member) = sessions.get(member_id) {
                        let _ = member.tx.send(sync_frame.clone()).await;
                    }
                }
            }

            // Half-time / Full-time transition
            if new_tick % (TICK_RATE_HZ * 60 * 45) == 0 {
                let mut should_transition = false;
                let mut new_phase = phase;

                if phase == MatchPhase::FirstHalf {
                    new_phase = MatchPhase::HalfTime;
                    should_transition = true;
                } else if phase == MatchPhase::SecondHalf {
                    new_phase = MatchPhase::Finished;
                    should_transition = true;
                }

                if should_transition {
                    // Update phase in room
                    {
                        let rooms = state.rooms.read().await;
                        if let Some(room_lock) = rooms.get(&room_id) {
                            if let Ok(mut room) = room_lock.try_write() {
                                room.phase = new_phase;
                            }
                        }
                    }

                    if new_phase == MatchPhase::HalfTime {
                        info!(
                            event_type = "match_half_time",
                            room_id = room_id,
                            "Half-time reached"
                        );

                        let ht_frame = build_rmi_frame(battle_s2c::NOTIFY_HALF_TIME, Bytes::new());
                        let sessions = state.sessions.read().await;
                        for member_id in &members {
                            if let Some(member) = sessions.get(member_id) {
                                let _ = member.tx.send(ht_frame.clone()).await;
                            }
                        }
                    } else if new_phase == MatchPhase::Finished {
                        info!(
                            event_type = "match_full_time",
                            room_id = room_id,
                            home_score = home_score,
                            away_score = away_score,
                            "Full-time reached"
                        );

                        let mut end_params = BytesMut::with_capacity(32);
                        end_params.put_u32_le(home_score);
                        end_params.put_u32_le(away_score);
                        end_params.put_u32_le(home_host_id);
                        end_params.put_u32_le(100);
                        end_params.put_u32_le(250);
                        let end_frame = build_rmi_frame(battle_s2c::NOTIFY_MATCH_END, end_params.freeze());

                        let sessions = state.sessions.read().await;
                        for member_id in &members {
                            if let Some(member) = sessions.get(member_id) {
                                let _ = member.tx.send(end_frame.clone()).await;
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// TCP Client Connection & Handshake State Machine
// ============================================================================

async fn handle_battle_client(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    variant: VariantChoice,
    rsa_keys: Arc<ServerRsaKeys>,
    state: Arc<BattleServerState>,
    udp_socket: Arc<UdpSocket>,
) -> Result<()> {
    let mut codec = FrameCodec::new(1_048_576);
    let mut decode_buf = BytesMut::with_capacity(65536);
    let mut read_buf = [0u8; 8192];

    info!(
        event_type = "battle_client_connected",
        peer_addr = %peer_addr,
        "New ProudNet Battle client connection established"
    );

    // ------------------------------------------------------------------------
    // Step 1: Send Opcode 4 (NotifyServerConnectionHint)
    // ------------------------------------------------------------------------
    let hint = ServerConnectionHint::probe_default(
        variant.fast_key_field(),
        rsa_keys.public_key_pkcs1_der().clone(),
    );
    let hint_payload = hint
        .encode_payload()
        .context("Failed to encode opcode-4 connection hint")?;

    let mut frame_bytes = BytesMut::new();
    codec
        .encode(Frame::new(hint_payload), &mut frame_bytes)
        .context("Failed to frame opcode-4 payload")?;

    stream
        .write_all(&frame_bytes)
        .await
        .context("Failed to write opcode-4 to battle stream")?;
    stream.flush().await.context("Failed to flush battle stream")?;

    info!(
        event_type = "handshake_opcode4_sent",
        peer_addr = %peer_addr,
        bytes_sent = frame_bytes.len(),
        "Sent Opcode 4 (NotifyServerConnectionHint) to client"
    );

    // ------------------------------------------------------------------------
    // Step 2: Receive Opcode 5 (NotifyCSEncryptedSessionKey)
    // ------------------------------------------------------------------------
    let session_keys = loop {
        if let Some(frame) = codec.decode(&mut decode_buf)? {
            let opcode = frame.payload.first().copied();
            if opcode == Some(NOTIFY_CS_ENCRYPTED_SESSION_KEY) {
                let keys = ClientEncryptedSessionKeys::decode_payload(frame.payload, 1024, 1024)
                    .context("Failed to decode opcode-5 ClientEncryptedSessionKeys")?;
                break keys;
            } else {
                warn!(
                    event_type = "unexpected_opcode_step2",
                    opcode = ?opcode,
                    "Expected Opcode 5, received other opcode"
                );
            }
        }
        let n = stream.read(&mut read_buf).await?;
        if n == 0 {
            return Ok(());
        }
        decode_buf.extend_from_slice(&read_buf[..n]);
    };

    // Decrypt AES session key using RSA-OAEP
    let aes_session_key = rsa_keys
        .decrypt_oaep_sha256(&session_keys.encrypted_session_key)
        .or_else(|_| rsa_keys.decrypt_oaep_sha1(&session_keys.encrypted_session_key))
        .context("Failed to decrypt AES session key via RSA-OAEP")?;

    info!(
        event_type = "handshake_opcode5_decrypted",
        peer_addr = %peer_addr,
        aes_key_len = aes_session_key.len(),
        fast_key_len = session_keys.encrypted_fast_session_key.len(),
        "Successfully decrypted client AES session key"
    );

    // ------------------------------------------------------------------------
    // Step 3: Send Opcode 6 (NotifyCSSessionKeySuccess)
    // ------------------------------------------------------------------------
    let mut frame_bytes = BytesMut::new();
    codec
        .encode(Frame::new(session_key_success_payload()), &mut frame_bytes)
        .context("Failed to frame opcode-6 payload")?;
    stream
        .write_all(&frame_bytes)
        .await
        .context("Failed to send opcode-6 to client")?;
    stream.flush().await?;

    info!(
        event_type = "handshake_opcode6_sent",
        peer_addr = %peer_addr,
        "Sent Opcode 6 (NotifyCSSessionKeySuccess) to client"
    );

    // ------------------------------------------------------------------------
    // Step 4: Receive Opcode 7 (NotifyServerConnectionRequestData)
    // ------------------------------------------------------------------------
    let req_data = loop {
        if let Some(frame) = codec.decode(&mut decode_buf)? {
            let opcode = frame.payload.first().copied();
            if opcode == Some(NOTIFY_SERVER_CONNECTION_REQUEST_DATA) {
                let req = ServerConnectionRequestData::decode_payload(frame.payload, 4096)
                    .context("Failed to decode opcode-7 ServerConnectionRequestData")?;
                break req;
            } else {
                warn!(
                    event_type = "unexpected_opcode_step4",
                    opcode = ?opcode,
                    "Expected Opcode 7, received other opcode"
                );
            }
        }
        let n = stream.read(&mut read_buf).await?;
        if n == 0 {
            return Ok(());
        }
        decode_buf.extend_from_slice(&read_buf[..n]);
    };

    info!(
        event_type = "handshake_opcode7_received",
        peer_addr = %peer_addr,
        internal_version = req_data.internal_version,
        guid = %hex::encode(&req_data.protocol_version_guid_wire),
        user_data_len = req_data.user_data.len(),
        "Received Opcode 7 (NotifyServerConnectionRequestData) from client"
    );

    // ------------------------------------------------------------------------
    // Step 5: Send Opcode 10 (NotifyServerConnectSuccess)
    // ------------------------------------------------------------------------
    let host_id = state.allocate_host_id();

    // Create peer session first (needed for setup_client_battle_room to assign room)
    let (tx, mut rx) = mpsc::channel::<Frame>(256);
    let peer_session = Arc::new(PeerSession {
        host_id,
        tcp_addr: peer_addr,
        udp_addr: RwLock::new(None),
        aes_session_key: aes_session_key.clone(),
        fast_key: session_keys.encrypted_fast_session_key.to_vec(),
        user_data: req_data.user_data,
        protocol_version_guid: req_data.protocol_version_guid_wire,
        internal_version: req_data.internal_version,
        tx: tx.clone(),
        room_id: RwLock::new(None),
    });

    state
        .sessions
        .write()
        .await
        .insert(host_id, Arc::clone(&peer_session));

    // Automatically create or assign a battle match room for this client
    // This assigns the room and generates the P2P group key
    setup_client_battle_room(Arc::clone(&peer_session), Arc::clone(&state)).await;

    // Now get the P2P group key from the assigned room
    let room_id_opt = *peer_session.room_id.read().await;
    let p2p_group_key = if let Some(room_id) = room_id_opt {
        let rooms = state.rooms.read().await;
        if let Some(room_lock) = rooms.get(&room_id) {
            let room = room_lock.read().await;
            room.p2p_group.p2p_aes_key
        } else {
            [0u8; 16]
        }
    } else {
        [0u8; 16]
    };

    let connect_success = ServerConnectSuccess {
        host_id,
        protocol_version_guid_wire: req_data.protocol_version_guid_wire,
        p2p_group_key,
        user_data: Bytes::new(),
        assigned_addr: peer_addr,
        trailing: Bytes::new(),
    };
    let success_payload = connect_success
        .encode_payload()
        .context("Failed to encode opcode-10 connect success payload")?;

    let mut frame_bytes = BytesMut::new();
    codec
        .encode(Frame::new(success_payload), &mut frame_bytes)
        .context("Failed to frame opcode-10 payload")?;
    stream
        .write_all(&frame_bytes)
        .await
        .context("Failed to send opcode-10 to client")?;
    stream.flush().await?;

    info!(
        event_type = "handshake_opcode10_sent",
        peer_addr = %peer_addr,
        assigned_host_id = host_id,
        "Handshake COMPLETE! Client joined as HostId {}",
        host_id
    );

    // Split TCP stream into reader and writer
    let (mut reader, mut writer) = stream.into_split();

    // Writer task: forwards outgoing frames from channel to socket
    let writer_task = tokio::spawn(async move {
        let mut write_codec = FrameCodec::new(1_048_576);
        let mut buf = BytesMut::new();
        while let Some(frame) = rx.recv().await {
            buf.clear();
            if let Ok(()) = write_codec.encode(frame, &mut buf) {
                if writer.write_all(&buf).await.is_err() || writer.flush().await.is_err() {
                    break;
                }
            }
        }
    });

    // ------------------------------------------------------------------------
    // Active Battle RMI & P2P Relay Loop
    // ------------------------------------------------------------------------
    loop {
        while let Some(frame) = codec.decode(&mut decode_buf)? {
            handle_incoming_frame(
                &peer_session,
                frame,
                Arc::clone(&state),
                &udp_socket,
            )
            .await?;
        }

        let n = reader.read(&mut read_buf).await?;
        if n == 0 {
            info!(
                event_type = "battle_client_disconnected",
                peer_addr = %peer_addr,
                host_id = host_id,
                "Battle client disconnected (EOF)"
            );
            break;
        }
        decode_buf.extend_from_slice(&read_buf[..n]);
    }

    // Clean up session and room on disconnect
    writer_task.abort();
    cleanup_peer_session(host_id, &state).await;

    Ok(())
}

// ============================================================================
// P2P Mesh Group Creation & Auto Room Setup
// ============================================================================

async fn setup_client_battle_room(
    peer: Arc<PeerSession>,
    state: Arc<BattleServerState>,
) {
    let mut rooms = state.rooms.write().await;

    // Look for an existing open room with waiting host, or create a new one
    let mut target_room_id = None;
    for (id, room_lock) in rooms.iter() {
        let mut room = room_lock.write().await;
        if room.away_host_id.is_none() && room.home_host_id != peer.host_id {
            room.away_host_id = Some(peer.host_id);
            room.p2p_group.members.push(peer.host_id);
            target_room_id = Some(*id);
            info!(
                event_type = "peer_joined_battle_room",
                room_id = *id,
                host_id = peer.host_id,
                role = "away",
                "Peer joined existing battle room as away team"
            );
            break;
        }
    }

    let room_id = match target_room_id {
        Some(id) => id,
        None => {
            // Create a fresh battle room
            let new_id = state.allocate_room_id();
            let group_id = state.allocate_group_id();
            let p2p_key: [u8; 16] = random();

            let p2p_group = P2PGroup {
                group_id,
                members: vec![peer.host_id],
                p2p_aes_key: p2p_key,
            };

            let room = BattleRoom {
                room_id: new_id,
                p2p_group,
                phase: MatchPhase::Loading,
                home_host_id: peer.host_id,
                away_host_id: None,
                home_stats: TeamStats {
                    club_id: 1001, // Default Real Madrid / Turkish League Club
                    ..Default::default()
                },
                away_stats: TeamStats {
                    club_id: 2001, // Default Away Club / AI
                    ..Default::default()
                },
                ball_state: BallState::default(),
                match_time_seconds: 0,
                ready_peers: Vec::new(),
                start_time: Instant::now(),
                is_practice: false,
                ai_difficulty: 1,
                ai_state: None,
                server_tick: 0,
                stoppage_time_seconds: 0,
                pending_inputs: HashMap::new(),
                last_ball_broadcast_tick: 0,
                tick_task_handle: None,
            };

            rooms.insert(new_id, Arc::new(RwLock::new(room)));
            info!(
                event_type = "battle_room_created",
                room_id = new_id,
                group_id = group_id,
                host_id = peer.host_id,
                role = "home",
                "Created new battle room and P2P group"
            );
            new_id
        }
    };

    *peer.room_id.write().await = Some(room_id);

    // Distribute P2P Group creation & symmetric AES key to client
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let group_id = room.p2p_group.group_id;
        let aes_key = room.p2p_group.p2p_aes_key;
        let members = room.p2p_group.members.clone();
        drop(room);

        // 1. Send NotifyP2PGroup_Create (RMI 64501)
        let create_rmi = build_p2p_group_create_rmi(group_id);
        let _ = peer.tx.send(Frame::new(create_rmi)).await;

        // 2. Send NotifyP2PKeyDistribution (RMI 64505) with server-generated AES key
        let key_rmi = build_p2p_key_dist_rmi(group_id, &aes_key);
        let _ = peer.tx.send(Frame::new(key_rmi)).await;

        // 3. Send NotifyP2PGroup_JoinMember (RMI 64502) for all members
        for member_id in members {
            let join_rmi = build_p2p_join_member_rmi(group_id, member_id);
            let _ = peer.tx.send(Frame::new(join_rmi)).await;
        }
    }
}

/// Creates a practice battle room for single-player vs AI.
pub async fn create_practice_battle_room(
    peer: Arc<PeerSession>,
    state: Arc<BattleServerState>,
    difficulty: u32,
    home_club_id: u32,
    away_club_id: u32,
    duration: u32,
) -> u32 {
    let mut rooms = state.rooms.write().await;
    let new_id = state.allocate_room_id();
    let group_id = state.allocate_group_id();
    let p2p_key: [u8; 16] = random();

    let p2p_group = P2PGroup {
        group_id,
        members: vec![peer.host_id],
        p2p_aes_key: p2p_key,
    };

    // Initialize AI bot state
    let mut ai_player_positions = [(0.0, 0.0); 11];
    // Set up basic formation positions for AI
    for i in 0..11 {
        let x = match i {
            0 => 50.0, // GK
            1..=4 => 30.0, // Defenders
            5..=8 => 50.0, // Midfielders
            _ => 70.0, // Forwards
        };
        let y = (i as f32 * 8.0) % 100.0;
        ai_player_positions[i] = (x, y);
    }

    let ai_state = AIBotState {
        current_action: AIAction::Idle,
        next_decision_time: 0,
        has_ball: false,
        score: 0,
        player_positions: ai_player_positions,
        ball_x: 50.0,
        ball_y: 50.0,
    };

    let room = BattleRoom {
        room_id: new_id,
        p2p_group,
        phase: MatchPhase::Loading,
        home_host_id: peer.host_id,
        away_host_id: Some(0), // 0 = AI bot
        home_stats: TeamStats {
            club_id: home_club_id,
            ..Default::default()
        },
        away_stats: TeamStats {
            club_id: away_club_id,
            ..Default::default()
        },
        ball_state: BallState::default(),
        match_time_seconds: 0,
        ready_peers: Vec::new(),
        start_time: Instant::now(),
        is_practice: true,
        ai_difficulty: difficulty.min(3).max(1),
        ai_state: Some(ai_state),
        server_tick: 0,
        stoppage_time_seconds: 0,
        pending_inputs: HashMap::new(),
        last_ball_broadcast_tick: 0,
        tick_task_handle: None,
    };

    rooms.insert(new_id, Arc::new(RwLock::new(room)));
    info!(
        event_type = "practice_battle_room_created",
        room_id = new_id,
        group_id = group_id,
        host_id = peer.host_id,
        difficulty = difficulty,
        "Created practice battle room for single-player vs AI"
    );

    *peer.room_id.write().await = Some(new_id);

    // Distribute P2P Group creation & symmetric AES key to client
    if let Some(room_lock) = rooms.get(&new_id) {
        let room = room_lock.read().await;
        let group_id = room.p2p_group.group_id;
        let aes_key = room.p2p_group.p2p_aes_key;
        let members = room.p2p_group.members.clone();
        drop(room);

        // 1. Send NotifyP2PGroup_Create (RMI 64501)
        let create_rmi = build_p2p_group_create_rmi(group_id);
        let _ = peer.tx.send(Frame::new(create_rmi)).await;

        // 2. Send NotifyP2PKeyDistribution (RMI 64505) with server-generated AES key
        let key_rmi = build_p2p_key_dist_rmi(group_id, &aes_key);
        let _ = peer.tx.send(Frame::new(key_rmi)).await;

        // 3. Send NotifyP2PGroup_JoinMember (RMI 64502) for all members
        for member_id in members {
            let join_rmi = build_p2p_join_member_rmi(group_id, member_id);
            let _ = peer.tx.send(Frame::new(join_rmi)).await;
        }
    }

    new_id
}

async fn cleanup_peer_session(host_id: u32, state: &BattleServerState) {
    let mut sessions = state.sessions.write().await;
    sessions.remove(&host_id);

    let mut rooms = state.rooms.write().await;
    let mut empty_rooms = Vec::new();
    for (&id, room_lock) in rooms.iter() {
        let mut room = room_lock.write().await;
        room.p2p_group.members.retain(|&m| m != host_id);
        if room.home_host_id == host_id {
            if let Some(away) = room.away_host_id.take() {
                room.home_host_id = away;
            }
        } else if room.away_host_id == Some(host_id) {
            room.away_host_id = None;
        }
        if room.p2p_group.members.is_empty() {
            // Abort the match tick loop for this room
            if let Some(handle) = room.tick_task_handle.take() {
                handle.abort();
            }
            empty_rooms.push(id);
        }
    }
    for id in empty_rooms {
        rooms.remove(&id);
    }
}

// ============================================================================
// Incoming Frame Processing & RMI Dispatcher
// ============================================================================

async fn handle_incoming_frame(
    peer: &PeerSession,
    frame: Frame,
    state: Arc<BattleServerState>,
    udp_socket: &UdpSocket,
) -> Result<()> {
    let payload = frame.payload;
    if payload.is_empty() {
        return Ok(());
    }

    let opcode = CoreOpcode::from_wire(payload[0]);

    match opcode {
        // Opcode 1: Direct unencrypted RMI message
        CoreOpcode::Rmi => {
            if let Ok(rmi) = RmiMessage::decode(payload.slice(1..)) {
                dispatch_rmi_message(peer, rmi, Arc::clone(&state)).await?;
            }
        }

        // Opcode 36: EncryptedReliable (AES-128-ECB encrypted payload)
        CoreOpcode::EncryptedReliable => {
            if payload.len() > 2 {
                let ciphertext = &payload[2..];
                if let Ok(plaintext) = proudnet::decrypt_aes_ecb(&peer.aes_session_key, ciphertext) {
                    if let Ok(secure) = proudnet::SecurePlaintext::decode(
                        Bytes::from(plaintext),
                        proudnet::Reliability::Reliable,
                        65536,
                    ) {
                        if let Ok(core) = CoreMessage::decode(secure.data) {
                            if core.opcode == CoreOpcode::Rmi {
                                if let Ok(rmi) = core.decode_rmi() {
                                    dispatch_rmi_message(peer, rmi, Arc::clone(&state)).await?;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Opcode 38: Compressed message (zlib)
        CoreOpcode::Compressed => {
            if let Ok(compressed) = proudnet::CompressedPayload::decode(
                payload.slice(1..),
                proudnet::CompressionLimits {
                    max_compressed_len: 1_048_576,
                    max_decompressed_len: 2_097_152,
                },
            ) {
                let limits = proudnet::CompressionLimits {
                    max_compressed_len: 1_048_576,
                    max_decompressed_len: 2_097_152,
                };
                if let Ok(decompressed) = compressed.decompress(limits) {
                    if let Ok(core) = CoreMessage::decode(decompressed) {
                        if core.opcode == CoreOpcode::Rmi {
                            if let Ok(rmi) = core.decode_rmi() {
                                dispatch_rmi_message(peer, rmi, Arc::clone(&state)).await?;
                            }
                        }
                    }
                }
            }
        }

        // Relay / UserMessage fallback
        CoreOpcode::UserMessage | CoreOpcode::Unknown(_) => {
            relay_raw_payload_to_room(peer, payload, &state, udp_socket).await?;
        }

        _ => {
            debug!(
                event_type = "unhandled_battle_core_opcode",
                opcode = ?opcode,
                "Unhandled core opcode received in battle loop"
            );
        }
    }

    Ok(())
}

/// Dispatches an RMI message based on its 16-bit identifier.
async fn dispatch_rmi_message(
    peer: &PeerSession,
    rmi: RmiMessage,
    state: Arc<BattleServerState>,
) -> Result<()> {
    let rmi_id = rmi.id;
    debug!(
        event_type = "battle_rmi_received",
        host_id = peer.host_id,
        rmi_id = rmi_id,
        params_len = rmi.parameters.len(),
        "Processing Battle RMI message"
    );

    match rmi_id {
        // C2S 5001: Match Ready / Pitch Assets Loaded
        battle_c2s::REQUEST_MATCH_READY => {
            handle_match_ready(peer, Arc::clone(&state)).await?;
        }

        // C2S 5002: Kickoff Request
        battle_c2s::REQUEST_KICKOFF => {
            handle_kickoff(peer, rmi.parameters, &state).await?;
        }

        // C2S 5003: Player Input / Action
        battle_c2s::REQUEST_PLAYER_INPUT => {
            broadcast_to_room(
                peer,
                battle_s2c::BROADCAST_PLAYER_INPUT,
                rmi.parameters,
                &state,
            )
            .await?;
        }

        // C2S 5004: Pass Request
        battle_c2s::REQUEST_PASS => {
            handle_pass(peer, rmi.parameters, &state).await?;
        }

        // C2S 5005: Shoot Request
        battle_c2s::REQUEST_SHOOT => {
            handle_shoot(peer, rmi.parameters, &state).await?;
        }

        // C2S 5006: Tackle / Foul Event
        battle_c2s::REQUEST_TACKLE_FOUL => {
            handle_foul(peer, rmi.parameters, &state).await?;
        }

        // C2S 5007: Goal Scored Notification
        battle_c2s::NOTIFY_GOAL => {
            handle_goal(peer, rmi.parameters, &state).await?;
        }

        // C2S 5008: Pause / Resume Request
        battle_c2s::REQUEST_PAUSE_RESUME => {
            broadcast_to_room(
                peer,
                battle_s2c::BROADCAST_PAUSE_RESUME,
                rmi.parameters,
                &state,
            )
            .await?;
        }

        // C2S 5009: Time Sync Request
        battle_c2s::REQUEST_TIME_SYNC => {
            handle_time_sync(peer, &state).await?;
        }

        // C2S 5010: Match End Request
        battle_c2s::REQUEST_MATCH_END => {
            handle_match_end(peer, &state).await?;
        }

        // C2S 5011: Ball Position Update
        battle_c2s::UPDATE_BALL_POSITION => {
            handle_ball_position(peer, rmi.parameters, &state).await?;
        }

        // C2S 5012: Player Position / State Update
        battle_c2s::UPDATE_PLAYER_STATE => {
            handle_player_state(peer, rmi.parameters, &state).await?;
        }

        // C2S 5013: Half Time Sync
        battle_c2s::REQUEST_HALF_TIME => {
            handle_half_time(peer, &state).await?;
        }

        // C2S 5014: Match Statistics Sync
        battle_c2s::REQUEST_MATCH_STATS => {
            handle_match_stats(peer, &state).await?;
        }

        // C2S 5015: Surrender / Quitting match
        battle_c2s::REQUEST_SURRENDER => {
            handle_surrender(peer, &state).await?;
        }

        // C2C 7000+: P2P Client-to-Client Messages (Input, Physics, QuickChat)
        7000..=7999 => {
            // Forward/Relay verbatim to other peer(s) in the room
            relay_c2c_message(peer, rmi_id, rmi.parameters, &state).await?;
        }

        // Other / Unmapped RMIs: log and echo-forward
        _ => {
            debug!(
                event_type = "unmapped_battle_rmi",
                rmi_id = rmi_id,
                host_id = peer.host_id,
                len = rmi.parameters.len(),
                "Relaying unmapped battle RMI to room members"
            );
            relay_c2c_message(peer, rmi_id, rmi.parameters, &state).await?;
        }
    }

    Ok(())
}

// ============================================================================
// Match Simulation Logic & RMI Event Handlers
// ============================================================================

async fn handle_match_ready(peer: &PeerSession, state: Arc<BattleServerState>) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let mut room = room_lock.write().await;
        if !room.ready_peers.contains(&peer.host_id) {
            room.ready_peers.push(peer.host_id);
        }

        info!(
            event_type = "peer_match_ready",
            room_id = room_id,
            host_id = peer.host_id,
            ready_count = room.ready_peers.len(),
            "Peer signaled match ready"
        );

        // If all members (or at least 1 player against bot) are ready, start the match!
        if room.ready_peers.len() >= room.p2p_group.members.len().min(2).max(1) {
            room.phase = MatchPhase::FirstHalf;
            room.start_time = Instant::now();
            let members = room.p2p_group.members.clone();
            drop(room);
            drop(rooms);

            // Broadcast NotifyMatchStart (6001) to all players
            let mut start_params = BytesMut::with_capacity(16);
            start_params.put_u32_le(room_id);
            start_params.put_u32_le(1001); // Home Club ID
            start_params.put_u32_le(2001); // Away Club ID
            start_params.put_u32_le(12345); // Match Random Seed
            let start_frame = build_rmi_frame(battle_s2c::NOTIFY_MATCH_START, start_params.freeze());

            let sessions = state.sessions.read().await;
            for member_id in members {
                if let Some(member) = sessions.get(&member_id) {
                    let _ = member.tx.send(start_frame.clone()).await;
                }
            }

            // Start the authoritative match tick loop for this room
            let tick_handle = start_match_tick_loop(room_id, Arc::clone(&state)).await;
            // Store the task handle in the room for cleanup
            let rooms = state.rooms.read().await;
            if let Some(room_lock) = rooms.get(&room_id) {
                let mut room = room_lock.write().await;
                room.tick_task_handle = Some(tick_handle);
            }
        }
    }
    Ok(())
}

async fn handle_kickoff(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    info!(
        event_type = "match_kickoff_triggered",
        room_id = room_id,
        host_id = peer.host_id,
        "Kickoff initiated"
    );

    let mut kickoff_params = BytesMut::with_capacity(8 + params.len());
    kickoff_params.put_u32_le(peer.host_id);
    kickoff_params.put_u32_le(0); // Kickoff elapsed seconds: 0
    kickoff_params.extend_from_slice(&params);

    broadcast_to_room(
        peer,
        battle_s2c::NOTIFY_KICKOFF,
        kickoff_params.freeze(),
        state,
    )
    .await?;

    Ok(())
}

async fn handle_pass(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    // Record pass stats for team
    update_team_stats(peer, state, |stats| {
        stats.passes_completed += 1;
    })
    .await;

    // Broadcast pass action to other players
    broadcast_to_room(peer, battle_s2c::BROADCAST_PASS, params, state).await
}

async fn handle_shoot(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    // Record shot stats for team
    update_team_stats(peer, state, |stats| {
        stats.shots += 1;
        stats.shots_on_target += 1;
    })
    .await;

    // Broadcast shot action to other players
    broadcast_to_room(peer, battle_s2c::BROADCAST_SHOOT, params, state).await
}

async fn handle_foul(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    // Record foul stats
    update_team_stats(peer, state, |stats| {
        stats.fouls += 1;
    })
    .await;

    broadcast_to_room(peer, battle_s2c::BROADCAST_FOUL, params, state).await
}

async fn handle_goal(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    let mut home_score = 0;
    let mut away_score = 0;

    if let Some(room_lock) = rooms.get(&room_id) {
        let mut room = room_lock.write().await;
        if room.home_host_id == peer.host_id {
            room.home_stats.score += 1;
        } else {
            room.away_stats.score += 1;
        }
        home_score = room.home_stats.score;
        away_score = room.away_stats.score;

        info!(
            event_type = "match_goal_scored",
            room_id = room_id,
            scorer_host_id = peer.host_id,
            home_score = home_score,
            away_score = away_score,
            "GOOOOOAL! Match score updated"
        );
    }
    drop(rooms);

    let mut goal_params = BytesMut::with_capacity(16 + params.len());
    goal_params.put_u32_le(peer.host_id);
    goal_params.put_u32_le(home_score);
    goal_params.put_u32_le(away_score);
    goal_params.extend_from_slice(&params);

    let goal_frame = build_rmi_frame(battle_s2c::BROADCAST_GOAL, goal_params.freeze());
    send_frame_to_room_members(room_id, goal_frame, state).await;

    Ok(())
}

async fn handle_time_sync(peer: &PeerSession, state: &BattleServerState) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let elapsed = room.start_time.elapsed().as_secs() as u32;
        let half = match room.phase {
            MatchPhase::FirstHalf => 1,
            MatchPhase::HalfTime => 1,
            MatchPhase::SecondHalf => 2,
            MatchPhase::ExtraTime => 3,
            _ => 1,
        };

        let mut sync_params = BytesMut::with_capacity(16);
        sync_params.put_u32_le(elapsed);
        sync_params.put_u32_le(half);
        sync_params.put_u32_le(0); // stoppage time in seconds
        sync_params.put_u32_le(room.home_stats.score);
        sync_params.put_u32_le(room.away_stats.score);

        let frame = build_rmi_frame(battle_s2c::BROADCAST_TIME_SYNC, sync_params.freeze());
        let _ = peer.tx.send(frame).await;
    }

    Ok(())
}

async fn handle_half_time(peer: &PeerSession, state: &BattleServerState) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let mut room = room_lock.write().await;
        room.phase = MatchPhase::HalfTime;
        info!(
            event_type = "match_half_time",
            room_id = room_id,
            home_score = room.home_stats.score,
            away_score = room.away_stats.score,
            "First half finished. Half-time whistle!"
        );
    }
    drop(rooms);

    let frame = build_rmi_frame(battle_s2c::NOTIFY_HALF_TIME, Bytes::new());
    send_frame_to_room_members(room_id, frame, state).await;

    Ok(())
}

async fn handle_match_end(peer: &PeerSession, state: &BattleServerState) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    let (is_practice, home_score, away_score, home_club_id, away_club_id, ai_difficulty) = {
        if let Some(room_lock) = rooms.get(&room_id) {
            let mut room = room_lock.write().await;
            room.phase = MatchPhase::Finished;
            // Abort the match tick loop
            if let Some(handle) = room.tick_task_handle.take() {
                handle.abort();
            }
            (
                room.is_practice,
                room.home_stats.score,
                room.away_stats.score,
                room.home_stats.club_id,
                room.away_stats.club_id,
                room.ai_difficulty,
            )
        } else {
            return Ok(());
        }
    };
    drop(rooms);

    info!(
        event_type = "match_finished",
        room_id = room_id,
        home_score = home_score,
        away_score = away_score,
        is_practice = is_practice,
        "Full time whistle! Generating match statistics"
    );

    // Calculate rewards based on match result and mode
    let (earned_gold, earned_joypara, earned_exp) = if is_practice {
        calculate_practice_rewards(home_score, away_score, ai_difficulty)
    } else {
        calculate_match_rewards(home_score, away_score)
    };

    // Build Match End Summary (6010)
    let mut end_params = BytesMut::with_capacity(32);
    end_params.put_u32_le(home_score);
    end_params.put_u32_le(away_score);
    end_params.put_u32_le(if home_score > away_score { peer.host_id } else { 0 }); // Winner host_id
    end_params.put_u32_le(earned_gold);
    end_params.put_u32_le(earned_exp);

    let end_frame = build_rmi_frame(battle_s2c::NOTIFY_MATCH_END, end_params.freeze());

    // Build Detailed Match Statistics (6014)
    let mut stats_params = BytesMut::with_capacity(64);
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        stats_params.put_u32_le(room.home_stats.shots);
        stats_params.put_u32_le(room.away_stats.shots);
        stats_params.put_u32_le(room.home_stats.shots_on_target);
        stats_params.put_u32_le(room.away_stats.shots_on_target);
        stats_params.put_u32_le(room.home_stats.passes_completed);
        stats_params.put_u32_le(room.away_stats.passes_completed);
        stats_params.put_u32_le(room.home_stats.fouls);
        stats_params.put_u32_le(room.away_stats.fouls);
        stats_params.put_u32_le(room.home_stats.yellow_cards);
        stats_params.put_u32_le(room.away_stats.yellow_cards);
    }
    drop(rooms);

    let stats_frame = build_rmi_frame(battle_s2c::NOTIFY_MATCH_STATS, stats_params.freeze());

    let rooms = state.rooms.read().await;
    let members = if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        room.p2p_group.members.clone()
    } else {
        Vec::new()
    };
    drop(rooms);

    let sessions = state.sessions.read().await;
    for member_id in members {
        if let Some(member) = sessions.get(&member_id) {
            let _ = member.tx.send(end_frame.clone()).await;
            let _ = member.tx.send(stats_frame.clone()).await;
        }
    }

    Ok(())
}

/// Calculates rewards for practice mode matches.
fn calculate_practice_rewards(home_score: u32, away_score: u32, difficulty: u32) -> (u32, u32, u32) {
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

/// Calculates rewards for regular matches.
fn calculate_match_rewards(home_score: u32, away_score: u32) -> (u32, u32, u32) {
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

/// Simulates AI bot behavior for practice matches.
pub async fn simulate_ai_bot(state: &Arc<BattleServerState>) {
    let mut interval = tokio::time::interval(tokio::time::Duration::from_millis(1000));
    loop {
        interval.tick().await;

        let rooms = state.rooms.read().await;
        let mut practice_rooms = Vec::new();

        for (room_id, room_lock) in rooms.iter() {
            let room = room_lock.read().await;
            if room.is_practice && room.phase == MatchPhase::Practice {
                practice_rooms.push(*room_id);
            }
        }
        drop(rooms);

        for room_id in practice_rooms {
            simulate_ai_bot_in_room(room_id, state).await;
        }
    }
}

async fn simulate_ai_bot_in_room(room_id: u32, state: &Arc<BattleServerState>) {
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let mut room = room_lock.write().await;

        if room.phase != MatchPhase::Practice {
            return;
        }

        // Update match time
        room.match_time_seconds = room.start_time.elapsed().as_secs() as u32;

        // Check for half-time / full-time
        if room.match_time_seconds >= room.ai_difficulty * 60 * 2 {
            if room.phase == MatchPhase::Practice {
                room.phase = MatchPhase::HalfTime;
            } else if room.phase == MatchPhase::SecondHalf {
                room.phase = MatchPhase::Finished;
            }
        }

        // Simulate AI behavior if AI state exists
        // First, extract all values we need from room to avoid borrow conflicts
        let ai_exists = room.ai_state.is_some();
        if ai_exists {
            let mut rng = rand::thread_rng();

            // Extract AI state values we need for decision making
            let (should_decide, has_ball, difficulty) = {
                let ai_state = room.ai_state.as_ref().unwrap();
                (
                    room.match_time_seconds >= ai_state.next_decision_time,
                    ai_state.has_ball,
                    room.ai_difficulty,
                )
            };

            if should_decide {
                // Extract match_time_seconds before mutable borrow
                let current_time = room.match_time_seconds;

                // Update AI decision time and choose action
                let action = {
                    let ai_state = room.ai_state.as_mut().unwrap();
                    ai_state.next_decision_time = current_time + rng.gen_range(3..=8);

                    // Choose action based on ball possession and difficulty
                    let action = match (has_ball, difficulty) {
                        (true, 3) => AIAction::Shoot,
                        (true, 2) => AIAction::Pass,
                        (true, _) => AIAction::MoveToBall,
                        (false, 3) => AIAction::Intercept,
                        (false, 2) => AIAction::Tackle,
                        (false, _) => AIAction::Defend,
                    };
                    ai_state.current_action = action;
                    action
                };

                // Simulate ball movement and potential goals
                if action == AIAction::Shoot && rng.gen_ratio(3, 10) {
                    // AI scores!
                    room.away_stats.score += 1;
                    {
                        let ai_state = room.ai_state.as_mut().unwrap();
                        ai_state.score += 1;
                        ai_state.has_ball = false;
                    }

                    info!(
                        event_type = "ai_bot_goal",
                        room_id = room_id,
                        ai_score = room.ai_state.as_ref().unwrap().score,
                        "AI Bot scored a goal!"
                    );

                    // Broadcast goal event
                    let mut goal_params = BytesMut::with_capacity(16);
                    goal_params.put_u32_le(0);
                    goal_params.put_u32_le(room.home_stats.score);
                    goal_params.put_u32_le(room.away_stats.score);
                    let goal_frame = build_rmi_frame(battle_s2c::BROADCAST_GOAL, goal_params.freeze());
                    send_frame_to_room_members(room_id, goal_frame, state).await;
                } else if action == AIAction::Pass && rng.gen_ratio(1, 2) {
                    // AI passes, ball possession changes
                    let ai_state = room.ai_state.as_mut().unwrap();
                    ai_state.has_ball = !ai_state.has_ball;
                }

                // Broadcast AI action to player
                let (ball_x, ball_y) = {
                    let ai_state = room.ai_state.as_ref().unwrap();
                    (ai_state.ball_x, ai_state.ball_y)
                };
                let mut ai_params = BytesMut::with_capacity(16);
                ai_params.put_u32_le(0);
                ai_params.put_u8(action as u8);
                ai_params.put_f32_le(ball_x);
                ai_params.put_f32_le(ball_y);
                let ai_frame = build_rmi_frame(battle_s2c::BROADCAST_PLAYER_INPUT, ai_params.freeze());
                send_frame_to_room_members(room_id, ai_frame, state).await;
            }
        }
    }
}

/// Starts the authoritative match tick loop for a room.
/// Runs at 30Hz (33ms per tick) and handles ball physics, time progression,
/// goal detection, and phase transitions.
pub async fn start_match_tick_loop(
    room_id: u32,
    state: Arc<BattleServerState>,
) -> tokio::task::JoinHandle<()> {
    let tick_interval = Duration::from_millis(MATCH_TICK_INTERVAL_MS);
    let mut interval_timer = interval(tick_interval);

    info!(
        event_type = "match_tick_loop_started",
        room_id = room_id,
        tick_rate_hz = MATCH_TICK_RATE_HZ,
        "Authoritative match simulation tick loop started"
    );

    tokio::spawn(async move {
        loop {
            interval_timer.tick().await;

            let should_continue = {
                let rooms = state.rooms.read().await;
                let Some(room_lock) = rooms.get(&room_id) else {
                    info!(
                        event_type = "match_tick_loop_room_gone",
                        room_id = room_id,
                        "Room no longer exists, stopping tick loop"
                    );
                    break;
                };
                let mut room = room_lock.write().await;

                // Only run simulation during active play phases
                if !matches!(
                    room.phase,
                    MatchPhase::FirstHalf | MatchPhase::SecondHalf | MatchPhase::ExtraTime
                ) {
                    // During half-time, finished, etc. - just idle
                    if matches!(room.phase, MatchPhase::HalfTime) {
                        // Auto-transition from HalfTime to SecondHalf after brief pause
                        // In real implementation this would be triggered by client or timer
                    }
                    continue;
                }

                // Increment server tick
                room.server_tick += 1;

                // Update match time from server tick (authoritative)
                // 30 ticks = 1 second
                room.match_time_seconds = (room.server_tick / MATCH_TICK_RATE_HZ as u64) as u32;

                // Check for half-time / full-time transitions
                let phase_changed = check_phase_transitions(&mut room);
                if phase_changed {
                    // Broadcast phase change to all clients
                    broadcast_phase_change(room_id, room.phase, &state).await;
                }

                // Run ball physics simulation
                simulate_ball_physics(&mut room);

                // Check for goals (server-authoritative)
                if let Some(scorer_side) = check_goal_detection(&mut room) {
                    handle_server_authoritative_goal(&mut room, scorer_side, room_id, &state).await;
                }

                // Broadcast ball position periodically (every ~5 ticks = ~166ms, ~6Hz)
                if room.server_tick % 5 == 0 {
                    broadcast_ball_position_authoritative(room_id, &room, &state).await;
                }

                // Broadcast time sync periodically (every 30 ticks = 1 second)
                if room.server_tick % MATCH_TICK_RATE_HZ as u64 == 0 {
                    broadcast_time_sync_authoritative(room_id, &room, &state).await;
                }

                // Process validated client inputs
                process_validated_inputs(&mut room, room_id, &state).await;

                true // Continue loop
            };

            if !should_continue {
                break;
            }
        }

        info!(
            event_type = "match_tick_loop_stopped",
            room_id = room_id,
            "Authoritative match simulation tick loop stopped"
        );
    })
}

/// Checks for match phase transitions (half-time, full-time, extra time).
/// Returns true if phase changed.
fn check_phase_transitions(room: &mut BattleRoom) -> bool {
    let elapsed = room.match_time_seconds;
    let mut phase_changed = false;

    match room.phase {
        MatchPhase::FirstHalf => {
            if elapsed >= MATCH_HALF_DURATION_SECS + room.stoppage_time_seconds {
                room.phase = MatchPhase::HalfTime;
                room.stoppage_time_seconds = 0;
                phase_changed = true;
                info!(
                    event_type = "match_phase_half_time",
                    room_id = room.room_id,
                    elapsed = elapsed,
                    "First half ended, entering half-time"
                );
            }
        }
        MatchPhase::SecondHalf => {
            if elapsed >= MATCH_FULL_DURATION_SECS + room.stoppage_time_seconds {
                room.phase = MatchPhase::Finished;
                phase_changed = true;
                info!(
                    event_type = "match_phase_full_time",
                    room_id = room.room_id,
                    elapsed = elapsed,
                    "Match finished (full time)"
                );
            }
        }
        MatchPhase::ExtraTime => {
            // Extra time: 2 x 15 minutes = 30 minutes additional
            if elapsed >= MATCH_FULL_DURATION_SECS + 30 * 60 + room.stoppage_time_seconds {
                room.phase = MatchPhase::PenaltyShootout;
                phase_changed = true;
                info!(
                    event_type = "match_phase_penalties",
                    room_id = room.room_id,
                    elapsed = elapsed,
                    "Extra time finished, entering penalty shootout"
                );
            }
        }
        _ => {}
    }

    phase_changed
}

/// Simulates authoritative ball physics for one tick.
/// Applies velocity, friction, wall collisions, and bounds checking.
fn simulate_ball_physics(room: &mut BattleRoom) {
    let ball = &mut room.ball_state;

    // If ball has a possessor, it moves with the player (handled via client input validation)
    // Otherwise, simulate free ball physics
    if ball.possessor_host_id.is_none() {
        // Apply velocity
        ball.x += ball.vx * (1.0 / MATCH_TICK_RATE_HZ as f32);
        ball.y += ball.vy * (1.0 / MATCH_TICK_RATE_HZ as f32);
        ball.z += ball.vz * (1.0 / MATCH_TICK_RATE_HZ as f32);

        // Apply friction (air resistance + ground rolling resistance)
        ball.vx *= BALL_FRICTION;
        ball.vy *= BALL_FRICTION;
        ball.vz *= BALL_FRICTION;

        // Stop very small velocities to prevent jitter
        const MIN_VELOCITY: f32 = 0.01;
        if ball.vx.abs() < MIN_VELOCITY { ball.vx = 0.0; }
        if ball.vy.abs() < MIN_VELOCITY { ball.vy = 0.0; }
        if ball.vz.abs() < MIN_VELOCITY { ball.vz = 0.0; }

        // Wall collisions (touch lines at y = ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±PITCH_HALF_WIDTH)
        if ball.y > PITCH_HALF_WIDTH - BALL_RADIUS {
            ball.y = PITCH_HALF_WIDTH - BALL_RADIUS;
            ball.vy = -ball.vy * 0.5; // Bounce with energy loss
        } else if ball.y < -PITCH_HALF_WIDTH + BALL_RADIUS {
            ball.y = -PITCH_HALF_WIDTH + BALL_RADIUS;
            ball.vy = -ball.vy * 0.5;
        }

        // Goal line collisions (x = ÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã‚Â¢ÃƒÂ¢Ã¢â‚¬Å¡Ã‚Â¬Ãƒâ€¦Ã‚Â¡ÃƒÆ’Ã†â€™ÃƒÂ¢Ã¢â€šÂ¬Ã…Â¡ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â±PITCH_HALF_LENGTH) - but only outside goal posts
        // The actual goal detection is handled separately in check_goal_detection
        // Here we just bounce off the goal line area outside the posts
        if ball.x > PITCH_HALF_LENGTH - BALL_RADIUS {
            // Check if within goal posts (y between -GOAL_WIDTH_HALF and GOAL_WIDTH_HALF)
            if ball.y.abs() > GOAL_WIDTH_HALF {
                ball.x = PITCH_HALF_LENGTH - BALL_RADIUS;
                ball.vx = -ball.vx * 0.3; // Bounce off post/backboard area
            }
            // If within goal posts, let check_goal_detection handle it
        } else if ball.x < -PITCH_HALF_LENGTH + BALL_RADIUS {
            if ball.y.abs() > GOAL_WIDTH_HALF {
                ball.x = -PITCH_HALF_LENGTH + BALL_RADIUS;
                ball.vx = -ball.vx * 0.3;
            }
        }

        // Ground collision (z >= 0)
        if ball.z < BALL_RADIUS {
            ball.z = BALL_RADIUS;
            if ball.vz < 0.0 {
                ball.vz = -ball.vz * 0.4; // Bounce with energy loss
            }
        }

        // Cap maximum speed
        let speed_sq = ball.vx * ball.vx + ball.vy * ball.vy + ball.vz * ball.vz;
        if speed_sq > BALL_MAX_SPEED * BALL_MAX_SPEED {
            let speed = speed_sq.sqrt();
            let scale = BALL_MAX_SPEED / speed;
            ball.vx *= scale;
            ball.vy *= scale;
            ball.vz *= scale;
        }
    }
}

/// Server-authoritative goal detection.
/// Returns Some(scorer_side) where scorer_side = 1 for home, 2 for away, None if no goal.
fn check_goal_detection(room: &mut BattleRoom) -> Option<u8> {
    let ball = &room.ball_state;

    // Home goal (left side, x < -52.5) -> Away team scores
    if ball.x < -PITCH_HALF_LENGTH {
        if ball.y.abs() <= GOAL_WIDTH_HALF && ball.z <= 2.44 { // Crossbar height = 2.44m
            return Some(2); // Away scores
        }
    }

    // Away goal (right side, x > 52.5) -> Home team scores
    if ball.x > PITCH_HALF_LENGTH {
        if ball.y.abs() <= GOAL_WIDTH_HALF && ball.z <= 2.44 {
            return Some(1); // Home scores
        }
    }

    None
}

/// Handles a server-authoritative goal detection.
async fn handle_server_authoritative_goal(
    room: &mut BattleRoom,
    scorer_side: u8,
    room_id: u32,
    state: &Arc<BattleServerState>,
) {
    // Update score
    if scorer_side == 1 {
        room.home_stats.score += 1;
    } else {
        room.away_stats.score += 1;
    }

    let home_score = room.home_stats.score;
    let away_score = room.away_stats.score;

    info!(
        event_type = "server_authoritative_goal",
        room_id = room_id,
        scorer_side = scorer_side,
        home_score = home_score,
        away_score = away_score,
        ball_x = room.ball_state.x,
        ball_y = room.ball_state.y,
        "SERVER-AUTHORITATIVE GOAL DETECTED"
    );

    // Reset ball to center for kickoff
    room.ball_state = BallState::default();
    room.ball_state.x = 0.0;
    room.ball_state.y = 0.0;
    room.ball_state.z = 0.0;

    // Broadcast goal to all clients
    let mut goal_params = BytesMut::with_capacity(16);
    goal_params.put_u32_le(0); // Server as scorer (authoritative)
    goal_params.put_u32_le(home_score);
    goal_params.put_u32_le(away_score);
    let goal_frame = build_rmi_frame(battle_s2c::BROADCAST_GOAL, goal_params.freeze());
    send_frame_to_room_members(room_id, goal_frame, state).await;

    // Broadcast kickoff restart
    let mut kickoff_params = BytesMut::with_capacity(8);
    kickoff_params.put_u32_le(0); // Server host_id
    kickoff_params.put_u32_le(room.match_time_seconds);
    let kickoff_frame = build_rmi_frame(battle_s2c::NOTIFY_KICKOFF, kickoff_params.freeze());
    send_frame_to_room_members(room_id, kickoff_frame, state).await;
}

/// Broadcasts authoritative ball position to all room members.
async fn broadcast_ball_position_authoritative(
    room_id: u32,
    room: &BattleRoom,
    state: &Arc<BattleServerState>,
) {
    let ball = &room.ball_state;
    let mut params = BytesMut::with_capacity(24);
    params.put_f32_le(ball.x);
    params.put_f32_le(ball.y);
    params.put_f32_le(ball.z);
    params.put_f32_le(ball.vx);
    params.put_f32_le(ball.vy);
    params.put_f32_le(ball.vz);

    let frame = build_rmi_frame(battle_s2c::BROADCAST_BALL_POSITION, params.freeze());
    send_frame_to_room_members(room_id, frame, state).await;
}

/// Broadcasts authoritative time sync to all room members.
async fn broadcast_time_sync_authoritative(
    room_id: u32,
    room: &BattleRoom,
    state: &Arc<BattleServerState>,
) {
    let half = match room.phase {
        MatchPhase::FirstHalf => 1,
        MatchPhase::HalfTime => 1,
        MatchPhase::SecondHalf => 2,
        MatchPhase::ExtraTime => 3,
        MatchPhase::PenaltyShootout => 4,
        _ => 1,
    };

    let mut params = BytesMut::with_capacity(24);
    params.put_u32_le(room.match_time_seconds);
    params.put_u32_le(half);
    params.put_u32_le(room.stoppage_time_seconds);
    params.put_u32_le(room.home_stats.score);
    params.put_u32_le(room.away_stats.score);
    params.put_u64_le(room.server_tick); // Include authoritative server tick

    let frame = build_rmi_frame(battle_s2c::BROADCAST_TIME_SYNC, params.freeze());
    send_frame_to_room_members(room_id, frame, state).await;
}

/// Broadcasts phase change notification to all room members.
async fn broadcast_phase_change(
    room_id: u32,
    new_phase: MatchPhase,
    state: &Arc<BattleServerState>,
) {
    let rmi_id = match new_phase {
        MatchPhase::HalfTime => battle_s2c::NOTIFY_HALF_TIME,
        MatchPhase::Finished => battle_s2c::NOTIFY_MATCH_END,
        _ => return, // Only broadcast half-time and full-time for now
    };

    let frame = build_rmi_frame(rmi_id, Bytes::new());
    send_frame_to_room_members(room_id, frame, state).await;
}

/// Processes validated client inputs and applies them to the authoritative simulation.
async fn process_validated_inputs(
    room: &mut BattleRoom,
    room_id: u32,
    state: &Arc<BattleServerState>,
) {
    // Process pending inputs from clients
    // We validate each input against the authoritative state before applying
    let pending: Vec<(u32, Bytes)> = room.pending_inputs
        .drain()
        .map(|(host_id, (params, _tick))| (host_id, params))
        .collect();

    for (host_id, params) in pending {
        // Validate input: check if player is in possession, within bounds, etc.
        if validate_player_input(host_id, &params, room) {
            // Apply validated input to authoritative state
            apply_validated_input(host_id, &params, room);

            // Broadcast the authoritative result to all clients
            let mut broadcast_params = BytesMut::with_capacity(8 + params.len());
            broadcast_params.put_u32_le(host_id);
            broadcast_params.extend_from_slice(&params);

            let frame = build_rmi_frame(battle_s2c::BROADCAST_PLAYER_INPUT, broadcast_params.freeze());
            send_frame_to_room_members(room_id, frame, state).await;
        } else {
            warn!(
                event_type = "client_input_rejected",
                room_id = room_id,
                host_id = host_id,
                "Client input failed server-side validation"
            );
        }
    }
}

/// Validates a client's input against the authoritative server state.
fn validate_player_input(host_id: u32, params: &Bytes, room: &BattleRoom) -> bool {
    if params.len() < 17 {
        return false; // Minimum input size
    }

    // Extract input data (example format: player_id, input_type, x, y, z, vx, vy, vz)
    let player_id = u32::from_le_bytes([params[0], params[1], params[2], params[3]]);
    let input_type = params[4];
    let x = f32::from_le_bytes([params[5], params[6], params[7], params[8]]);
    let y = f32::from_le_bytes([params[9], params[10], params[11], params[12]]);
    let z = f32::from_le_bytes([params[13], params[14], params[15], params[16]]);

    // Basic bounds checking
    if x.abs() > PITCH_HALF_LENGTH + 5.0 || y.abs() > PITCH_HALF_WIDTH + 5.0 || z < 0.0 || z > 30.0 {
        return false;
    }

    // Check if this player is the ball possessor for ball-related inputs
    if input_type == 1 || input_type == 2 || input_type == 3 { // Pass, Shoot, Ball control
        if room.ball_state.possessor_host_id != Some(host_id) {
            // Allow if ball is free and player is close enough
            if room.ball_state.possessor_host_id.is_some() {
                return false;
            }
            let dist_sq = (x - room.ball_state.x).powi(2) + (y - room.ball_state.y).powi(2);
            if dist_sq > 4.0 { // 2m radius
                return false;
            }
        }
    }

    true
}

/// Applies a validated client input to the authoritative server state.
fn apply_validated_input(host_id: u32, params: &Bytes, room: &mut BattleRoom) {
    if params.len() < 17 {
        return;
    }

    let input_type = params[4];
    let x = f32::from_le_bytes([params[5], params[6], params[7], params[8]]);
    let y = f32::from_le_bytes([params[9], params[10], params[11], params[12]]);
    let z = f32::from_le_bytes([params[13], params[14], params[15], params[16]]);

    match input_type {
        1 => { // Pass
            // Apply pass velocity to ball
            if room.ball_state.possessor_host_id == Some(host_id) || room.ball_state.possessor_host_id.is_none() {
                room.ball_state.vx = x * 0.1;
                room.ball_state.vy = y * 0.1;
                room.ball_state.vz = z * 0.1;
                room.ball_state.possessor_host_id = None; // Ball is now free
            }
        }
        2 => { // Shoot
            // Apply shoot velocity to ball
            if room.ball_state.possessor_host_id == Some(host_id) || room.ball_state.possessor_host_id.is_none() {
                room.ball_state.vx = x * 0.3;
                room.ball_state.vy = y * 0.3;
                room.ball_state.vz = z.max(0.5) * 0.3; // Minimum upward component
                room.ball_state.possessor_host_id = None;
            }
        }
        3 => { // Ball control / dribble
            // Update ball position to follow player
            room.ball_state.x = x;
            room.ball_state.y = y;
            room.ball_state.z = z.max(BALL_RADIUS);
            room.ball_state.possessor_host_id = Some(host_id);
        }
        4 => { // Tackle / Intercept
            // If close to ball, gain possession
            let dist_sq = (x - room.ball_state.x).powi(2) + (y - room.ball_state.y).powi(2);
            if dist_sq < 1.0 { // 1m radius
                room.ball_state.possessor_host_id = Some(host_id);
                room.ball_state.vx = 0.0;
                room.ball_state.vy = 0.0;
                room.ball_state.vz = 0.0;
            }
        }
        _ => {}
    }
}

/// Called when a client sends player state update (5012).
/// Validates and stores the input for processing in the next tick.
async fn handle_player_state(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    if let Some(room_id) = room_id_opt {
        let rooms = state.rooms.read().await;
        if let Some(room_lock) = rooms.get(&room_id) {
            let mut room = room_lock.write().await;
            let tick = room.server_tick;
            room.pending_inputs.insert(peer.host_id, (params.clone(), tick));
        }
    }

    broadcast_to_room(
        peer,
        battle_s2c::BROADCAST_PLAYER_STATE,
        params,
        state,
    )
    .await
}

/// Called when a client sends ball position update (5011).
/// Validates and stores the input for processing in the next tick.
async fn handle_ball_position(
    peer: &PeerSession,
    params: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    if let Some(room_id) = room_id_opt {
        if params.len() >= 12 {
            let rooms = state.rooms.read().await;
            if let Some(room_lock) = rooms.get(&room_id) {
                let mut room = room_lock.write().await;
                room.ball_state.x = f32::from_le_bytes([params[0], params[1], params[2], params[3]]);
                room.ball_state.y = f32::from_le_bytes([params[4], params[5], params[6], params[7]]);
                room.ball_state.z = f32::from_le_bytes([params[8], params[9], params[10], params[11]]);
                room.ball_state.possessor_host_id = Some(peer.host_id);
            }
        }
    }

    broadcast_to_room(
        peer,
        battle_s2c::BROADCAST_BALL_POSITION,
        params,
        state,
    )
    .await
}

async fn handle_match_stats(peer: &PeerSession, state: &BattleServerState) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let mut stats_params = BytesMut::with_capacity(32);
        stats_params.put_u32_le(room.home_stats.score);
        stats_params.put_u32_le(room.away_stats.score);
        stats_params.put_u32_le(room.home_stats.shots);
        stats_params.put_u32_le(room.away_stats.shots);

        let frame = build_rmi_frame(battle_s2c::NOTIFY_MATCH_STATS, stats_params.freeze());
        let _ = peer.tx.send(frame).await;
    }
    Ok(())
}

async fn handle_surrender(peer: &PeerSession, state: &BattleServerState) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    info!(
        event_type = "match_surrender",
        room_id = room_id,
        host_id = peer.host_id,
        "Player conceded/surrendered match"
    );

    let mut surrender_params = BytesMut::with_capacity(8);
    surrender_params.put_u32_le(peer.host_id);
    surrender_params.put_u32_le(1); // 1 = Surrender verified

    let frame = build_rmi_frame(battle_s2c::NOTIFY_SURRENDER_RESULT, surrender_params.freeze());
    send_frame_to_room_members(room_id, frame, state).await;

    Ok(())
}

async fn update_team_stats<F>(peer: &PeerSession, state: &BattleServerState, mut updater: F)
where
    F: FnMut(&mut TeamStats),
{
    let room_id_opt = *peer.room_id.read().await;
    if let Some(room_id) = room_id_opt {
        let rooms = state.rooms.read().await;
        if let Some(room_lock) = rooms.get(&room_id) {
            let mut room = room_lock.write().await;
            if room.home_host_id == peer.host_id {
                updater(&mut room.home_stats);
            } else {
                updater(&mut room.away_stats);
            }
        }
    }
}

// ============================================================================
// P2P Relay Broadcast Helpers
// ============================================================================

/// Broadcasts an S2C RMI message to all OTHER members in the peer's room.
async fn broadcast_to_room(
    peer: &PeerSession,
    s2c_rmi_id: u16,
    parameters: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let frame = build_rmi_frame(s2c_rmi_id, parameters);
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let members = room.p2p_group.members.clone();
        drop(room);
        drop(rooms);

        let sessions = state.sessions.read().await;
        for member_id in members {
            if member_id != peer.host_id {
                if let Some(member) = sessions.get(&member_id) {
                    let _ = member.tx.send(frame.clone()).await;
                }
            }
        }
    }
    Ok(())
}

/// Relays a C2C (7000+) RMI message to other peer(s) in the group.
async fn relay_c2c_message(
    peer: &PeerSession,
    rmi_id: u16,
    parameters: Bytes,
    state: &BattleServerState,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let frame = build_rmi_frame(rmi_id, parameters);
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let members = room.p2p_group.members.clone();
        drop(room);
        drop(rooms);

        let sessions = state.sessions.read().await;
        for member_id in members {
            if member_id != peer.host_id {
                if let Some(member) = sessions.get(&member_id) {
                    let _ = member.tx.send(frame.clone()).await;
                }
            }
        }
    }
    Ok(())
}

/// Relays raw unparsed frames or fallback user messages to room members.
async fn relay_raw_payload_to_room(
    peer: &PeerSession,
    payload: Bytes,
    state: &BattleServerState,
    udp_socket: &UdpSocket,
) -> Result<()> {
    let room_id_opt = *peer.room_id.read().await;
    let Some(room_id) = room_id_opt else { return Ok(()) };

    let frame = Frame::new(payload.clone());
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let members = room.p2p_group.members.clone();
        drop(room);
        drop(rooms);

        let sessions = state.sessions.read().await;
        for member_id in members {
            if member_id != peer.host_id {
                if let Some(member) = sessions.get(&member_id) {
                    // Forward over TCP
                    let _ = member.tx.send(frame.clone()).await;

                    // Forward over UDP if destination has registered UDP endpoint
                    if let Some(udp_addr) = *member.udp_addr.read().await {
                        let _ = udp_socket.send_to(&payload, udp_addr).await;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sends a frame to all members of a room (including sender).
async fn send_frame_to_room_members(
    room_id: u32,
    frame: Frame,
    state: &BattleServerState,
) {
    let rooms = state.rooms.read().await;
    if let Some(room_lock) = rooms.get(&room_id) {
        let room = room_lock.read().await;
        let members = room.p2p_group.members.clone();
        drop(room);
        drop(rooms);

        let sessions = state.sessions.read().await;
        for member_id in members {
            if let Some(member) = sessions.get(&member_id) {
                let _ = member.tx.send(frame.clone()).await;
            }
        }
    }
}

/// Builds an RMI Frame envelope: Core Opcode 1 + 2-byte RMI ID + parameters.
pub fn build_rmi_frame(rmi_id: u16, parameters: Bytes) -> Frame {
    let rmi = RmiMessage::new(rmi_id, parameters);
    let core = rmi.into_core();
    Frame::new(core.encode())
}

/// Builds NotifyP2PGroup_Create (RMI 64501) payload.
fn build_p2p_group_create_rmi(group_id: u32) -> Bytes {
    let mut params = BytesMut::with_capacity(4);
    params.put_u32_le(group_id);
    build_rmi_frame(proudnet_internal::NOTIFY_P2P_GROUP_CREATE, params.freeze()).payload
}

/// Builds NotifyP2PKeyDistribution (RMI 64505) payload.
fn build_p2p_key_dist_rmi(group_id: u32, p2p_aes_key: &[u8; 16]) -> Bytes {
    let mut params = BytesMut::with_capacity(4 + 16);
    params.put_u32_le(group_id);
    params.extend_from_slice(p2p_aes_key);
    build_rmi_frame(proudnet_internal::NOTIFY_P2P_KEY_DISTRIBUTION, params.freeze()).payload
}

/// Builds NotifyP2PGroup_JoinMember (RMI 64502) payload.
fn build_p2p_join_member_rmi(group_id: u32, member_host_id: u32) -> Bytes {
    let mut params = BytesMut::with_capacity(8);
    params.put_u32_le(group_id);
    params.put_u32_le(member_host_id);
    build_rmi_frame(proudnet_internal::NOTIFY_P2P_GROUP_JOIN_MEMBER, params.freeze()).payload
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_has_port_20260() {
        let config = BattleServerConfig::default();
        assert_eq!(config.tcp_addr().port(), 20260);
        assert_eq!(config.udp_addr().port(), 20260);
    }

    #[test]
    fn rmi_frame_envelope_round_trips() {
        let test_params = Bytes::from_static(b"football_physics_payload");
        let frame = build_rmi_frame(battle_c2s::UPDATE_BALL_POSITION, test_params.clone());
        assert_eq!(frame.payload[0], 1); // Opcode 1 (Rmi)

        let core = CoreMessage::decode(frame.payload).unwrap();
        assert_eq!(core.opcode, CoreOpcode::Rmi);
        let rmi = core.decode_rmi().unwrap();
        assert_eq!(rmi.id, battle_c2s::UPDATE_BALL_POSITION);
        assert_eq!(rmi.parameters, test_params);
    }

    #[test]
    fn p2p_group_and_key_distribution_rmi_shapes() {
        let group_id = 101;
        let aes_key = [0x55u8; 16];

        let create_bytes = build_p2p_group_create_rmi(group_id);
        let core = CoreMessage::decode(create_bytes).unwrap();
        let rmi = core.decode_rmi().unwrap();
        assert_eq!(rmi.id, proudnet_internal::NOTIFY_P2P_GROUP_CREATE);
        assert_eq!(u32::from_le_bytes(rmi.parameters[..4].try_into().unwrap()), group_id);

        let key_bytes = build_p2p_key_dist_rmi(group_id, &aes_key);
        let core = CoreMessage::decode(key_bytes).unwrap();
        let rmi = core.decode_rmi().unwrap();
        assert_eq!(rmi.id, proudnet_internal::NOTIFY_P2P_KEY_DISTRIBUTION);
        assert_eq!(&rmi.parameters[4..20], &aes_key[..]);
    }

    #[test]
    fn state_allocations_are_sequential() {
        let state = BattleServerState::new();
        assert_eq!(state.allocate_host_id(), 10001);
        assert_eq!(state.allocate_host_id(), 10002);
        assert_eq!(state.allocate_room_id(), 1);
        assert_eq!(state.allocate_group_id(), 100);
    }

    #[test]
    fn rc4_key_derivation_from_aes_group_key() {
        use proudnet::derive_rc4_key_from_aes_group_key;

        // Test with a known AES key
        let aes_key = [0x11u8; 16];
        let rc4_key = derive_rc4_key_from_aes_group_key(&aes_key);

        // RC4 key should be different from AES key (XOR with KDF pattern)
        assert_ne!(rc4_key, aes_key);

        // Derivation should be deterministic
        let rc4_key2 = derive_rc4_key_from_aes_group_key(&aes_key);
        assert_eq!(rc4_key, rc4_key2);

        // Different AES keys produce different RC4 keys
        let aes_key2 = [0x22u8; 16];
        let rc4_key3 = derive_rc4_key_from_aes_group_key(&aes_key2);
        assert_ne!(rc4_key, rc4_key3);
    }

    #[test]
    fn rc4_with_group_key_round_trips() {
        use proudnet::rc4_with_group_key;

        let aes_key = [0x33u8; 16];
        let mut data = b"test payload for udp relay".to_vec();
        let original = data.clone();

        // Encrypt
        rc4_with_group_key(&aes_key, &mut data);
        assert_ne!(data, original);

        // Decrypt (same operation)
        rc4_with_group_key(&aes_key, &mut data);
        assert_eq!(data, original);
    }

    #[test]
    fn udp_outer_header_parsing() {
        // C->S header
        let cs_header = [0x01, 0x4c, 0x00, 0x00, 0x1d, 0x25, 0x18, 0x00];
        let parsed = parse_udp_outer_header(&cs_header, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(dir); // C->S
        assert_eq!(start, 8);
        assert!(payload.is_empty());

        // S->C header
        let sc_header = [0x00, 0x4c, 0x00, 0x00, 0x0d, 0x13, 0x15, 0x00];
        let parsed = parse_udp_outer_header(&sc_header, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(!dir); // S->C
        assert_eq!(start, 8);

        // Invalid byte 1
        let bad_header = [0x01, 0x4d, 0x00, 0x00, 0x1d, 0x25, 0x18, 0x00];
        assert!(parse_udp_outer_header(&bad_header, "127.0.0.1:12345".parse().unwrap()).is_none());

        // Invalid tail
        let bad_tail = [0x01, 0x4c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        assert!(parse_udp_outer_header(&bad_tail, "127.0.0.1:12345".parse().unwrap()).is_none());

        // Too short
        assert!(parse_udp_outer_header(&[0x01, 0x4c], "127.0.0.1:12345".parse().unwrap()).is_none());
    }

    #[test]
    fn udp_header_build_round_trip() {
        // Build C->S header
        let mut cs_buf = Vec::new();
        build_udp_outer_header(&mut cs_buf, true);
        assert_eq!(cs_buf.len(), 8);
        assert_eq!(cs_buf[1], 0x4c);
        assert_eq!(&cs_buf[4..8], &UDP_HEADER_TAIL_CS);

        // Build S->C header
        let mut sc_buf = Vec::new();
        build_udp_outer_header(&mut sc_buf, false);
        assert_eq!(sc_buf.len(), 8);
        assert_eq!(sc_buf[1], 0x4c);
        assert_eq!(&sc_buf[4..8], &UDP_HEADER_TAIL_SC);

        // Parse back
        let parsed = parse_udp_outer_header(&cs_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, _, _) = parsed.unwrap();
        assert!(dir);

        let parsed = parse_udp_outer_header(&sc_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, _, _) = parsed.unwrap();
        assert!(!dir);
    }

    #[test]
    fn udp_ping_pong_token_echo() {
        // Simulate ping token
        let token = [0x11u8; 8];

        // Build ping packet (C->S)
        let mut ping_buf = Vec::with_capacity(8 + 3 + 8);
        build_udp_outer_header(&mut ping_buf, true); // C->S
        ping_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        ping_buf.push(UDP_OPCODE_RELAY_PING);
        ping_buf.extend_from_slice(&token);

        // Parse and verify
        let parsed = parse_udp_outer_header(&ping_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(dir); // C->S
        assert_eq!(start, 8);
        assert_eq!(&payload[0..2], &PROUDNET_UDP_MAGIC);
        assert_eq!(payload[2], UDP_OPCODE_RELAY_PING);
        assert_eq!(&payload[3..11], &token);

        // Build pong response (S->C) with same token
        let mut pong_buf = Vec::with_capacity(8 + 3 + 8);
        build_udp_outer_header(&mut pong_buf, false); // S->C
        pong_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        pong_buf.push(UDP_OPCODE_RELAY_PONG);
        pong_buf.extend_from_slice(&token);

        // Verify pong has correct structure
        let parsed = parse_udp_outer_header(&pong_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(!dir); // S->C
        assert_eq!(payload[2], UDP_OPCODE_RELAY_PONG);
        assert_eq!(&payload[3..11], &token); // Exact token echo
    }

    #[test]
    fn udp_p2p_key_distribution_ack() {
        let aes_key = [0x55u8; 16];

        // Build key distribution packet (S->C)
        let mut key_dist_buf = Vec::with_capacity(8 + 3 + 16);
        build_udp_outer_header(&mut key_dist_buf, false); // S->C
        key_dist_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        key_dist_buf.push(UDP_OPCODE_P2P_KEY_DIST);
        key_dist_buf.extend_from_slice(&aes_key);

        // Parse and verify
        let parsed = parse_udp_outer_header(&key_dist_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(!dir); // S->C
        assert_eq!(payload[2], UDP_OPCODE_P2P_KEY_DIST);
        assert_eq!(&payload[3..19], &aes_key);

        // Build ack response (C->S)
        let mut ack_buf = Vec::with_capacity(8 + 3);
        build_udp_outer_header(&mut ack_buf, true); // C->S
        ack_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        ack_buf.push(UDP_OPCODE_P2P_KEY_ACK);

        let parsed = parse_udp_outer_header(&ack_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(dir); // C->S
        assert_eq!(payload[2], UDP_OPCODE_P2P_KEY_ACK);
        assert_eq!(payload.len(), 3); // Just magic + opcode, no payload
    }

    #[test]
    fn udp_game_stream_compact_layout() {
        // Compact layout: direct u32 groups (positions/timestamps)
        let mut game_buf = Vec::with_capacity(8 + 3 + 16);
        build_udp_outer_header(&mut game_buf, true); // C->S
        game_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        game_buf.push(UDP_OPCODE_GAME_STREAM);
        // Compact payload: 4 u32 values (e.g., x, y, z, timestamp)
        game_buf.extend_from_slice(&1000u32.to_le_bytes());
        game_buf.extend_from_slice(&2000u32.to_le_bytes());
        game_buf.extend_from_slice(&3000u32.to_le_bytes());
        game_buf.extend_from_slice(&4000u32.to_le_bytes());

        let parsed = parse_udp_outer_header(&game_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(dir);
        assert_eq!(payload[2], UDP_OPCODE_GAME_STREAM);
        // Compact payload (no nested 0x25/0x01)
        assert_ne!(payload[3], UDP_INNER_OPCODE_RC4);
        assert_eq!(&payload[3..7], &1000u32.to_le_bytes());
        assert_eq!(&payload[7..11], &2000u32.to_le_bytes());
    }

    #[test]
    fn udp_game_stream_nested_layout_rc4_rmi() {
        use proudnet::{RmiMessage, rc4_with_group_key};

        let aes_key = [0x77u8; 16];

        // Create an RMI message
        let rmi = RmiMessage::new(battle_c2c::P2P_PLAYER_MOVE, Bytes::from_static(b"player_move_data"));
        let core = rmi.into_core();
        let rmi_bytes = core.encode();

        // Encrypt with RC4 using group key
        let mut encrypted = rmi_bytes.to_vec();
        rc4_with_group_key(&aes_key, &mut encrypted);

        // Build nested layout packet: [0x25][0x01][RC4-encrypted RMI]
        let mut game_buf = Vec::with_capacity(8 + 3 + 2 + encrypted.len());
        build_udp_outer_header(&mut game_buf, true); // C->S
        game_buf.extend_from_slice(&PROUDNET_UDP_MAGIC);
        game_buf.push(UDP_OPCODE_GAME_STREAM);
        game_buf.push(UDP_INNER_OPCODE_RC4); // 0x25
        game_buf.push(UDP_INNER_OPCODE_RMI); // 0x01
        game_buf.extend_from_slice(&encrypted);

        let parsed = parse_udp_outer_header(&game_buf, "127.0.0.1:12345".parse().unwrap());
        assert!(parsed.is_some());
        let (dir, start, payload) = parsed.unwrap();
        assert!(dir);
        assert_eq!(payload[2], UDP_OPCODE_GAME_STREAM);
        assert_eq!(payload[3], UDP_INNER_OPCODE_RC4);
        assert_eq!(payload[4], UDP_INNER_OPCODE_RMI);

        // Verify we can decrypt
        let mut decrypted = payload[5..].to_vec();
        rc4_with_group_key(&aes_key, &mut decrypted);
        assert_eq!(&decrypted[..], &rmi_bytes[..]);

        // Verify RMI decodes correctly
        let core = CoreMessage::decode(Bytes::from(decrypted)).unwrap();
        assert_eq!(core.opcode, CoreOpcode::Rmi);
        let rmi = core.decode_rmi().unwrap();
        assert_eq!(rmi.id, battle_c2c::P2P_PLAYER_MOVE);
        assert_eq!(rmi.parameters, Bytes::from_static(b"player_move_data"));
    }
}

/// Atomic telemetry counters for Battle Relay UDP packet inspection.
#[derive(Debug, Default)]
pub struct BattleTelemetry {
    pub rx_packets: std::sync::atomic::AtomicU64,
    pub tx_packets: std::sync::atomic::AtomicU64,
}

impl BattleTelemetry {
    pub fn record_rx(&self) {
        self.rx_packets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn record_tx(&self) {
        self.tx_packets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64) {
        (
            self.rx_packets.load(std::sync::atomic::Ordering::Relaxed),
            self.tx_packets.load(std::sync::atomic::Ordering::Relaxed),
        )
    }
}

#[cfg(test)]
mod hydro_battle_telemetry_tests {
    use super::*;

    #[test]
    fn battle_telemetry_counts_rx_and_tx() {
        let t = BattleTelemetry::default();
        t.record_rx();
        t.record_rx();
        t.record_tx();
        assert_eq!(t.snapshot(), (2, 1));
    }
}
#[cfg(test)]
mod hydro_battle_telemetry_zero_tests {
    use super::*;

    #[test]
    fn battle_telemetry_starts_at_zero() {
        let t = BattleTelemetry::default();
        assert_eq!(t.snapshot(), (0, 0));
    }
}

/// Tracks per-peer UDP session activity and staleness for Battle Relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpSessionTracker {
    pub last_seen_ms: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

impl UdpSessionTracker {
    pub fn new(now_ms: u64) -> Self {
        Self { last_seen_ms: now_ms, rx_bytes: 0, tx_bytes: 0 }
    }

    pub fn record_rx(&mut self, now_ms: u64, bytes: usize) {
        self.last_seen_ms = now_ms;
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
    }

    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
    }

    pub fn is_stale(&self, now_ms: u64, timeout_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_seen_ms) >= timeout_ms
    }
}
#[cfg(test)]
mod hydro_udp_session_tracker_tests {
    use super::*;

    #[test]
    fn udp_session_tracker_detects_staleness_and_accumulates_bytes() {
        let mut tracker = UdpSessionTracker::new(1000);
        assert!(!tracker.is_stale(1500, 1000));
        tracker.record_rx(1800, 64);
        tracker.record_tx(128);
        assert_eq!(tracker.rx_bytes, 64);
        assert_eq!(tracker.tx_bytes, 128);
        assert!(!tracker.is_stale(2500, 1000));
        assert!(tracker.is_stale(2800, 1000));
    }
}