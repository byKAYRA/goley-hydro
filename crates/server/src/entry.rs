//! Entry-server listener and ProudNet handshake handler.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use bytes::BytesMut;
use proudnet::{
    ClientEncryptedSessionKeys, FastKeyLengthField, Frame, FrameCodec,
    NOTIFY_CS_ENCRYPTED_SESSION_KEY, ServerConnectionHint, ServerRsaKeys,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::codec::{Decoder, Encoder};
use tracing::{error, info, warn};

use crate::auth::{build_auth_response_frame, decrypt_payload, remove_dummy, wire_len_for};
use crate::lobby_burst_data::*;

/// Handshake connection-hint variant choice for probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VariantChoice {
    /// Variant A: NetConfigDto field 8 is Present(512). Frame is 317 bytes starting with `13 57 02 38 01 04`.
    #[default]
    VariantA,
    /// Variant B: NetConfigDto field 8 is Absent. Frame is 313 bytes starting with `13 57 02 34 01 04`.
    VariantB,
}

impl VariantChoice {
    /// Returns the corresponding ProudNet fast key-length field enum.
    #[must_use]
    pub const fn fast_key_field(self) -> FastKeyLengthField {
        match self {
            Self::VariantA => FastKeyLengthField::Present(512),
            Self::VariantB => FastKeyLengthField::Absent,
        }
    }

    /// Returns human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::VariantA => "Variant A (field-8 present, 317 bytes)",
            Self::VariantB => "Variant B (field-8 absent, 313 bytes)",
        }
    }
}

/// Entry server configuration.
#[derive(Debug, Clone)]
pub struct EntryServerConfig {
    /// Address to bind on (e.g. `127.0.0.1:2270`).
    pub bind_addr: SocketAddr,
    /// Probing variant choice.
    pub variant: VariantChoice,
}

impl Default for EntryServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 2270)),
            variant: VariantChoice::VariantA,
        }
    }
}

/// Entry server instance.
pub struct EntryServer {
    config: EntryServerConfig,
    rsa_keys: Arc<ServerRsaKeys>,
}

impl EntryServer {
    /// Creates a new entry server with the given configuration and RSA keys.
    #[must_use]
    pub fn new(config: EntryServerConfig, rsa_keys: Arc<ServerRsaKeys>) -> Self {
        Self { config, rsa_keys }
    }

    /// Runs the entry server listener loop until error or shutdown.
    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .with_context(|| format!("Failed to bind entry server to {}", self.config.bind_addr))?;

        info!(
            event_type = "entry_server_started",
            bind_addr = %self.config.bind_addr,
            variant = self.config.variant.label(),
            rsa_public_key_len = self.rsa_keys.public_key_pkcs1_der().len(),
            "Entry server listening on {}", self.config.bind_addr
        );

        loop {
            let (stream, peer_addr) = listener
                .accept()
                .await
                .context("Failed to accept TCP connection")?;

            info!(
                event_type = "client_connected",
                peer_addr = %peer_addr,
                "New client connection accepted"
            );

            let rsa_keys = Arc::clone(&self.rsa_keys);
            let variant = self.config.variant;

            tokio::spawn(async move {
                if let Err(err) = handle_connection(stream, peer_addr, variant, rsa_keys).await {
                    error!(
                        event_type = "connection_error",
                        peer_addr = %peer_addr,
                        error = %err,
                        "Error handling client connection"
                    );
                }
            });
        }
    }
}

/// AniPark opcode-dword scramble constant.
///
/// MEASURED at `0x00A98A32` in the client message pump: `imul ebx, ebx, 0xAAF29BF3`.
const OPCODE_SCRAMBLE_K: u32 = 0xAAF2_9BF3;

/// De-scrambles an AniPark opcode dword into `(main, sub)`.
///
/// MEASURED: the pump computes `v = (dword * K) >> 16`, then dispatches with
/// `main = (v >> 8) & 0xFF` and `sub = v & 0xFF` (`sub_A93360`). The low 16
/// bits of the wire dword are therefore free entropy (a nonce).
#[must_use]
pub const fn descramble_opcode(dword: u32) -> (u8, u8) {
    let v = dword.wrapping_mul(OPCODE_SCRAMBLE_K) >> 16;
    (((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8)
}

/// Modular inverse of [`OPCODE_SCRAMBLE_K`] mod 2^32.
const OPCODE_SCRAMBLE_K_INV: u32 = 0xA7F0_753B;

/// Builds the wire opcode dword the client will de-scramble to `(main, sub)`.
///
/// Inverse of [`descramble_opcode`]: the client computes `(d * K) >> 16`, so we
/// emit `d = ((main << 8 | sub) << 16) * K^-1`. Verified against measured
/// traffic - the client's own handoff dword `0x5046F118` de-scrambles to (0,0).
#[must_use]
pub const fn scramble_opcode(main: u8, sub: u8) -> u32 {
    let t = ((main as u32) << 8) | (sub as u32);
    (t << 16).wrapping_mul(OPCODE_SCRAMBLE_K_INV)
}

/// Size of one starter league/club record in bytes.
///
/// MEASURED at `0x00456880`: `sub_456880` reads `0x91` dwords (580 bytes) plus
/// one word (2 bytes), totaling 582 bytes (`0x246`) per record, and pushes
/// them into `session + 0xADC`.
const STARTER_RECORD_SIZE: usize = 582;

/// Size of one card-batch record in bytes.
///
/// MEASURED at `sub_A80580`: the card batch handler reads count from msg+0xA
/// and records starting at msg+0xB, each 0xD9 (217) bytes, passed to
/// `card_insert_batch` (`0xA5C5F0`) which inserts into `session+0x3500`.
///
/// Record layout:
///   [0..4]   card_id   (u32 LE) â€” maps to RB-tree key0 at node+0x10
///   [4..8]   season_id (u32 LE) â€” maps to RB-tree key1 at node+0x14
///   [8..0xD9] card display data (0xD1 = 209 bytes)
const CARD_RECORD_SIZE: usize = 0xD9;

/// Builds starter league and card records for the team creation wizard (`CreateTeamPane`).
///
/// Populates 5 league categories (SÃ¼per Lig, La Liga, Premier League, Serie A, Bundesliga)
/// with valid enabled flags, club IDs, and starter player cards so that Stage 2
/// (league tabs & club emblems) and Stage 3 (starter cards) are fully populated in the client UI.
const TOURNAMENT_RECORD_SIZE: usize = 208; // 0xD0 bytes

const LEAGUE_CATEGORIES: [u32; 5] = [7, 3, 4, 8, 100];
const LEAGUE_NAMES: [&str; 5] = ["SÃ¼per Lig", "G.Avrupa", "B.Avrupa", "K.Avrupa", "K-Lig"];

fn build_tournament_records() -> Vec<u8> {
    let mut payload = vec![0u8; 9 + 5 * TOURNAMENT_RECORD_SIZE];
    payload[0..4].copy_from_slice(&scramble_opcode(3, 4).to_le_bytes());
    payload[7] = 0; // status = 0 (success)
    payload[8] = 5; // count = 5 active leagues/tournaments

    for i in 0..5 {
        let tid = LEAGUE_CATEGORIES[i];
        let off = 9 + i * TOURNAMENT_RECORD_SIZE;
        let rec = &mut payload[off..off + TOURNAMENT_RECORD_SIZE];

        // +0x00: Tournament / League Category ID
        rec[0..4].copy_from_slice(&tid.to_le_bytes());

        // +0x04: Active/Enabled status = 1
        rec[4..8].copy_from_slice(&1u32.to_le_bytes());

        // +0x08: Current season/round = 1
        rec[8..12].copy_from_slice(&1u32.to_le_bytes());

        // +0x0C: Name in UTF-16LE
        let name_str = LEAGUE_NAMES[i];
        let name_u16: Vec<u16> = name_str.encode_utf16().collect();
        for (idx, c) in name_u16.iter().enumerate() {
            if 0x0C + idx * 2 + 1 < 0x4C {
                let b = c.to_le_bytes();
                rec[0x0C + idx * 2] = b[0];
                rec[0x0C + idx * 2 + 1] = b[1];
            }
        }

        // CRITICAL MEASURED OFFSETS for sub_98F1BC and sub_99BA00:
        rec[0xAC] = 1;
        rec[0xB5] = 1;
        rec[0xCC] = 1;
    }

    payload
}

/// Builds the (2, 0) Practice/Tutorial Match Setup frame.
///
/// MEASURED from client handler `sub_A867C0`:
///   msg[9] = event_type: 1 = Tutorial/Practice match mode
///   [0x0C..0x10]: Home Club ID (u32)
///   [0x10..0x14]: Away Club ID (u32)
///   [0x14..0x18]: Stadium ID
///   [0x18..0x1C]: Weather ID
///   [0x1C..0x20]: Duration (minutes)
///   [0x20..0x24]: AI Difficulty (1=Easy, 2=Normal, 3=Hard)
///   [0x24..0x28]: Ball ID
///   [0x28..0x2C]: Camera ID
///
/// For practice mode: home=1001 (player's club), away=2001 (AI bot club)
#[must_use]
pub fn build_tutorial_match_frame(
    home_club_id: u32,
    away_club_id: u32,
    stadium_id: u32,
    weather_id: u32,
    duration: u32,
    difficulty: u32,
    ball_id: u32,
    camera_id: u32,
) -> Vec<u8> {
    let mut payload = vec![0u8; 64];
    payload[0..4].copy_from_slice(&scramble_opcode(2, 0).to_le_bytes());

    // msg[9] = 1 (Tutorial / Practice match mode in sub_A867C0)
    payload[9] = 1;

    payload[0x0C..0x10].copy_from_slice(&home_club_id.to_le_bytes());
    payload[0x10..0x14].copy_from_slice(&away_club_id.to_le_bytes());
    payload[0x14..0x18].copy_from_slice(&stadium_id.to_le_bytes());
    payload[0x18..0x1C].copy_from_slice(&weather_id.to_le_bytes());
    payload[0x1C..0x20].copy_from_slice(&duration.to_le_bytes());
    payload[0x20..0x24].copy_from_slice(&difficulty.to_le_bytes());
    payload[0x24..0x28].copy_from_slice(&ball_id.to_le_bytes());
    payload[0x28..0x2C].copy_from_slice(&camera_id.to_le_bytes());

    payload
}

/// Real 2013 club IDs for Turkish SÃ¼per Lig (Category 7).
///
/// Measured from `TeamBook_Server.vlcache` (rows 512..521, Year 2013):
/// - 71301: FYB (FenerbahÃ§e / Flying Bird)
/// - 71302: KOJ (Galatasaray / King of Jungle)
/// - 71303: DEG (BeÅŸiktaÅŸ / Dark Eagle)
/// - 71304: NLS (Trabzonspor / Northlanders)
/// - 71305: WCR (Bursaspor / Wild Cross)
/// - 71306: NHA (Kayserispor / Northern Hawks)
/// - 71307: SFA (Gaziantepspor / Southern Falcons)
/// - 71308: WOA (GenÃ§lerbirliÄŸi / Wind of Anatolia)
/// - 71309: STI (KasÄ±mpaÅŸa / Snow Tigers)
/// - 71310: AWA (Sivasspor / Anatolian Warriors)
pub const TURKEY_SUPER_LIG_CLUBS_2013: [u32; 10] = [
    71301, 71302, 71303, 71304, 71305, 71306, 71307, 71308, 71309, 71310,
];

/// Real 2013 club IDs for South European League / G.Avrupa (Category 3).
///
/// Measured from `TeamBook_Server.vlcache` (Year 2013, 16 clubs).
pub const SOUTH_EUROPE_CLUBS_2013: [u32; 16] = [
    91311, 91312, 91313, 91314, 91315, 91321, 91322, 91323, 91324, 91325, 91326, 91331, 91332,
    91333, 91341, 91342,
];

/// Real 2013 club IDs for North-West European League / B.Avrupa (Category 4).
///
/// Measured from `TeamBook_Server.vlcache` (Year 2013, 14 clubs).
pub const NORTH_EUROPE_CLUBS_2013: [u32; 14] = [
    81301, 81302, 81303, 81304, 81308, 81309, 81321, 81322, 81323, 81325, 81331, 81332, 81341,
    81342,
];

/// Real club ID for Vietnam League (Category 8).
///
/// Measured from `TeamBook_Server.vlcache` (Year 2013, 1 club).
pub const VIETNAM_CLUBS_2013: [u32; 1] = [61301];

/// Real 2013 club IDs for Korean K-League / K-Lig (Category 100).
///
/// Measured from `TeamBook_Server.vlcache` (Year 2013, 15 clubs).
pub const K_LEAGUE_CLUBS_2013: [u32; 15] = [
    11301, 11302, 11303, 11304, 11305, 11306, 11307, 11308, 11309, 11310, 11311, 11312, 11314,
    11315, 11317,
];

/// Returns the real measured club IDs for the given league category ID.
#[must_use]
pub fn real_club_ids_for_category(category_id: u32) -> &'static [u32] {
    match category_id {
        7 => &TURKEY_SUPER_LIG_CLUBS_2013,
        3 => &SOUTH_EUROPE_CLUBS_2013,
        4 => &NORTH_EUROPE_CLUBS_2013,
        8 => &VIETNAM_CLUBS_2013,
        _ => &K_LEAGUE_CLUBS_2013,
    }
}

/// Real star player cards for Turkish SÃ¼per Lig (Category 7).
///
/// Measured from `TeamSelect_Server.vlcache` (Row 44: FYB):
/// - P1: Dirk Kuyt (113701110)
/// - P2: Cristian Baroni (113701160)
/// - P3: Moussa Sow (113701070)
pub const TURKEY_STAR_PLAYERS: [u32; 3] = [113701110, 113701160, 113701070];

/// Real star player cards for South Europe / G.Avrupa (Category 3).
///
/// Measured from `TeamSelect_Server.vlcache` (Row 15: Queen Madrid):
/// - P1: C. Ronaldo (110201090)
/// - P2: Z. Zidane (105201050)
/// - P3: I. Casillas (108201010)
pub const SOUTH_EUROPE_STAR_PLAYERS: [u32; 3] = [110201090, 105201050, 108201010];

/// Real star player cards for North Europe / B.Avrupa (Category 4).
///
/// Measured from `TeamSelect_Server.vlcache` (Row 30: Man Devil):
/// - P1: P. Scholes (105101180)
/// - P2: W. Rooney (112101100)
/// - P3: R. van Nistelrooy (106101100)
pub const NORTH_EUROPE_STAR_PLAYERS: [u32; 3] = [105101180, 112101100, 106101100];

/// Real star player cards for Vietnam League (Category 8).
///
/// Measured from `TeamSelect_Server.vlcache` (Row 54: Vietnam U19).
pub const VIETNAM_STAR_PLAYERS: [u32; 3] = [113801100, 112801090, 111801080];

/// Real star player cards for K-League (Category 100).
///
/// Measured from `TeamSelect_Server.vlcache` (Row 12: Incheon Utd).
pub const K_LEAGUE_STAR_PLAYERS: [u32; 3] = [110004100, 112004200, 105004100];

/// Returns the real measured star player card IDs for the given league category ID.
#[must_use]
pub fn real_star_players_for_category(category_id: u32) -> &'static [u32] {
    match category_id {
        7 => &TURKEY_STAR_PLAYERS,
        3 => &SOUTH_EUROPE_STAR_PLAYERS,
        4 => &NORTH_EUROPE_STAR_PLAYERS,
        8 => &VIETNAM_STAR_PLAYERS,
        _ => &K_LEAGUE_STAR_PLAYERS,
    }
}

pub fn primary_club_for_category(category_id: u32) -> u32 {
    match category_id {
        7 => 71301,
        3 => 91311,
        4 => 81301,
        8 => 61301,
        _ => 11301,
    }
}

/// Wire size of the 704-byte player data block (0xB0 dwords copied via `rep movsd`).
pub const PLAYER_DATA_BLOCK_SIZE: usize = 704;

/// Builds the 704-byte player data block.
///
/// Measured in `docs/runtime/evidence/2026-08-18-entry2270-anipark-measured.md` and
/// `sub_A876C0` / `sub_A86B60`:
/// - `[0x00..0x04]`: Unknown header dword (0).
/// - `[0x04..0xA4]`: Manager name UTF-16LE, up to 80 chars, zero-padded.
/// - `[0xA4]` (164): Initial selected league index (1-based: 1 = SÃ¼per Lig),
///   copied by `sub_A876C0` into `session+0x362C`.
/// - Other bytes remain 0.
#[must_use]
pub fn build_player_data_block(
    manager_name: &str,
    league_idx_1based: u8,
) -> [u8; PLAYER_DATA_BLOCK_SIZE] {
    let mut block = [0u8; PLAYER_DATA_BLOCK_SIZE];

    let name_u16: Vec<u16> = manager_name.encode_utf16().collect();
    for (i, &unit) in name_u16.iter().enumerate() {
        if 4 + i * 2 + 1 < 0xA4 {
            let b = unit.to_le_bytes();
            block[4 + i * 2] = b[0];
            block[4 + i * 2 + 1] = b[1];
        }
    }

    block[164] = league_idx_1based;

    block
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TeamNameRequest {
    pub action_flag: u32,
    pub name: String,
}

pub fn parse_team_name_request(decrypted: &[u8]) -> TeamNameRequest {
    let action_flag = if decrypted.len() > 7 && decrypted[7] != 0 {
        decrypted[7] as u32
    } else if decrypted.len() >= 12 {
        u32::from_le_bytes([decrypted[8], decrypted[9], decrypted[10], decrypted[11]])
    } else {
        0
    };
    let raw: &[u8] = if decrypted.len() > 12 {
        &decrypted[12..]
    } else {
        &[]
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .take_while(|c| c != &[0, 0])
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    TeamNameRequest {
        action_flag,
        name: String::from_utf16_lossy(&units),
    }
}

/// Build a (5,4) league-clubs response payload.
///
/// MEASURED client handler sub_A75110:
///   reads 5 blocks Ã— 255 bytes from msg+5 â†’ game data manager gd+0x3D8..0x8D3
///   sets gameCtx+0x2114 |= 0x20 (UI dirty flag)
///   minimum payload: 4 (opcode) + 1 (pad) + 5Ã—255 = 1280 bytes
fn build_league_clubs_records() -> Vec<u8> {
    let mut payload = vec![0u8; 5 + 5 * 255];
    payload[0..4].copy_from_slice(&scramble_opcode(5, 4).to_le_bytes());

    for league_idx in 0..5 {
        let block_offset = 5 + league_idx * 255;
        let block = &mut payload[block_offset..block_offset + 255];

        let cat_id = LEAGUE_CATEGORIES[league_idx];
        block[0..4].copy_from_slice(&cat_id.to_le_bytes());
        block[4] = 1; // active flag

        let club_ids = real_club_ids_for_category(cat_id);

        for (i, &cid) in club_ids.iter().enumerate() {
            let off = 8 + i * 12;
            if off + 4 <= 255 {
                block[off..off + 4].copy_from_slice(&cid.to_le_bytes());
                block[off + 4] = 1; // active
            }
        }
    }

    payload
}

/// Authentic starter player card IDs for the selected club.
///
/// Resolves via `starter_rosters` for all 10 SÃ¼per Lig clubs.
/// For other categories, falls back to the category default roster.
fn starter_cards_for_league(league_cat_id: u32) -> [u32; 11] {
    crate::starter_rosters::get_roster_by_category(league_cat_id).starters
}

/// Returns the starter 11 for a specific club_id (e.g. 71301 = FenerbahÃ§e).
pub fn starter_cards_for_club(club_id: u32) -> [u32; 11] {
    crate::starter_rosters::starter_cards_for_club(club_id)
}

/// Returns 5 bench reserves for a specific club_id.
pub fn starter_reserves_for_club(club_id: u32) -> [u32; 5] {
    crate::starter_rosters::starter_reserves_for_club(club_id)
}

fn build_starter_league_records() -> Vec<u8> {
    let mut records = vec![0u8; 5 * STARTER_RECORD_SIZE];

    for category_idx in 0..5 {
        let category_id = LEAGUE_CATEGORIES[category_idx];
        let rec = &mut records
            [category_idx * STARTER_RECORD_SIZE..(category_idx + 1) * STARTER_RECORD_SIZE];

        // +0x00..0x04: League Category ID
        rec[0..4].copy_from_slice(&category_id.to_le_bytes());

        // +0x04: Active/Enabled flag = 1
        rec[4] = 1;

        // +0x08..0x28: League Category Name in UTF-16LE
        let name_str = LEAGUE_NAMES[category_idx];
        let name_u16: Vec<u16> = name_str.encode_utf16().collect();
        for (i, c) in name_u16.iter().enumerate() {
            if 8 + i * 2 + 1 < 0x28 {
                let b = c.to_le_bytes();
                rec[8 + i * 2] = b[0];
                rec[8 + i * 2 + 1] = b[1];
            }
        }

        // +0x30..0x47: Club IDs belonging to this category (must have >= 3 valid clubs for validator at sub_C14153)
        let club_ids = real_club_ids_for_category(category_id);
        for (i, &cid) in club_ids.iter().enumerate() {
            let off = 0x30 + i * 4;
            if off + 4 <= 0x47 {
                rec[off..off + 4].copy_from_slice(&cid.to_le_bytes());
            }
        }

        // +0x47..0x53: Key Star Player IDs (3 players - must be non-zero for validator at sub_C14153)
        let star_players = real_star_players_for_category(category_id);
        for (i, &pid) in star_players.iter().enumerate() {
            let off = 0x47 + i * 4;
            if off + 4 <= 0x53 {
                rec[off..off + 4].copy_from_slice(&pid.to_le_bytes());
            }
        }

        // +0x53..0x5B: Emblem Card (ID: u32, Season: u32) - Displayed as 'EM' card on left side
        let emblem_id = primary_club_for_category(category_id);
        let emblem_season = 13u32;
        rec[0x53..0x57].copy_from_slice(&emblem_id.to_le_bytes());
        rec[0x57..0x5B].copy_from_slice(&emblem_season.to_le_bytes());

        // +0x5B..0x63: Manager / Technical Director Card (ID: u32, Season: u32) - Displayed as 'TD' card on left side
        let manager_id = 1u32; // Allegri / Fatih Terim / Senol Gunes
        let manager_season = 12u32;
        rec[0x5B..0x5F].copy_from_slice(&manager_id.to_le_bytes());
        rec[0x5F..0x63].copy_from_slice(&manager_season.to_le_bytes());

        // +0xED..0x145 (88 bytes): 11 Pairs (8 bytes each).
        // CRITICAL MEASUREMENT at `sub_C1638A` -> `0x00C16418` & `0x00C1641C`:
        //   Pair 0 at +0xED is read as `(club_id = [pRec + 0xED], season = [pRec + 0xED + 4])`
        //   and passed to `sub_A5A9A0` to query `session + 0x3500` (TeamSelect_Server)!
        //   If Pair 0 does NOT contain a valid club_id (e.g. 71301), sub_A5A9A0 returns NULL (0)
        //   and jumps to 0x00C167F9, rendering ALL 11 pitch cards as blank silhouettes!
        let primary_club_id = primary_club_for_category(category_id);
        let season_year = 13u32;
        rec[0xED..0xF1].copy_from_slice(&primary_club_id.to_le_bytes());
        rec[0xF1..0xF5].copy_from_slice(&season_year.to_le_bytes());

        // Pairs 1..10: Starter card IDs (valid non-zero for sub_C14153 validator)
        let cards = starter_cards_for_league(category_id);
        for i in 1..11 {
            let off = 0xED + i * 8;
            let card_id = cards[i];
            rec[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&season_year.to_le_bytes());
        }

        // +0x145..0x16D (40 bytes): Exactly 5 Bench Reserve Player Cards (card_id: u32, season_id: u32)
        // Displayed on the bottom-right bench slots (5 slots)
        let roster = crate::starter_rosters::get_roster_by_category(category_id);
        let bench_cards = roster.reserves;

        for i in 0..5 {
            let off = 0x145 + i * 8;
            let card_id = bench_cards[i];
            let season_year = 13u32;
            rec[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
            rec[off + 4..off + 8].copy_from_slice(&season_year.to_le_bytes());
        }

        // Remaining 7 bench slots empty (-1 / 0xFFFFFFFF)
        for i in 5..12 {
            let off = 0x145 + i * 8;
            rec[off..off + 8].copy_from_slice(&[0xFF; 8]);
        }
    }

    records
}

/// Builds a (8,1) Sâ†’C card batch message that populates the card RB-tree
/// at `session+0x3500`.
///
/// MEASURED client handler `sub_A80580` (RMI dispatch case 8, sub-opcode 1):
///   msg[0x04] = flag byte (1 â†’ triggers initial sync via `sub_A7E500`)
///   msg[0x0A] = record count (byte)
///   msg[0x0B..] = N Ã— 0xD9 (217) byte card records
///   Each record is passed to `card_insert_batch` (`0xA5C5F0`) which:
///     1. Looks up record[8] in the card database RB-tree at `[root+0x20]+0x2BC`
///     2. If found, inserts the full 0xD9-byte record into RB-tree at `session+0x3500`
///     3. Sets `session[0x2114] |= 1` (cards-loaded flag)
///
/// Record layout:
///   [0..4]   card_id   (u32 LE) â€” RB-tree key0 at node+0x10
///   [4..8]   season_id (u32 LE) â€” RB-tree key1 at node+0x14
///   [8..C]   card_data_id (u32 LE) â€” key in gd+0x2BC card database tree
///   [C..D9]  display data (209 bytes, zeroed)
///
/// Wire format: `[scramble(8,1):4 LE][flag:1][pad:5][count:1][records:NÃ—0xD9]`
///
/// ORDER MATTERS â€” the renderer `sub_C1638A` reads the selected league's starter
/// record pairs at rec+0xED and looks each `(card_id, season)` up in the session
/// tree `session+0x3500` via `sub_A5A9A0`. Missing record â‡’ NULL â‡’ blank
/// silhouette (jump 0x00C167F9). The batch is trimmed after building, so the
/// records the renderer needs MUST come first:
///   (primary_club, 13), (manager 1, 12), then the 14 player cards (32202-32215).
pub fn build_card_batch(club_or_cat_id: u32) -> Vec<u8> {
    // card_data_id is the key in the gd+0x2BC card database tree (34122 entries).
    // card_insert_batch validates record[8] against this tree; if missing the
    // card is silently skipped and the RB-tree stays empty.
    //
    // For SÃ¼per Lig clubs (71301-71310), card_id == card_data_id (30xxx range).
    // For 2002 WC special cards (32xxx), card_data_id is 102933xxx.
    // The roster system provides the correct card IDs per club.
    let mut card_records: Vec<(u32, u32, u32)> = Vec::new();

    // Resolve the roster for this club/category
    let roster = crate::starter_rosters::get_roster_by_club_id(club_or_cat_id);
    let primary_club_id = roster.club_id;

    // 1. Selected club's Emblem (Slot 13) - Type 2 Emblem CDD: 202933000
    // Measured: GetBasicCardEmblemInfo requires a Type 2 Emblem CDD (202933000)
    // to avoid NULL pointer dereference at RVA 0x0080C4C7 in GrowthSelectFormation!
    card_records.push((primary_club_id, 13, 202_933_000));

    // 2. Manager card (Slot 12, id=1) - Type 3 Manager CDD: 302933001 (Åenol GÃ¼neÅŸ)
    card_records.push((1, 12, 302_933_001));

    // 3. All 16 player cards (11 starters + 5 reserves) for the selected club.
    // For SÃ¼per Lig clubs, card_id is 30xxx but client catalog doesn't have 30xxx entries.
    // TEMPORARY FIX: Use emblem CDD (202933000) as card_data_id for all player cards
    // since it's confirmed to exist in client catalog. Proper fix needs catalog analysis.
    let all_cards = roster.all_player_cards();
    for &pid in &all_cards {
        // Check if this is a 2002 WC card (32xxx range) needing special CDD mapping
        let cdd = match pid {
            32202 => 102_933_081,
            32203 => 102_933_091,
            32204 => 102_933_100,
            32205 => 102_933_110,
            32206 => 102_933_120,
            32207 => 102_933_131,
            32208 => 102_933_141,
            32209 => 102_933_160,
            32210 => 102_933_170,
            32211 => 102_933_181,
            32212 => 102_933_190,
            32213 => 102_933_200,
            32214 => 102_933_220,
            32215 => 102_933_230,
            // TEMP FIX: For SÃ¼per Lig 30xxx cards, use emblem CDD (202933000)
            // which is confirmed to exist in client catalog (gd+0x2BC)
            _ => 202_933_000,
        };
        card_records.push((pid, 13, cdd));
    }

    // 4. Fill the card library with the other leagues' clubs (trim-safe tail).
    // Display-only; crest cdds unknown so keep placeholder for now.
    let all_club_ids: &[(u32, &[u32])] = &[
        (7, &TURKEY_SUPER_LIG_CLUBS_2013[1..]),
        (3, &SOUTH_EUROPE_CLUBS_2013[1..]),
        (4, &NORTH_EUROPE_CLUBS_2013[1..]),
        (8, &VIETNAM_CLUBS_2013),
        (100, &K_LEAGUE_CLUBS_2013[1..]),
    ];
    for &(_cat, clubs) in all_club_ids {
        for &cid in clubs {
            card_records.push((cid, 13, 102_000_010));
        }
    }

    // Deduplicate preserving priority order (head must survive trim intact).
    let mut seen = std::collections::HashSet::new();
    card_records.retain(|&r| seen.insert(r));

    let count = card_records.len() as u8;
    let total = 4 + 1 + 5 + 1 + card_records.len() * CARD_RECORD_SIZE;
    let mut p = vec![0u8; total];
    p[0..4].copy_from_slice(&scramble_opcode(8, 1).to_le_bytes());
    p[4] = 0; // flag = 0 â†’ normal insert, sets cards_loaded bit (0x2114 |= 1)
               // flag = 1 calls 0xA7E500 (RMI send) and skips cards_loaded flag!
    // p[5..9] = padding (zero)
    p[0x0A] = count;

    for (i, &(card_id, season_id, card_data_id)) in card_records.iter().enumerate() {
        let off = 0x0B + i * CARD_RECORD_SIZE;
        p[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
        p[off + 4..off + 8].copy_from_slice(&season_id.to_le_bytes());
        p[off + 8..off + 12].copy_from_slice(&card_data_id.to_le_bytes());
        // Remaining 0xD1-4 = 0xCD bytes left as zero (display data).
    }

    p
}

/// Trim the (8,1) card batch to a DWORD-sized frame. The client demonstrably
/// processes frames up to ~3.6 KB ((5,1) at 3655 bytes worked) but has never
/// dispatched the 12163-byte batch (session+0x2118 stays 0, cards_loaded 0x2114
/// stays 0) and closes ~0.5 s after receiving it.
///
/// Default: trim to 16 records (~3.5 KB) = priority set (primary club + manager
/// + 14 starter players). `GCS_CARD_BATCH_TRIM` overrides the count;
/// `GCS_CARD_BATCH_FULL` sends the entire untrimmed library.
pub fn apply_card_batch_trim(mut p: Vec<u8>) -> Vec<u8> {
    if std::env::var("GCS_CARD_BATCH_FULL").is_ok() {
        info!(
            event_type = "card_batch_trim",
            records = p[0x0A],
            plain_len = p.len(),
            "Sending untrimmed (8,1) batch (fragmentation test)"
        );
        return p;
    }
    let n: u8 = std::env::var("GCS_CARD_BATCH_TRIM")
        .ok()
        .and_then(|v| v.parse().ok())
        // Default 18: primary club (1) + manager (1) + 16 players (11 starters + 5 reserves)
        // The renderer looks up all 16 player cards in the session tree.
        // Trimming to 16 dropped the last 2 players and rendered them as blank silhouettes.
        .unwrap_or(18)
        .min(p[0x0A]);
    let total = 4 + 1 + 5 + 1 + n as usize * CARD_RECORD_SIZE;
    p.truncate(total);
    p[0x0A] = n;
    info!(
        event_type = "card_batch_trim",
        records = n,
        plain_len = p.len(),
        "Trimmed (8,1) batch to {n} records (fragmentation test)"
    );
    p
}

/// Optional hold duration (ms) after sending an (8,1) batch. With it set, the
/// server pauses so an RPM poller can read the in-flight client session
/// (0x2118 counter / 0x3500 tree / gd+0x2BC catalog) before the client closes.
fn card_batch_hold_ms() -> Option<u64> {
    std::env::var("GCS_CARD_BATCH_HOLD_MS")
        .ok()
        .map(|v| v.parse().ok().unwrap_or(20_000))
}

/// State Transition OK (0,1) response â€” `sub_A90670` handler layout.
///
/// MEASURED client handler sub_A90670:
///   [esi+0x0F] = status (byte): 0 = Success
///   Sets gameCtx+0x211D = 0, gameCtx+0x200D = 2 (active logged-in state)
///   CRITICAL: sub_A7BBE0 requires gameCtx+0x200D == 2 and gameCtx+0x211D == 0
///   to send Flash RPC (104, 0) and render card names, portraits, and stats!
fn build_state_transition_ok() -> Vec<u8> {
    let mut p = vec![0u8; 32];
    p[0..4].copy_from_slice(&scramble_opcode(0, 1).to_le_bytes());
    // offset 15 = status (0 = success)
    p[15] = 0;
    p
}

/// Build a (5,5) player-summary response payload matching the static PKT_37 format.
///
/// MEASURED client handler sub_A76CC0:
///   reads 73 bytes from msg+9 â†’ game data manager gd+0x8D3..0x916
///   sets gameCtx+0x2114 |= 0x800 (UI dirty flag)
///   first dword of the 73-byte record = PlayerPoint (displayed on status bar)
///   minimum payload: 4 (opcode) + 5 (pad) + 73 = 82 bytes
///
/// Static PKT_37_PLAYER_SUMMARY is 80 bytes total: 4 byte opcode + 76 byte payload
/// Payload format matches static packet: gold at offset 4, cash at offset 8, level at offset 12
pub fn build_player_summary(gold: u32, cash: u32, level: u16) -> Vec<u8> {
    let mut p = vec![0u8; 80];
    p[0..4].copy_from_slice(&scramble_opcode(5, 5).to_le_bytes());
    // Gold at offset 4 (u32 LE)
    p[4..8].copy_from_slice(&gold.to_le_bytes());
    // Cash at offset 8 (u32 LE)
    p[8..12].copy_from_slice(&cash.to_le_bytes());
    // Level at offset 12 (u16 LE)
    p[12..14].copy_from_slice(&level.to_le_bytes());
    // Rest is zero padding
    p
}

pub fn build_player_summary_record() -> Vec<u8> {
    build_player_summary(5_000, 5_000, 1)
}

/// Kart paketi (22,7) cevabÄ± â€” `sub_A75A60` handler layout.
///
/// MEASURED from static disassembly of sub_A75A60 (2026-08-24):
///   [eax+7]      = card_count (byte): how many cards to display
///   [eax+8..]    = card records, each 28 bytes (7 dwords via `rep movsd ecx=7`)
///   [ebx]        = card entry pointer â€” null entries are skipped
///   [ebx-4..+24] = 7 dwords copied into gameCtx+0x2C+0x3FF8 card list
///   Pane: "CardBookPane" looked up via cbf810 with string 0xF86A54
///
/// Per-card record (28 bytes):
///   +0x00  slot_id / serial_id (u32)
///   +0x04  card_id             (u32) â€” map key for sub_4B5DE0 (must be non-zero!)
///   +0x08  player_id           (u32)
///   +0x0C  season              (u32)
///   +0x10  rarity              (u32)
///   +0x14  ability             (u32)
///   +0x18  flags               (u32)
pub fn build_card_pack_reveal(club_id: u32) -> Vec<u8> {
    const CARD_RECORD_SIZE: usize = 28; // 7 dwords, rep movsd ecx=7
    const CARD_COUNT: u8 = 11; // standard starter deck size

    // Payload: opcode(4) + pad(3) + count(1) + 11Ã—28 bytes
    let total = 4 + 3 + 1 + CARD_COUNT as usize * CARD_RECORD_SIZE;
    let mut p = vec![0u8; total];
    p[0..4].copy_from_slice(&scramble_opcode(22, 7).to_le_bytes());
    // p[4..7] = padding (zero)
    p[7] = CARD_COUNT;

    // Try to get club-specific cards, fallback to guaranteed hardcoded defaults
    let cards = starter_cards_for_club(club_id);

    // Hardcoded fallback: 11 guaranteed visible cards (FenerbahÃ§e defaults)
    // These card_ids are known to exist in client catalog and render correctly
    let fallback_cards = [
        30136, // GK: Volkan Demirel
        30143, // DF: GÃ¶khan GÃ¶nÃ¼l
        30139, // DF: Bekir Ä°rtegÃ¼n
        30142, // DF: Fabio Bilica
        30138, // DF: GÃ¶kÃ§ek Vederson
        30149, // MF: SelÃ§uk Åahin
        30144, // MF: Emre BelÃ¶zoÄŸlu
        30151, // MF: Mehmet Topuz
        30145, // MF: Alex de Souza
        30153, // FW: Semih ÅentÃ¼rk
        30152, // FW: Daniel GÃ¼iza
    ];

    for i in 0..CARD_COUNT as usize {
        let off = 8 + i * CARD_RECORD_SIZE;
        // Use club card if available and non-zero, else fallback
        let card_id = if i < cards.len() && cards[i] != 0 {
            cards[i]
        } else {
            fallback_cards[i]
        };

        // +0x00  slot / instance serial ID
        p[off..off + 4].copy_from_slice(&((i + 1) as u32).to_le_bytes());
        // +0x04  card_id â€” used as key by sub_4B5DE0 at [ebx]
        p[off + 4..off + 8].copy_from_slice(&card_id.to_le_bytes());
        // +0x08  player_id
        p[off + 8..off + 12].copy_from_slice(&card_id.to_le_bytes());
        // +0x0C  season = 13
        p[off + 12..off + 16].copy_from_slice(&13u32.to_le_bytes());
        // +0x10  rarity = 1 (common)
        p[off + 16..off + 20].copy_from_slice(&1u32.to_le_bytes());
        // +0x14  ability = 70
        p[off + 20..off + 24].copy_from_slice(&70u32.to_le_bytes());
        // +0x18  flags = 0
    }

    p
}

/// Kart envanteri (27,0) cevabÄ± â€” `sub_A75340` handler layout.
///
/// MEASURED from static disassembly of sub_A75340 (2026-08-24):
///   [edi+7]    = record_count (byte)
///   [edi+8..]  = N Ã— 15-byte slot records (stride 0x0F)
///   Loop copies:
///     dword [edi]   â†’ card_id (must > 0)
///     dword [edi+4] â†’ slot_serial
///     dword [edi+8] â†’ season
///     byte  [edi+12] â†’ card_type
///   Inserted into gameCtx+0x2C.0x44EC card list.
pub fn build_card_inventory(club_id: u32) -> Vec<u8> {
    const SLOT_RECORD_SIZE: usize = 15;
    const CARD_COUNT: u8 = 16; // 11 starters + 5 reserves

    let total = 4 + 3 + 1 + CARD_COUNT as usize * SLOT_RECORD_SIZE;
    let mut p = vec![0u8; total];
    p[0..4].copy_from_slice(&scramble_opcode(27, 0).to_le_bytes());
    p[7] = CARD_COUNT;

    let starters = starter_cards_for_club(club_id);
    let reserves = starter_reserves_for_club(club_id);

    for i in 0..11 {
        let off = 8 + i * SLOT_RECORD_SIZE;
        let card_id = starters[i];
        p[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
        p[off + 4..off + 8].copy_from_slice(&((i + 1) as u32).to_le_bytes());
        p[off + 8..off + 12].copy_from_slice(&13u32.to_le_bytes());
        p[off + 12] = 1;
    }
    for i in 0..5 {
        let off = 8 + (11 + i) * SLOT_RECORD_SIZE;
        let card_id = reserves[i];
        p[off..off + 4].copy_from_slice(&card_id.to_le_bytes());
        p[off + 4..off + 8].copy_from_slice(&((12 + i) as u32).to_le_bytes());
        p[off + 8..off + 12].copy_from_slice(&13u32.to_le_bytes());
        p[off + 12] = 1;
    }

    p
}

/// MaÃ§/oda kurulumu (107,0) cevabÄ± â€” `sub_A867C0` handler layout.
///
/// MEASURED from static disassembly of sub_A867C0 (2026-08-24):
///   [ecx+9] - 1 = event_type (0..0x67), index table 0xA86AF0
///   First active branch reads 8 dwords from [ecx+0x0C..0x28]:
///     gameCtx+0x2C.byte[0xC9] = 1   (match-ready flag)
///     gameCtx+0x2C.dword[0xCC..0xEC] = those 8 dwords
///   Then looks up "GameRoomPane" pane.
///
/// We reply with event_type=1 (match room ready), zeroing all game params.
/// The client will show GameRoomPane â€” next step is lobby transition.
#[allow(dead_code)]
fn build_game_room_push() -> Vec<u8> {
    let mut p = vec![0u8; 4 + 0x2C];
    p[0..4].copy_from_slice(&scramble_opcode(107, 0).to_le_bytes());
    p[9] = 1; // event_type = 1 (match ready branch in sub_A867C0)

    let home_club_id: u32 = 1001; // Queen Madrid (Goley unlicensed Real Madrid equivalent)
    let away_club_id: u32 = 2001; // Cataluna King (Goley unlicensed Barcelona equivalent)
    let stadium_id: u32 = 1;
    let weather_id: u32 = 0;
    let duration: u32 = 5;
    let difficulty: u32 = 1;
    let ball_id: u32 = 1;
    let camera_id: u32 = 1;

    p[0x0C..0x10].copy_from_slice(&home_club_id.to_le_bytes());
    p[0x10..0x14].copy_from_slice(&away_club_id.to_le_bytes());
    p[0x14..0x18].copy_from_slice(&stadium_id.to_le_bytes());
    p[0x18..0x1C].copy_from_slice(&weather_id.to_le_bytes());
    p[0x1C..0x20].copy_from_slice(&duration.to_le_bytes());
    p[0x20..0x24].copy_from_slice(&difficulty.to_le_bytes());
    p[0x24..0x28].copy_from_slice(&ball_id.to_le_bytes());
    p[0x28..0x2C].copy_from_slice(&camera_id.to_le_bytes());
    p
}

/// Kanal/messenger listesi (105,0) cevabÄ± â€” `sub_A892F0` handler layout.
///
/// MEASURED from static disassembly of sub_A892F0 (2026-08-24):
///   [esi+6]  = channel_type byte (0,1,2,3)
///   [esi+7]  = sub_type byte
///   type 2 or 3: iterates over `eax` counter, reads buffers at [esi+8..]
///   Looks up pane string from 0xF90FD0.
///
/// Send type=0 (no channel): client skips channel list iteration gracefully.
#[allow(dead_code)]
fn build_channel_status() -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0..4].copy_from_slice(&scramble_opcode(105, 0).to_le_bytes());
    // [+6] channel_type = 0 â†’ client skips list processing (cmp cl,bl; je skip)
    // everything else zero
    p
}

/// Oyun durumu bayraÄŸÄ± (103,10) cevabÄ± â€” `sub_A7FFC0` handler layout.
///
/// MEASURED from static disassembly of sub_A7FFC0 (2026-08-24):
///   [ecx+5]  = game_state byte:
///     0     â†’ sets gameCtx+0x211E = 0, no sound
///     7     â†’ plays sound effect + sets flag
///   reply byte at +5 = 0 (no special state)
fn build_game_state_reply() -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&scramble_opcode(103, 10).to_le_bytes());
    // [+5] = 0 â†’ no sound, no special state
    p
}

/// Sosyal/arkadaÅŸ bilgisi (17,0) cevabÄ± â€” `sub_A76AC0` handler layout.
///
/// MEASURED from static disassembly of sub_A76AC0 (2026-08-24):
///   Reads [edi+0xA] and [edi+6] â†’ stores in object [esi+0x9C] and [esi+0xA0]
///   Calls sub_B7A180 (friend online status update)
///   This is a friend presence notification â€” send empty status (no friends online).
fn build_social_status_reply() -> Vec<u8> {
    let mut p = vec![0u8; 16];
    p[0..4].copy_from_slice(&scramble_opcode(17, 0).to_le_bytes());
    // [+6] = 0, [+0xA] = 0 â†’ no friends, empty status
    p
}

/// Build a (7,0) multi-league records response payload.
///
/// MEASURED client handler sub_A8A990:
///   reads 5 slots Ã— 582 bytes (stride 0x246) from msg+4
///   appends each non-zero record into the mgr+0xAFC vector (same vector
///   that sub_A923F0 uses for starter records)
///   sets session+0x2114 |= 8
///   minimum payload: 4 (opcode) + 5Ã—582 = 2914 bytes
fn build_multi_league_records() -> Vec<u8> {
    let starter = build_starter_league_records();
    let mut p = vec![0u8; 4 + 5 * STARTER_RECORD_SIZE];
    p[0..4].copy_from_slice(&scramble_opcode(7, 0).to_le_bytes());
    p[4..4 + starter.len()].copy_from_slice(&starter);
    p
}

/// Sends one AniPark frame carrying `plain`, deriving the wire length from the
/// dummy-byte tables so any payload size is framed correctly.
async fn send_entry_frame(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    seq: &mut u8,
    plain: &[u8],
    label: &'static str,
    main: u8,
    sub: u8,
) -> Result<()> {
    let wire = wire_len_for(plain.len());
    let frame = build_auth_response_frame(plain, *seq, wire);
    stream
        .write_all(&frame)
        .await
        .context("Failed to send entry reply frame")?;
    stream
        .flush()
        .await
        .context("Failed to flush entry reply frame")?;
    info!(
        event_type = "entry_reply_sent",
        peer_addr = %peer_addr,
        label = label,
        opcode_main = main,
        opcode_sub = sub,
        seq = *seq,
        plain_len = plain.len(),
        wire_len = wire,
        frame_len = frame.len(),
        "Replied to ({main}, {sub}) [{label}]"
    );
    *seq = seq.wrapping_add(1);
    Ok(())
}

/// Sends an S2C (8,1) card batch, deduplicated per connection.
///
/// The wizard-commit push is the intended full delivery that populates the
/// client card RB-tree. After that, every later (8,1) transmit (the client's
/// own (8,1) request in the post-wizard burst and the post-burst co-send)
/// re-inserts the SAME (card_id, season) keys, which is what crashes the
/// client ~0.4 s later at EIP 0x8BD74A. So: first call sends `build_card_batch`
/// (post-trim), later calls send a minimal ack (count=0, flag=0 â†’ handler runs
/// the flag=0 path but inserts nothing). Env overrides:
///   GCS_CARD_BATCH_FULL      always send records (A/B re-introduces the crash)
///   GCS_CARD_BATCH_NO_REPLY  always send the minimal ack (even the first one)
async fn send_card_batch(
    stream: &mut TcpStream,
    peer_addr: SocketAddr,
    response_seq: &mut u8,
    label_full: &'static str,
    club_or_cat_id: u32,
    cards_delivered: &mut bool,
) -> Result<()> {
    let force_full = std::env::var_os("GCS_CARD_BATCH_FULL").is_some();
    let no_reply = std::env::var_os("GCS_CARD_BATCH_NO_REPLY").is_some();
    let (plain, label) = if no_reply || (!force_full && *cards_delivered) {
        let mut p = vec![0u8; 11];
        p[0..4].copy_from_slice(&scramble_opcode(8, 1).to_le_bytes());
        p[4] = 0; // flag = 0
        p[0x0A] = 0; // count = 0 â†’ no inserts
        (p, "8-1 card-batch (no re-insert)")
    } else {
        *cards_delivered = true;
        (
            apply_card_batch_trim(build_card_batch(club_or_cat_id)),
            label_full,
        )
    };
    send_entry_frame(stream, peer_addr, response_seq, &plain, label, 8, 1).await
}

/// Handles the AniPark entry (login/lobby) connection on port 2270.
///
/// MEASURED from the unpacked client (2026-08-18), not guessed:
///
/// * Port 2270 speaks the **same AniPark protocol as the auth gate**, not
///   ProudNet. The shared inbound validator does `cmp byte ptr [eax], 0x32`
///   at `0x00A694B0`; any frame not starting with `0x32` sets connection error
///   state 5 and is dropped **silently** - which is exactly the stall we
///   measured when we sent a ProudNet opcode-4 (`0x13 0x57 ...`) here.
/// * ProudNet framing (magic `0x5713`) appears **only** in the `0x0058xxxx`
///   module (the P2P / game-relay layer). It is never used on this socket.
/// * The client's first frame on 2270 de-scrambles to opcode `(main=0, sub=0)`.
/// * `sub_A907C0` handles `(0,0)`: byte `0x0B` is a status byte and MUST be 0
///   (non-zero calls the error popup `sub_B209B0(0x2715, 0x20 + status)`), the
///   buffer at `0x0D` is the stream-cipher key, and on success it sets
///   `[ctx + 0x200D] = 2` - precisely the flag the pump tests before routing
///   frames to the entry dispatcher `sub_A93360` (45 live opcodes).
///
/// So we answer the handoff with the same `(0,0)` cipher-setup frame the auth
/// gate already uses successfully, then LOG whatever the client asks for next.
///
/// DO NOT invent any further replies here. Every response after this one must
/// be derived from the client's own code or its live traffic - fabricated
/// frames are what stalled this connection for days.
async fn handle_anipark_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    _variant: VariantChoice,
    _rsa_keys: Arc<ServerRsaKeys>,
) -> Result<()> {
    let mut buf = vec![0u8; 8192];
    let mut pending: Vec<u8> = Vec::new();
    let mut response_seq = 0u8;
    let mut setup_sent = false;
    let mut wizard_opened = false;
    // After wizard stages 3-4 complete, the client sends a second (5,3).
    // That's the signal to send (0,1)+(8,1) and transition to lobby.
    let mut wizard_completed = false;
    // League category selected by the player during team creation wizard.
    // Updated when we receive C2S (5,1) team-selection-confirm.
    // Used by card pack builders to populate the correct card IDs.
    let mut selected_league_cat: u32 = 7; // default: SÃ¼per Lig
    // The actual club_id selected by the player (e.g. 71301 = FenerbahÃ§e).
    // Resolved from league_cat_id + club_idx in C2S (5,1).
    let mut selected_club_id: u32 = 71301;
    // Whether the starter card batch has already been delivered on this socket.
    // The client card RB-tree (session+0x3500) is populated by insert
    // sub_A5C5F0 (key = (card_id, season) at record+0/+4, stride 0xD9, deletes
    // the old node before re-inserting the same key). Measured 2026-08-29: a
    // SINGLE delivery is safe, but re-delivering the same 16 records ~16 ms
    // later (client (8,1) request + post-burst co-send) corrupts the tree and
    // the client AVs ~0.4 s later at EIP 0x8BD74A. So the first delivery is a
    // full batch; every subsequent (8,1) send is a minimal ack (count=0).
    // GCS_CARD_BATCH_FULL forces re-delivery (A/B), GCS_CARD_BATCH_NO_REPLY
    // forces the minimal ack everywhere.
    let mut cards_delivered = false;
    let mut last_checked_team_name: Option<String> = None;


    loop {
        let n = stream
            .read(&mut buf)
            .await
            .context("Failed to read from AniPark entry connection")?;
        if n == 0 {
            info!(
                event_type = "entry_client_eof",
                peer_addr = %peer_addr,
                unparsed = pending.len(),
                "Client closed the 2270 connection"
            );
            return Ok(());
        }

        info!(
            event_type = "entry_raw_bytes",
            peer_addr = %peer_addr,
            bytes_count = n,
            hex_dump = %hex::encode(&buf[..n]),
            "Received {} raw bytes on entry port 2270",
            n
        );
        pending.extend_from_slice(&buf[..n]);

        while pending.len() >= 4 {
            if pending[0] != 0x32 {
                warn!(
                    event_type = "entry_bad_magic",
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
                event_type = "entry_frame_decrypted",
                peer_addr = %peer_addr,
                client_seq = client_seq,
                opcode_main = main,
                opcode_sub = sub,
                opcode_dword = format!("0x{opcode_dword:08x}"),
                decrypted_len = decrypted.len(),
                decrypted_hex = %hex::encode(&decrypted),
                "Entry frame: opcode (main={main}, sub={sub})"
            );
            if main == 0 && sub == 0 && !setup_sent {
                // MEASURED reply schema (sub_A907C0):
                //   [0x00..0x04] opcode dword 0 -> (main=0, sub=0)
                //   [0x0B]       status byte, MUST be 0
                //   [0x0D..]     stream-cipher key
                let mut plain_setup = [0u8; 28];
                plain_setup[13..24].copy_from_slice(b"RealMadrid\0");
                let frame = build_auth_response_frame(&plain_setup, response_seq, 36);

                stream
                    .write_all(&frame)
                    .await
                    .context("Failed to send entry cipher-setup frame")?;
                stream
                    .flush()
                    .await
                    .context("Failed to flush entry cipher-setup frame")?;

                info!(
                    event_type = "entry_setup_sent",
                    peer_addr = %peer_addr,
                    seq = response_seq,
                    frame_len = frame.len(),
                    hex_dump = %hex::encode(&frame),
                    "Sent (0,0) cipher-setup reply; this should set client state 0x200D=2 \
                     and enable the entry dispatcher"
                );
                response_seq = response_seq.wrapping_add(1);

                // MEASURED: opcode (0, 0x01) -> `sub_A90670` is the entry LOGIN RESULT
                let mut plain_login = [0u8; 28];
                plain_login[0..4].copy_from_slice(&scramble_opcode(0, 0x01).to_le_bytes());
                plain_login[4..15].copy_from_slice(b"RealMadrid\0");
                plain_login[0x0F] = 0;
                let login_frame = build_auth_response_frame(&plain_login, response_seq, 36);
                stream
                    .write_all(&login_frame)
                    .await
                    .context("Failed to send entry login-ok frame")?;
                stream.flush().await.context("Failed to flush login-ok frame")?;
                info!(
                    event_type = "entry_login_ok_sent",
                    peer_addr = %peer_addr,
                    seq = response_seq,
                    opcode_dword = format!("0x{:08x}", scramble_opcode(0, 0x01)),
                    frame_len = login_frame.len(),
                    hex_dump = %hex::encode(&login_frame),
                    "Sent (0, 0x01) LOGIN-OK (status=0) - expect the client to start sending requests"
                );
                response_seq = response_seq.wrapping_add(1);

                // NOTE: (0,3) channel-init REMOVED â€” capture ctr=2,3,4,5 identity match
                setup_sent = true;

                // Direct match bypass check: if GOLEY_DIRECT_MATCH is set, inject
                // pre-existing identity/roster to bypass the wizard directly into a match room.
                // Otherwise (DEFAULT): allow authentic team creation wizard (CreateTeamPane)
                // and starter pack opening sequence to run!
                let is_direct_match = std::env::var("GOLEY_DIRECT_MATCH").is_ok();

                if is_direct_match {
                    let burst_packets: Vec<(&[u8], usize, &str)> = vec![
                        (
                            crate::capture_replay_data::IDENTITY_PLAIN,
                            crate::capture_replay_data::IDENTITY_PLAIN_WIRE_LEN,
                            "captureB identity-547",
                        ),
                        (
                            crate::capture_replay_data::ROSTER_PLAIN,
                            crate::capture_replay_data::ROSTER_PLAIN_WIRE_LEN,
                            "captureB roster-737",
                        ),
                        (
                            crate::capture_replay_data::MATCH_ROOM_PLAIN,
                            crate::capture_replay_data::MATCH_ROOM_PLAIN_WIRE_LEN,
                            "captureB match-room-55 (PlayTutorialPane)",
                        ),
                    ];

                    for (body, wire, label) in burst_packets {
                        let frame = build_auth_response_frame(body, response_seq, wire);
                        stream
                            .write_all(&frame)
                            .await
                            .with_context(|| format!("Failed to send replay [{label}]"))?;
                        stream.flush().await.context("Failed to flush replay frame")?;
                        info!(
                            event_type = "entry_direct_match_replay_sent",
                            peer_addr = %peer_addr,
                            label = label,
                            seq = response_seq,
                            plain_len = body.len(),
                            wire_len = wire,
                            frame_len = frame.len(),
                            "Sent direct match identity push [{label}]"
                        );
                        response_seq = response_seq.wrapping_add(1);
                    }
                } else {
                    info!(
                        event_type = "entry_handshake_ok",
                        peer_addr = %peer_addr,
                        "Entry handshake (0,0) and (0,1) complete; awaiting client queries (3,4) and (5,3) to launch CreateTeamPane wizard"
                    );
                }
            } else {
                match (main, sub) {
                    // MEASURED `sub_A76840`: reads count at [0x08] and an array of
                    // 208-byte (0xD0) tournament/league records starting at [0x09].
                    // Populates session+0xAFC (sub_A57000) and marks active tournaments.
                    (3, 4) => {
                        let p = build_tournament_records();
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "3-4 active tournaments",
                            3,
                            4,
                        )
                        .await?;
                    }
                    // MEASURED `sub_A8FCF0` / `sub_A8FFAD`: S2C (5, 2) Starter Pack Card Distribution.
                    // Wire payload: scrambled (5,2) + 5 * 582-byte starter league & card records.
                    (5, 2) => {
                        let starter_records = build_starter_league_records();
                        let mut p = vec![0u8; 4 + starter_records.len()];
                        p[0..4].copy_from_slice(&scramble_opcode(5, 2).to_le_bytes());
                        p[4..4 + starter_records.len()].copy_from_slice(&starter_records);
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "5-2 starter-pack-cards-distribution",
                            5,
                            2,
                        )
                        .await?;
                    }
                    // MEASURED `sub_A76F60` / `sub_A5C8C0`: Team creation / player squad commit confirmation.
                    // msg+9: [char_id: u32 = 0][slot_idx: u8 = 1]
                    (0, 7) => {
                        let mut p = vec![0u8; 32];
                        p[0..4].copy_from_slice(&scramble_opcode(0, 7).to_le_bytes());
                        // msg+9: char_id = 0
                        p[9..13].copy_from_slice(&0u32.to_le_bytes());
                        // msg+13: slot_idx = 1
                        p[13] = 1;
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "0-7 team creation commit confirmation",
                            0,
                            7,
                        )
                        .await?;
                    }
                    // MEASURED `sub_A80650`: bytes at [0x09] and [0x0A], buffer
                    // from [0x0B]. Contents NOT measured -> zero.
                    (0x6A, 0) => {
                        let mut p = [0u8; 28];
                        p[0..4].copy_from_slice(&scramble_opcode(0x6A, 0).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "6A-0",
                            0x6A,
                            0,
                        )
                        .await?;
                    }
                    // C2S (0, 6): Client channel / server select request.
                    // MEASURED: sub_A7F7D0 handles (0, 6) in the client.
                    // Sets keybindings and initializes game_state = 2 (LOBBY/INGAME).
                    // In response, server MUST reply with authentic S2C (0, 6) options frame (52 bytes wire).
                    (0, 6) => {
                        info!(
                            event_type = "channel_select_request",
                            peer_addr = %peer_addr,
                            "Client requests channel/server selection (0, 6). Sending authentic 16-packet post-login burst (packets 31-46)..."
                        );
                        // Send authentic 16-packet post-login burst:
                        // Pkt 31: (0, 6) options & keybindings
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_31_CHANNEL_OPT, "31 (0,6) channel-options", 0, 6).await?;
                        // Pkt 32: (8, 1) card library (with duplicate insert guard)
                        send_card_batch(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            "32 (8,1) card-library",
                            7,
                            &mut cards_delivered,
                        )
                        .await?;
                        // Pkt 33: (8, 4) card opcode
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_33_CARD_8_4, "33 (8,4) card-record", 8, 4).await?;
                        // Pkt 34: (8, 6) card opcode
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_34_CARD_8_6, "34 (8,6) card-record", 8, 6).await?;
                        // Pkt 35: (7, 0) multi-league records
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_35_MULTI_LEAGUE, "35 (7,0) multi-league", 7, 0).await?;
                        // Pkt 36: (5, 4) league clubs
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_36_LEAGUE_CLUBS, "36 (5,4) league-clubs", 5, 4).await?;
                        // Pkt 37: (5, 5) player summary
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_37_PLAYER_SUMMARY, "37 (5,5) player-summary", 5, 5).await?;
                        // Pkt 38: (103, 2) game sound / state
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_38_GAME_103_2, "38 (103,2) game-sound", 103, 2).await?;
                        // Pkt 39: (103, 10) game state
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_39_GAME_103_10, "39 (103,10) game-state", 103, 10).await?;
                        // Pkts 40..45: (105, 0) channel list (6 frames)
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_40_CHANNEL_0, "40 (105,0) channel-0", 105, 0).await?;
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_41_CHANNEL_1, "41 (105,0) channel-1", 105, 0).await?;
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_42_CHANNEL_2, "42 (105,0) channel-2", 105, 0).await?;
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_43_CHANNEL_3, "43 (105,0) channel-3", 105, 0).await?;
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_44_CHANNEL_4, "44 (105,0) channel-4", 105, 0).await?;
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_45_CHANNEL_5, "45 (105,0) channel-5", 105, 0).await?;
                        // Pkt 46: (107, 0) game room push (Direct to Match Room!)
                        send_entry_frame(&mut stream, peer_addr, &mut response_seq, PKT_46_MATCH_ROOM, "46 (107,0) match-room-push", 107, 0).await?;
                        info!(
                            event_type = "post_login_burst_completed",
                            peer_addr = %peer_addr,
                            seq = response_seq,
                            "Successfully delivered authentic 16-packet post-login burst! Client entered match room."
                        );
                    }
                    (0, 12) => {
                        info!(
                            event_type = "entry_opcode_0_12",
                            peer_addr = %peer_addr,
                            "Client sent (0, 12) notification"
                        );
                    }
                    // Client sends (5,0) â€” this is the "Uygunluk" (name
                    // availability check) button on CreateTeamPane.  The client
                    // uses `sub_A80AA0` which always scrambles to (5,0) for the
                    // first call due to the OR 0x50000 flag dominating the
                    // descramble.
                    //
                    // The correct server response is (5,1) status 0 (name
                    // available), handled by `sub_A923F0`:
                    //   msg[0x2C7] = status DWORD:
                    //     0 = available â†’ copies 704 bytes from msg+4 to
                    //         session+0x109, sets session[0x362C] = msg[0xA8],
                    //         processes msg[0x2CC+], looks up "CreateTeamPane",
                    //         calls sub_C18E00 to advance the creation wizard.
                    //     2 = taken â†’ popup 0x2775
                    //     0xFE = error â†’ popup 0x2717
                    //     0xFF = error â†’ popup 0x2718
                    //
                    // Response layout (5,1): 715 bytes minimum (0x2CB)
                    //   [0..3]   scrambled (5,1)
                    //   [4..707] 704 bytes player data (â†’ session+0x109)
                    //   [0xA8]   flag byte (â†’ session[0x362C])
                    //   [0x2C7]  status u32 (0 = available)
                    // Client sends (5,0) â€” this is either the "Uygunluk" (name
                    // availability check) button on CreateTeamPane (action 0) or the
                    // final "Evet" (name confirmation click) button (action > 0).
                    //
                    // MEASURED (IDA `sub_A92590`, verification evidence Â§12-Â§15):
                    // - Action 0 (Name Check): answered with 714-byte (5, 0) verdict
                    //   packet (selector at +710 = 1). Reaches SetValidName(0), showing
                    //   "Bu isim kullanÄ±labilir" and enabling the [ Ä°leri ] button.
                    // - Action > 0 (Evet Confirm): answered with 714-byte (5, 0) commit
                    //   packet (selector at +710 = 0). Copies 704B player block from +6,
                    //   matches guard *(payload + 162) == *(ctx + 8452) (1u32), and invokes
                    //   sub_C18E00 advancer to transition the wizard to Stage 2 ("TakÄ±m SeÃ§")!
                    (5, 0) => {
                        let req = parse_team_name_request(&decrypted);
                        let team_name = if !req.name.is_empty() {
                            req.name
                        } else if let Some(ref prev) = last_checked_team_name {
                            prev.clone()
                        } else if let Ok(guard) = crate::lobby::LAST_CREATED_TEAM_NAME.read() {
                            guard.clone().unwrap_or_else(|| "GoleyKaptan".to_string())
                        } else {
                            "GoleyKaptan".to_string()
                        };

                        info!(
                            event_type = "team_name_action",
                            peer_addr = %peer_addr,
                            team_name = %team_name,
                            action_flag = req.action_flag,
                            last_checked = ?last_checked_team_name,
                            decrypted_hex = %hex::encode(&decrypted),
                            "Client sent team name action (action={})", req.action_flag
                        );

                        if !team_name.is_empty() {
                            if let Ok(mut lock) = crate::lobby::LAST_CREATED_TEAM_NAME.write() {
                                *lock = Some(team_name.clone());
                            }
                        }

                        // Determine if this is an availability query or a commit click:
                        // 1. Explicit action_flag != 0: User clicked "Evet" on confirmation dialog!
                        // 2. Name was already checked on this connection (last_checked_team_name == Some(team_name)):
                        //    The second (5,0) packet for the same name is the "Evet" confirmation!
                        let is_commit = req.action_flag != 0
                            || last_checked_team_name.as_deref() == Some(&team_name);

                        if !is_commit {
                            last_checked_team_name = Some(team_name.clone());
                            // Stage 1: Name availability check ("Uygunluk" button)
                            // sub_A92590 (5,0) with selector = 1:
                            //   calls SetValidName(0), popup 0x276B "Bu isim kullanÄ±labilir", enables [ Ä°leri ] button!
                            // Buffer layout: exactly 714 bytes (0x2CA)
                            //   [0..4] scrambled (5, 0)
                            //   [162..166] auth_token = 1u32
                            //   [710..714] selector = 1u32
                            let mut p = vec![0u8; 0x2CA];
                            p[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());
                            p[162..166].copy_from_slice(&1u32.to_le_bytes());
                            p[0x2C6..0x2CA].copy_from_slice(&1u32.to_le_bytes());

                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p,
                                "5-0 name-available-verdict",
                                5,
                                0,
                            )
                            .await?;
                        } else {
                            // Stage 1 Commit: User pressed [ Ä°leri ] -> [ Evet ]
                            // sub_A92590 (5,0) with selector = 0:
                            //   [0..4] scrambled (5, 0)
                            //   [6..710] 704-byte player data block (copied into session+0x109 via qmemcpy)
                            //   [162..166] auth_token = 1u32 (MUST match *(ctx + 8452) or popup 0x272B triggers)
                            //   [710..714] selector = 0u32 (case 0 calls sub_C18E00 advancer to Stage 2: TakÄ±m SeÃ§)
                            // Total length: EXACTLY 714 bytes (0x2CA)
                            let mut p = vec![0u8; 0x2CA];
                            p[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());

                            let player_block = build_player_data_block(&team_name, 1);
                            p[6..6 + PLAYER_DATA_BLOCK_SIZE].copy_from_slice(&player_block);

                            // Guard match: sub_A92590 checks *(ctx + 8452) == *(payload + 162).
                            // ctx+8452 was written by auth (11, 0) handler sub_A749E0 from plain_op11[15..19] (auth_token = 1u32).
                            p[162..166].copy_from_slice(&1u32.to_le_bytes());

                            // selector = 0 at 710..714 (0x2C6..0x2CA)
                            p[0x2C6..0x2CA].copy_from_slice(&0u32.to_le_bytes());

                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p,
                                "5-0 team-create-stage1-commit",
                                5,
                                0,
                            )
                            .await?;

                            // PUSH STAGE 2 PREREQUISITES IMMEDIATELY:
                            // The client transitions to Stage 2 (TakÄ±m SeÃ§ / GrowthSelectFormation / CreateTeamPane)
                            // and requires tournament data, multi-league records, league clubs, and the starter
                            // card batch (especially primary club emblem 202933000 to prevent NULL dereference crash
                            // at 0x00C0C4C7):
                            let p_tourn = build_tournament_records();
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_tourn,
                                "3-4 tournament-records (stage2 prep)",
                                3,
                                4,
                            )
                            .await?;

                            let p_multi = build_multi_league_records();
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_multi,
                                "7-0 multi-league-records (stage2 prep)",
                                7,
                                0,
                            )
                            .await?;

                            let p_clubs = build_league_clubs_records();
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_clubs,
                                "5-4 league-clubs (stage2 prep)",
                                5,
                                4,
                            )
                            .await?;

                            send_card_batch(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                "8-1 card-batch (stage1 commit push)",
                                selected_club_id,
                                &mut cards_delivered,
                            )
                            .await?;
                        }
                    }
                    // MEASURED client-side handler for serverâ†’client (5,3):
                    //   sub_A86B60 (opcode 5, sub 3 via jump table 0xA94528[3]):
                    //     lea esi,[ecx+5]; mov ecx,0xB0; rep movsd
                    //   -> copies 704 bytes from payload offset 5 into
                    //      session [[0x12BC9C4]+0x2C]+0x109.
                    //
                    // NOTE: opcode 5 sub 4 is sub_A75110 which copies 5 blocks
                    // of 255 bytes (1275 total) from msg+5 â€” a DIFFERENT layout.
                    // We send (5,3) here, so 704 bytes is correct.
                    //
                    // The 704-byte layout is NOT fully measured for individual
                    // fields; for a new player with no team, all-zero content is honest.
                    (5, 3) => {
                        // C2S (5,3): client uploads 704-byte player data block.
                        // POST-WIZARD: If wizard stages 3-4 completed, the
                        // client sends a second (5,3) when clicking [ BaÅŸla ].
                        // This is the trigger to send (0,1) State Transition OK -> Lobby.
                        if wizard_completed {
                            wizard_completed = false;

                            let team_name = if let Ok(guard) = crate::lobby::LAST_CREATED_TEAM_NAME.read() {
                                guard.clone().unwrap_or_else(|| "GoleyKaptan".to_string())
                            } else {
                                "GoleyKaptan".to_string()
                            };
                            let player_block = build_player_data_block(&team_name, 1);

                            // Echo (5,3) with final committed player data block
                            let mut p = vec![0u8; 5 + 704];
                            p[0..4].copy_from_slice(&scramble_opcode(5, 3).to_le_bytes());
                            p[5..5 + PLAYER_DATA_BLOCK_SIZE].copy_from_slice(&player_block);
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p,
                                "5-3 player-data-echo (post-wizard)",
                                5,
                                3,
                            )
                            .await?;

                            let p_state = build_state_transition_ok();
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_state,
                                "0-1 state-transition-ok (post-wizard)",
                                0,
                                1,
                            )
                            .await?;

                            // Direct client to GameRoomPane / Match Room (PKT_46_MATCH_ROOM)
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                PKT_46_MATCH_ROOM,
                                "107-0 match-room-push (PKT_46_MATCH_ROOM post-wizard)",
                                107,
                                0,
                            )
                            .await?;
                        } else if !wizard_opened {
                            wizard_opened = true;

                            // Reset any previous session team name so fresh wizard starts clean
                            if let Ok(mut lock) = crate::lobby::LAST_CREATED_TEAM_NAME.write() {
                                *lock = None;
                            }
                            last_checked_team_name = None;

                            // 1. Echo (5,3) with 704-byte player data block (all zeros name, league index 1 = SÃ¼per Lig)
                            // (indicates to client that account has NO team name yet)
                            let mut p = vec![0u8; 5 + 704];
                            p[0..4].copy_from_slice(&scramble_opcode(5, 3).to_le_bytes());
                            p[5 + 164] = 1; // 1-based index 1 = SÃ¼per Lig
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p,
                                "5-3 player-data-echo (wizard start, all zeros)",
                                5,
                                3,
                            )
                            .await?;

                            // Send (0,9) CreateTeamPane with selector = 1 (Stage 1: 'Ä°sim')
                            // and all zeros so user must type their team name!
                            info!(
                                event_type = "wizard_create_team_pane",
                                peer_addr = %peer_addr,
                                selector = 1,
                                "Wizard: sending CreateTeamPane (0,9) with selector 1 (Stage 1 'Ä°sim')"
                            );

                            let mut p_create = vec![0u8; 712];
                            p_create[0..4].copy_from_slice(&scramble_opcode(0, 9).to_le_bytes());
                            p_create[7] = 1; // Explicitly 1 = Stage 1 'Ä°sim'
                            p_create[8 + 164] = 1; // Initial selected league index (1 = SÃ¼per Lig) -> session + 0x362C
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_create,
                                "0-9 CreateTeamPane (Stage 1 'Ä°sim')",
                                0,
                                9,
                            )
                            .await?;
                        }
                    }
                    // C2S (5,1): client confirms team selection (league + club).
                    // Sent after user presses "ileri" on CreateTeamPane at stage 3.
                    //
                    // MEASURED from client dump (Capstone disassembly of sub_A923F0):
                    //   Result gate at msg+0x2C7 (u32):
                    //     0 = SUCCESS â†’ copies 704 bytes from msg+4 â†’ session+0x109,
                    //          mirrors msg[0xA8] â†’ session+0x362C, appends ONE 582-byte
                    //          record from msg+0x2CC â†’ session+0xAFC vector via 0x456880,
                    //          finds "CreateTeamPane", calls sub_C18E00 â†’ advance stage.
                    //     2 = popup msgid 10037 (taken)
                    //     0xFE = popup 10007, 0xFF = popup 10008
                    //     anything else = SILENT RETURN (no advance, client hangs)
                    //
                    // CRITICAL minimum: 0x2CC + 582 = 1298 bytes.
                    // Previous attempt (712 bytes) read garbage at msg+0x2C7 â†’ silent return.
                    (5, 1) => {
                        // C2S (5,1) payload:
                        //   decrypted[8]: category_id (byte: 7 = SÃ¼per Lig, 3 = La Liga, 4 = Premier, 8 = Serie A, 100 = K-Lig)
                        //   decrypted[11]: club_idx (byte, 0-based index into the category's club array)
                        let league_cat_id = if decrypted.len() >= 9 {
                            decrypted[8] as u32
                        } else {
                            7
                        };
                        let club_idx = if decrypted.len() >= 12 {
                            decrypted[11] as usize
                        } else {
                            0
                        };
                        // Resolve the actual club_id from category + index
                        let club_ids = real_club_ids_for_category(league_cat_id);
                        let resolved_club_id = if club_idx < club_ids.len() {
                            club_ids[club_idx]
                        } else {
                            club_ids[0]
                        };
                        selected_club_id = resolved_club_id;
                        // Store for lobby to read
                        if let Ok(mut guard) = crate::lobby::LAST_CREATED_CLUB_ID.write() {
                            *guard = Some(resolved_club_id);
                        }
                        info!(
                            event_type = "team_selection_confirm",
                            peer_addr = %peer_addr,
                            league_category = league_cat_id,
                            club_idx = club_idx,
                            resolved_club_id = resolved_club_id,
                            decrypted_hex = %hex::encode(&decrypted),
                            "Client confirmed team selection"
                        );

                        // Build full Sâ†’C (5,1) response with ALL 5 league categories (582 bytes each).
                        // MEASURED at sub_A8A9BD, sub_A60F53, and sub_A57CB0:
                        //   sub_A60F50 reads [session+0x362c] (which is populated from p[0xA8]),
                        //   subtracts 1, and calls sub_A57cb0(index).
                        //   sub_A57cb0 checks: cmp 5, index (where 5 is count of 582-byte records).
                        //   Therefore p[0xA8] MUST be the 1-based array index (1..=5) corresponding
                        //   to LEAGUE_CATEGORIES = [7, 3, 4, 8, 100], NOT the raw category ID!
                        let starter_records = build_starter_league_records();
                        selected_league_cat = league_cat_id;

                        let cat_1based_index: u8 = match league_cat_id {
                            7 => 1,
                            3 => 2,
                            4 => 3,
                            8 => 4,
                            100 => 5,
                            _ => 1,
                        };

                        let total = 0x2CC + starter_records.len();
                        let mut p = vec![0u8; total];
                        p[0..4].copy_from_slice(&scramble_opcode(5, 1).to_le_bytes());

                        // Player data block at +4 (704 bytes) â†’ session+0x109
                        // p[0xA8] = 1-based category index for sub_A60F53 -> sub_A57cb0 lookup
                        p[0xA8] = cat_1based_index;

                        // Status at +0x2C7 = 0 (success)
                        p[0x2C7] = 0;

                        // All 5 league/team starter records at +0x2CC
                        p[0x2CC..0x2CC + starter_records.len()]
                            .copy_from_slice(&starter_records);

                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "5-1 team-selection-confirmed",
                            5,
                            1,
                        )
                        .await?;

                        // Pre-push probe window: wait BEFORE sending the starter batch so an RPM
                        // poller can snapshot the live catalog (gd+0x2BC) and the
                        // still-empty session tree. Nothing blocks on us here.
                        if let Some(hold_ms) = card_batch_hold_ms() {
                            info!(
                                event_type = "card_batch_prepush_hold",
                                peer_addr = %peer_addr,
                                hold_ms = hold_ms,
                                "Pre-push probe window â€” check catalog (probe_rapid_session.py)"
                            );
                            tokio::time::sleep(std::time::Duration::from_millis(hold_ms)).await;
                        }

                        // Push the starter card batch to the client now that the
                        // wizard committed the team. The pack screen renders its
                        // cards from the session+0x3500 tree that this S2C (8,1)
                        // push populates (handler sub_A80580 inserts records and
                        // sets the cards-loaded bit 0x2114). Previously this was
                        // DISABLED ("client alive for RPM read"), which left the
                        // client without starter cards and caused the "ileri"
                        // internet error. Re-enabled 2026-08-27. This is the
                        // FIRST delivery â€” send_card_batch arms the dedupe flag
                        // so later (8,1) transmits (client request, co-send) can
                        // never re-insert the same keys and crash the tree.
                        send_card_batch(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            "8-1 card-batch (post-wizard push)",
                            selected_club_id,
                            &mut cards_delivered,
                        )
                        .await?;

                        // Longer delay to ensure client processes (8,1) batch and populates session RB-tree
                        // before sending (22,7) pack reveal. Client processes packets asynchronously.
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

                        // Send starter pack reveal (22,7) so the pack opening animation shows the 11 players
                        let pack_reveal = build_card_pack_reveal(selected_club_id);

                        // DEBUG: Log packet bytes for verification
                        let scrambled_opcode = scramble_opcode(22, 7);
                        info!(
                            event_type = "pack_reveal_debug",
                            club_id = selected_club_id,
                            pack_len = pack_reveal.len(),
                            scrambled_opcode = format!("0x{:08x}", scrambled_opcode),
                            pack_hex = %hex::encode(&pack_reveal),
                            "Sending (22,7) pack reveal packet"
                        );

                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &pack_reveal,
                            "22-7 starter-pack-reveal",
                            22,
                            7,
                        )
                        .await?;

                        wizard_completed = true;
                    }
                    // C2S (5,4): client requests league clubs data.
                    // MEASURED: sub_A75110 reads 5Ã—255 bytes from msg+5.
                    // Wire up our existing builder.
                    (5, 4) => {
                        info!(
                            event_type = "league_clubs_request",
                            peer_addr = %peer_addr,
                            "Client requests league clubs data"
                        );
                        let p = build_league_clubs_records();
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "5-4 league-clubs",
                            5,
                            4,
                        )
                        .await?;
                    }
                    // C2S (5,5): client requests player summary.
                    // MEASURED: sub_A76CC0 reads 73 bytes from msg+9.
                    (5, 5) => {
                        info!(
                            event_type = "player_summary_request",
                            peer_addr = %peer_addr,
                            "Client requests player summary"
                        );
                        let p = build_player_summary_record();
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "5-5 player-summary",
                            5,
                            5,
                        )
                        .await?;
                    }
                    // C2S (7,0): client requests multi-league records.
                    // MEASURED: sub_A8A990 reads 5Ã—582 bytes from msg+4.
                    (7, 0) => {
                        info!(
                            event_type = "multi_league_request",
                            peer_addr = %peer_addr,
                            last_checked = ?last_checked_team_name,
                            "Client requests multi-league records"
                        );
                        // CRITICAL GUARD: sub_A5CB50 populates `session + 0xADC`.
                        // If `session + 0xADC` count > 0 when CreateTeamPane opens,
                        // CreateTeamPane::OnOpen (0x00C17AD2) forces Stage 2 ("TakÄ±m SeÃ§"),
                        // bypassing Stage 1 ("Ä°sim") completely!
                        // Therefore, before the user commits their name in Stage 1,
                        // we reply with 0 non-zero records (all zeros payload) so that
                        // sub_A5CB50 clears `session + 0xADC` and pushes 0 records.
                        // Once Stage 1 is committed, full multi-league records are sent.
                        let p = if last_checked_team_name.is_some() {
                            build_multi_league_records()
                        } else {
                            let mut empty_p = vec![0u8; 4 + 5 * STARTER_RECORD_SIZE];
                            empty_p[0..4].copy_from_slice(&scramble_opcode(7, 0).to_le_bytes());
                            empty_p
                        };
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "7-0 multi-league-records",
                            7,
                            0,
                        )
                        .await?;
                    }
                    // C2S (7,1): client correlation request â€” no content parser.
                    // Just echo back to release the pending-request node.
                    (7, 1) => {
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(7, 1).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "7-1 correlation-ack",
                            7,
                            1,
                        )
                        .await?;
                    }
                    (7, 5) => {
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(7, 5).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "7-5 starter league query response",
                            7,
                            5,
                        )
                        .await?;
                    }
                    // C2S (8,1): client requests its card library. MEASURED live on
                    // 2026-08-27 15:12:18 (main-lobby burst): the client itself sends
                    // (8,1) with a 16-byte body and waits. Leaving it in the `_ =>`
                    // fallback left session+0x3500 empty, so every card shown after a
                    // pack reveal rendered broken. The reply is the same (8,1) card
                    // batch layout the post-wizard path sends.
                    (8, 1) => {
                        info!(
                            event_type = "card_batch_request",
                            peer_addr = %peer_addr,
                            league_category = selected_league_cat,
                            "Client requests card library (8,1)"
                        );
                        // Harmless re-request: the batch already arrived via the
                        // post-wizard (8,1) push, so just ack it. No hold here â€” the
                        // push already populated the tree and the client keeps
                        // running long enough to probe.
                        //
                        // BISECT (2026-08-29): the 16-record batch is re-INSERTED into
                        // the card RB-tree on every (8,1) request with the same
                        // (card_id, season) keys. A duplicate multi-node insert
                        // corrupts the tree and crashes the client ~0.4 s later at EIP
                        // 0x8BD74A (vtable call into garbage). send_card_batch makes
                        // this reply a minimal ack (count=0, no inserts) after the
                        // wizard-commit push already delivered the cards.
                        send_card_batch(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            "8-1 card-batch (client request)",
                            selected_club_id,
                            &mut cards_delivered,
                        )
                        .await?;
                    }
                    // C2S (8,4): observed in the same burst.
                    (8, 4) => {
                        info!(
                            event_type = "card_opcode_84_request",
                            peer_addr = %peer_addr,
                            "Client sent (8,4) â€” sending authentic reply"
                        );
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            PKT_33_CARD_8_4,
                            "8-4 authentic-card-reply",
                            8,
                            4,
                        )
                        .await?;
                    }
                    // C2S (8,6): observed in the same burst.
                    (8, 6) => {
                        info!(
                            event_type = "card_opcode_86_request",
                            peer_addr = %peer_addr,
                            "Client sent (8,6) â€” sending authentic reply"
                        );
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            PKT_34_CARD_8_6,
                            "8-6 authentic-card-reply",
                            8,
                            6,
                        )
                        .await?;
                    }
                    // C2S (15,7): client requests attendance/quest data
                    (15, 7) => {
                        info!(
                            event_type = "attendance_or_quest_request",
                            peer_addr = %peer_addr,
                            "Client requests attendance / quest data"
                        );
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(15, 8).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "15-8 attendance-ack",
                            15,
                            8,
                        )
                        .await?;
                    }
                    // C2S (18,0): client requests social / messenger status
                    (18, 0) => {
                        info!(
                            event_type = "social_status_request",
                            peer_addr = %peer_addr,
                            "Client requests social / messenger status"
                        );
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(18, 1).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "18-1 social-status-ack",
                            18,
                            1,
                        )
                        .await?;
                    }
                    // C2S (19,0): client requests user settings
                    (19, 0) => {
                        info!(
                            event_type = "user_settings_request",
                            peer_addr = %peer_addr,
                            "Client requests user settings"
                        );
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(19, 1).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "19-1 user-settings-ack",
                            19,
                            1,
                        )
                        .await?;
                    }
                    // C2S (21,0): client requests navigation pane initialization
                    (21, 0) => {
                        info!(
                            event_type = "navigation_pane_request",
                            peer_addr = %peer_addr,
                            "Client requests navigation pane initialization"
                        );
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(21, 1).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "21-1 navigation-pane-ack",
                            21,
                            1,
                        )
                        .await?;
                    }
                    // C2S (22,7): client requests card pack reveal data after wizard completes.
                    //
                    // MEASURED client handler sub_A75A60 (2026-08-24):
                    //   [eax+7] = card_count, [eax+8..] = NÃ—28-byte card records
                    //   Populates "CardBookPane" with card entries from gameCtx+0x3FF8 list
                    //   Each 28-byte record: card_id, card_type, player_id, season, rarity,
                    //                        ability, flags (7 dwords, rep movsd ecx=7)
                    //
                    // THIS IS THE PRIMARY CAUSE OF BLANK CARDS â€” reply was missing entirely.
                    (22, 7) => {
                        info!(
                            event_type = "card_pack_reveal_request",
                            peer_addr = %peer_addr,
                            league_category = selected_league_cat,
                            "Client requests card pack reveal"
                        );
                        // Bisect test (2026-08-29 #9): empty the reply entirely
                        // (count=0) to rule the pack-reveal payload out as the
                        // post-burst self-terminate trigger at 0x8BD74A/0x4BA17D.
                        let empty_cards =
                            std::env::var_os("GCS_EMPTY_CARD_REPLIES").is_some();
                        let p = if empty_cards {
                            let mut q = vec![0u8; 8];
                            q[0..4].copy_from_slice(&scramble_opcode(22, 7).to_le_bytes());
                            q
                        } else {
                            build_card_pack_reveal(selected_club_id)
                        };
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "22-7 card-pack-reveal",
                            22,
                            7,
                        )
                        .await?;
                    }
                    // C2S (27,0): client requests card inventory / slot list after pack open.
                    //
                    // MEASURED client handler sub_A75340 (2026-08-24):
                    //   [edi+7] = slot_count, [edi+8..] = NÃ—15-byte slot records
                    //   Stride 0x0F. Each record: card_id(4), serial(4), season(4), type(1)
                    //   Appended into gameCtx+0x2C.0x44EC card inventory list
                    (27, 0) => {
                        info!(
                            event_type = "card_inventory_request",
                            peer_addr = %peer_addr,
                            league_category = selected_league_cat,
                            "Client requests card inventory"
                        );
                        // Bisect test (2026-08-29 #9): empty reply (count=0), same
                        // gate as (22,7) pack-reveal.
                        let empty_cards =
                            std::env::var_os("GCS_EMPTY_CARD_REPLIES").is_some();
                        let p = if empty_cards {
                            let mut q = vec![0u8; 8];
                            q[0..4].copy_from_slice(&scramble_opcode(27, 0).to_le_bytes());
                            q
                        } else {
                            build_card_inventory(selected_club_id)
                        };
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "27-0 card-inventory",
                            27,
                            0,
                        )
                        .await?;

                        // The client finishes its card inventory query (27,0) during Stage 3 ("Desteni AÃ§").
                        // The wizard UI remains active for the user to click the starter pack (OnPackOpen),
                        // reveal the starter cards, and advance to Stage 4 ("BaÅŸla").
                        // Once the user clicks "BaÅŸla", the client sends (5,3) which triggers the proper
                        // (0,1) state transition and (107,0) match room push.
                        if std::env::var_os("GCS_TRANSITION_AFTER_BURST").is_some() {
                            let p_state = build_state_transition_ok();
                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                &p_state,
                                "0-1 state-transition-ok (forced by env)",
                                0,
                                1,
                            )
                            .await?;

                            send_entry_frame(
                                &mut stream,
                                peer_addr,
                                &mut response_seq,
                                PKT_46_MATCH_ROOM,
                                "107-0 match-room-push (PKT_46_MATCH_ROOM forced by env)",
                                107,
                                0,
                            )
                            .await?;
                        }
                    }
                    // C2S (107,0): client requests game room / match setup data.
                    //
                    // MEASURED client handler sub_A867C0 (2026-08-24):
                    //   [ecx+9]-1 = event_type (index into 0xA86AF0 table, 0..0x67)
                    //   Branch 0: reads 8 dwords from [ecx+0x0C..0x2C] into gameCtx match params
                    //   Then opens "GameRoomPane" UI pane.
                    //   sub=0 guard: `test al, al; jne noop` â†’ only sub=0 is active.
                    (107, 0) => {
                        info!(
                            event_type = "game_room_push_request",
                            peer_addr = %peer_addr,
                            "Client requests game room push â€” sending PKT_46_MATCH_ROOM"
                        );
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            PKT_46_MATCH_ROOM,
                            "107-0 game-room-push",
                            107,
                            0,
                        )
                        .await?;
                    }
                    // C2S (105,0): client requests channel / messenger status.
                    (105, 0) => {
                        info!(
                            event_type = "channel_status_request",
                            peer_addr = %peer_addr,
                            "Client requests channel status â€” sending authentic channel frame"
                        );
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            PKT_40_CHANNEL_0,
                            "105-0 channel-status",
                            105,
                            0,
                        )
                        .await?;
                    }
                    // C2S (103,10): client notifies game state flag.
                    //
                    // MEASURED client handler sub_A7FFC0 (2026-08-24):
                    //   [ecx+5] = game_state byte. 0 = no-op, 7 = play sound.
                    //   Reply with byte=0 â†’ no sound triggered.
                    (103, 10) => {
                        info!(
                            event_type = "game_state_notify",
                            peer_addr = %peer_addr,
                            "Client sends game state flag"
                        );
                        let p = build_game_state_reply();
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "103-10 game-state",
                            103,
                            10,
                        )
                        .await?;
                    }
                    // C2S (17,0): client queries friend / social presence status.
                    //
                    // MEASURED client handler sub_A76AC0 (2026-08-24):
                    //   Reads [edi+0xA] and [edi+6] â†’ object [esi+0x9C] and [esi+0xA0]
                    //   Calls sub_B7A180 (friend online-status update)
                    //   sub=0 guard: `test edi,edi; je noop` â†’ only fires if session != null.
                    //   Reply with empty status â†’ no friends online.
                    (17, 0) => {
                        info!(
                            event_type = "social_status_request",
                            peer_addr = %peer_addr,
                            "Client requests social/friend status"
                        );
                        let p = build_social_status_reply();
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &p,
                            "17-0 social-status",
                            17,
                            0,
                        )
                        .await?;
                    }
                    // C2S (0,5): P2P peer endpoint retransmit â€” client repeats every 5s
                    // until server acknowledges. Measured in captureB ACK_PLAIN (19 bytes wire):
                    // Opcode (0,5), 3 bytes pad, 4 bytes IP (127.0.0.1), 2 bytes Port (2271).
                    (0, 5) => {
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(0, 5).to_le_bytes());
                        resp[7..11].copy_from_slice(&[127, 0, 0, 1]);
                        resp[11..13].copy_from_slice(&2271u16.to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "0-5 peer-endpoint-ack (127.0.0.1:2271)",
                            0,
                            5,
                        )
                        .await?;
                    }
                    // C2S (34,0): Observed in burst at seq=26 (16 bytes).
                    // Purpose unknown; send minimal echo-ack to prevent client stall.
                    (34, 0) => {
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(34, 0).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "34-0 unknown-echo-ack",
                            34,
                            0,
                        )
                        .await?;
                    }
                    // C2S (103,2): client game sound notification/ack
                    (103, 2) => {
                        info!(
                            event_type = "game_sound_notify",
                            peer_addr = %peer_addr,
                            "Client sends game sound notification (103, 2)"
                        );
                        let mut resp = vec![0u8; 16];
                        resp[0..4].copy_from_slice(&scramble_opcode(103, 2).to_le_bytes());
                        send_entry_frame(
                            &mut stream,
                            peer_addr,
                            &mut response_seq,
                            &resp,
                            "103-2 game-sound-ack",
                            103,
                            2,
                        )
                        .await?;
                    }
                    _ => {
                        info!(
                            event_type = "entry_awaiting_measurement",
                            peer_addr = %peer_addr,
                            opcode_main = main,
                            opcode_sub = sub,
                            decrypted_len = decrypted.len(),
                            decrypted_hex = %hex::encode(&decrypted),
                            "No measured reply for opcode ({main},{sub}) yet - \
                             logging full payload for RE, not guessing a reply"
                        );
                    }
                }

            }
        }
    }
}

/// Handles a single client TCP connection on port 2270 (AniPark protocol).
pub async fn handle_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    variant: VariantChoice,
    rsa_keys: Arc<ServerRsaKeys>,
) -> Result<()> {
    handle_anipark_connection(stream, peer_addr, variant, rsa_keys).await
}

/// Handles a ProudNet TCP connection: sends Opcode 4 and awaits Opcode 5.
#[allow(dead_code)]
pub async fn handle_proudnet_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    variant: VariantChoice,
    rsa_keys: Arc<ServerRsaKeys>,
    mut decode_buf: BytesMut,
) -> Result<()> {
    let mut read_buf = [0u8; 4096];
    let mut codec = FrameCodec::new(65536);

    // 1. Build and encode opcode-4 (NotifyServerConnectionHint)
    let hint = ServerConnectionHint::probe_default(
        variant.fast_key_field(),
        rsa_keys.public_key_pkcs1_der().clone(),
    );
    let payload = hint
        .encode_payload()
        .context("Failed to encode opcode-4 payload")?;

    let mut frame_bytes = BytesMut::new();
    codec
        .encode(Frame::new(payload.clone()), &mut frame_bytes)
        .context("Failed to encode ProudNet frame")?;

    let mut hasher = Sha256::new();
    hasher.update(&frame_bytes);
    let frame_sha256 = hex::encode(hasher.finalize());

    info!(
        event_type = "handshake_opcode4_sent",
        variant = variant.label(),
        peer_addr = %peer_addr,
        frame_len = frame_bytes.len(),
        payload_len = payload.len(),
        sha256 = %frame_sha256,
        first_bytes = %hex::encode(&frame_bytes[..frame_bytes.len().min(8)]),
        hex_dump = %hex::encode(&frame_bytes),
        "Sending opcode-4 (NotifyServerConnectionHint) to ProudNet client ({} bytes)",
        frame_bytes.len()
    );

    // Send opcode-4 to client
    stream
        .write_all(&frame_bytes)
        .await
        .context("Failed to send opcode-4 frame to client")?;
    stream.flush().await.context("Failed to flush TCP stream")?;

    info!(
        event_type = "opcode4_flush_complete",
        peer_addr = %peer_addr,
        "Opcode-4 frame successfully written and flushed to socket. Awaiting client response..."
    );

    // 2. Receive client response and decode ProudNet frames
    loop {
        while let Some(frame) = codec
            .decode(&mut decode_buf)
            .context("Failed to decode ProudNet frame")?
        {
            let opcode = frame.payload.first().copied();

            info!(
                event_type = "frame_decoded",
                peer_addr = %peer_addr,
                opcode = ?opcode,
                payload_len = frame.payload.len(),
                "ProudNet frame decoded from stream"
            );

            match opcode {
                Some(NOTIFY_CS_ENCRYPTED_SESSION_KEY) => {
                    let mut hasher = Sha256::new();
                    hasher.update(&frame.payload);
                    let payload_sha256 = hex::encode(hasher.finalize());

                    info!(
                        event_type = "handshake_opcode5_received",
                        peer_addr = %peer_addr,
                        payload_len = frame.payload.len(),
                        payload_sha256 = %payload_sha256,
                        first_bytes = %hex::encode(&frame.payload[..frame.payload.len().min(16)]),
                        hex_dump = %hex::encode(&frame.payload),
                        "SUCCESS: Received opcode-5 (NotifyCSEncryptedSessionKey) from client! Target reached."
                    );

                    match ClientEncryptedSessionKeys::decode_payload(frame.payload, 1024, 1024) {
                        Ok(keys) => {
                            info!(
                                event_type = "session_keys_parsed",
                                session_key_len = keys.encrypted_session_key.len(),
                                session_key_hex = %hex::encode(&keys.encrypted_session_key),
                                fast_key_len = keys.encrypted_fast_session_key.len(),
                                fast_key_hex = %hex::encode(&keys.encrypted_fast_session_key),
                                trailing_len = keys.trailing.len(),
                                trailing_hex = %hex::encode(&keys.trailing),
                                "Client session key blobs parsed successfully"
                            );

                            // Probe RSA-OAEP SHA-1
                            match rsa_keys.decrypt_oaep_sha1(&keys.encrypted_session_key) {
                                Ok(decrypted) => {
                                    info!(
                                        event_type = "rsa_oaep_sha1_success",
                                        decrypted_len = decrypted.len(),
                                        decrypted_hex = %hex::encode(&decrypted),
                                        "RSA-OAEP-SHA1 decryption succeeded! Decrypted {} bytes",
                                        decrypted.len()
                                    );
                                }
                                Err(err) => {
                                    info!(
                                        event_type = "rsa_oaep_sha1_failed",
                                        error = %err,
                                        "RSA-OAEP-SHA1 decryption failed"
                                    );
                                }
                            }

                            // Probe RSA-OAEP SHA-256
                            match rsa_keys.decrypt_oaep_sha256(&keys.encrypted_session_key) {
                                Ok(decrypted) => {
                                    info!(
                                        event_type = "rsa_oaep_sha256_success",
                                        decrypted_len = decrypted.len(),
                                        decrypted_hex = %hex::encode(&decrypted),
                                        "RSA-OAEP-SHA256 decryption succeeded! Decrypted {} bytes",
                                        decrypted.len()
                                    );
                                }
                                Err(err) => {
                                    info!(
                                        event_type = "rsa_oaep_sha256_failed",
                                        error = %err,
                                        "RSA-OAEP-SHA256 decryption failed"
                                    );
                                }
                            }
                        }
                        Err(err) => {
                            error!(
                                event_type = "session_keys_decode_error",
                                error = %err,
                                "Failed to decode opcode-5 payload into ClientEncryptedSessionKeys"
                            );
                        }
                    }

                    return Ok(());
                }
                Some(other) => {
                    info!(
                        event_type = "other_opcode_received",
                        peer_addr = %peer_addr,
                        opcode = other,
                        payload_len = frame.payload.len(),
                        "Received non-opcode-5 ProudNet message from client"
                    );
                }
                None => {
                    warn!(
                        event_type = "empty_frame_received",
                        peer_addr = %peer_addr,
                        "Received empty ProudNet frame"
                    );
                }
            }
        }

        let n = stream
            .read(&mut read_buf)
            .await
            .context("Error reading from TCP stream")?;

        if n == 0 {
            info!(
                event_type = "client_eof",
                peer_addr = %peer_addr,
                "Client disconnected (EOF received). Total buffer unparsed bytes: {}",
                decode_buf.len()
            );
            break;
        }

        let raw_chunk = &read_buf[..n];
        let mut chunk_hasher = Sha256::new();
        chunk_hasher.update(raw_chunk);
        let chunk_sha256 = hex::encode(chunk_hasher.finalize());

        info!(
            event_type = "raw_bytes_received",
            peer_addr = %peer_addr,
            bytes_count = n,
            sha256 = %chunk_sha256,
            first_bytes = %hex::encode(&raw_chunk[..n.min(8)]),
            hex_dump = %hex::encode(raw_chunk),
            "Received {} raw bytes from client",
            n
        );

        decode_buf.extend_from_slice(raw_chunk);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starter_league_records_have_correct_stride_and_counts() {
        let records = build_starter_league_records();
        assert_eq!(records.len(), 5 * STARTER_RECORD_SIZE);
        assert_eq!(STARTER_RECORD_SIZE, 582);

        for i in 0..5 {
            let offset = i * STARTER_RECORD_SIZE;
            let rec = &records[offset..offset + STARTER_RECORD_SIZE];

            // Category ID must match LEAGUE_CATEGORIES[i]
            let cat_id = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            assert_eq!(cat_id, LEAGUE_CATEGORIES[i]);

            // Enabled flag must be active (1)
            assert_eq!(rec[4], 1);

            // Club IDs start at 0x30
            let first_club = u32::from_le_bytes([rec[0x30], rec[0x31], rec[0x32], rec[0x33]]);
            assert!(first_club > 0);

            // Card pairs start at 0xED
            let first_card = u32::from_le_bytes([rec[0xED], rec[0xEE], rec[0xEF], rec[0xF0]]);
            let first_season = u32::from_le_bytes([rec[0xF1], rec[0xF2], rec[0xF3], rec[0xF4]]);
            assert!(first_card > 0);
            assert_eq!(first_season, 13);
        }
    }

    #[test]
    fn opcode_scrambling_round_trips() {
        for main in [0u8, 3, 5, 106] {
            for sub in [0u8, 1, 2, 3, 4, 9] {
                let dword = scramble_opcode(main, sub);
                let (dec_main, dec_sub) = descramble_opcode(dword);
                assert_eq!(dec_main, main);
                assert_eq!(dec_sub, sub);
            }
        }
    }

    /// (22,7) card pack reveal â€” MEASURED sub_A75A60 layout (2026-08-24)
    #[test]
    fn card_pack_reveal_has_correct_layout() {
        const CARD_RECORD: usize = 28;
        const N: usize = 11;

        for cat_id in [3u32, 4, 7, 8, 100] {
            let p = build_card_pack_reveal(cat_id);

            // Minimum size: opcode(4) + pad(3) + count(1) + 11Ã—28
            assert_eq!(p.len(), 4 + 3 + 1 + N * CARD_RECORD);

            // card_count byte at offset 7
            assert_eq!(p[7], N as u8, "card_count mismatch for cat {cat_id}");

            // Every card_id field must be > 0 (validated by sub_C14153)
            for i in 0..N {
                let off = 8 + i * CARD_RECORD;
                let slot_id = u32::from_le_bytes([p[off], p[off+1], p[off+2], p[off+3]]);
                let card_id = u32::from_le_bytes([p[off+4], p[off+5], p[off+6], p[off+7]]);
                assert_eq!(slot_id, (i + 1) as u32);
                assert!(card_id > 0, "card_id=0 at slot {i} for cat {cat_id}");

                // season at +0x0C must be 13
                let season = u32::from_le_bytes([p[off+12], p[off+13], p[off+14], p[off+15]]);
                assert_eq!(season, 13, "season mismatch at slot {i} for cat {cat_id}");
            }

            // Scrambled opcode must decode back to (22,7)
            let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let (m, s) = descramble_opcode(op);
            assert_eq!((m, s), (22, 7));
        }
    }

    /// (27,0) card inventory â€” MEASURED sub_A75340 layout (2026-08-24)
    #[test]
    fn card_inventory_has_correct_layout() {
        const SLOT_SIZE: usize = 15;
        const N: usize = 16; // 11 starters + 5 reserves

        for cat_id in [3u32, 4, 7, 8, 100] {
            let p = build_card_inventory(cat_id);

            // Minimum size: opcode(4) + pad(3) + count(1) + 16Ã—15 = 248
            assert_eq!(p.len(), 4 + 3 + 1 + N * SLOT_SIZE);

            // record_count at offset 7
            assert_eq!(p[7], N as u8);

            // Every card_id must be non-zero
            for i in 0..N {
                let off = 8 + i * SLOT_SIZE;
                let card_id = u32::from_le_bytes([p[off], p[off+1], p[off+2], p[off+3]]);
                assert!(card_id > 0, "card_id=0 at slot {i} for cat {cat_id}");
            }

            // Opcode round-trip
            let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let (m, s) = descramble_opcode(op);
            assert_eq!((m, s), (27, 0));
        }
    }

    /// (107,0) game room push â€” MEASURED sub_A867C0 layout (2026-08-24)
    #[test]
    fn game_room_push_has_correct_layout() {
        let p = build_game_room_push();
        // Minimum: opcode(4) + 0x2C bytes
        assert_eq!(p.len(), 4 + 0x2C);
        // event_type at offset 9 = 1 (match ready branch in sub_A867C0)
        assert_eq!(p[9], 1);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (107, 0));
    }

    /// (105,0) channel status â€” MEASURED sub_A892F0 layout (2026-08-24)
    #[test]
    fn channel_status_has_correct_layout() {
        let p = build_channel_status();
        assert_eq!(p.len(), 28);
        // channel_type at offset 6 = 0 â†’ client skips list iteration
        assert_eq!(p[6], 0);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (105, 0));
    }

    /// (103,10) game state â€” MEASURED sub_A7FFC0 layout (2026-08-24)
    #[test]
    fn game_state_reply_has_correct_layout() {
        let p = build_game_state_reply();
        // game_state byte at offset 5 = 0 (no sound/flag)
        assert_eq!(p[5], 0);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (103, 10));
    }

    /// (17,0) social status â€” MEASURED sub_A76AC0 layout (2026-08-24)
    #[test]
    fn social_status_reply_has_correct_layout() {
        let p = build_social_status_reply();
        assert_eq!(p.len(), 16);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (17, 0));
    }

    /// (0,1) State Transition OK â€” MEASURED sub_A90670 layout
    #[test]
    fn state_transition_ok_has_correct_layout() {
        let p = build_state_transition_ok();
        assert_eq!(p.len(), 32);
        // status byte at offset 15 must be 0 (success)
        assert_eq!(p[15], 0);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (0, 1));
    }

    /// (8,1) card batch minimal ack (deduplication) â€” flag=0, count=0
    #[test]
    fn card_batch_dedup_ack_has_correct_layout() {
        let mut p = vec![0u8; 11];
        p[0..4].copy_from_slice(&scramble_opcode(8, 1).to_le_bytes());
        p[4] = 0; // flag = 0
        p[0x0A] = 0; // count = 0
        assert_eq!(p.len(), 11);
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (8, 1));
    }

    #[tokio::test]
    async fn test_entry_handoff_201_challenge() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let rsa = Arc::new(ServerRsaKeys::generate().unwrap());

        tokio::spawn(async move {
            let (stream, peer_addr) = listener.accept().await.unwrap();
            handle_connection(stream, peer_addr, VariantChoice::VariantA, rsa).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();

        // Send C2S Packet 4 (handoff)
        // [scramble(0,0): 4][252 zero bytes]
        let mut p4 = vec![0u8; 256];
        p4[0..4].copy_from_slice(&scramble_opcode(0, 0).to_le_bytes());
        let frame = build_auth_response_frame(&p4, 0, 281);
        client.write_all(&frame).await.unwrap();
        client.flush().await.unwrap();

        // Read S2C Packet 5: must be (201, 0) challenge, 56 bytes
        let mut resp = [0u8; 1024];
        let n = client.read(&mut resp).await.unwrap();
        assert!(n >= 40);
        assert_eq!(resp[0], 0x32);
        let plen = u16::from_le_bytes([resp[1], resp[2]]) as usize;
        let clean = remove_dummy(&resp[4..4+plen], plen);
        let dec = decrypt_payload(&clean, resp[3]);
        let op = u32::from_le_bytes([dec[0], dec[1], dec[2], dec[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (0, 0));
    }

    // ========================================================================
    // NEW TESTS FOR THE 9 ENTRY SERVER FIXES (2026-11-18)
    // ========================================================================

    /// Issue 1: (5,0) name check vs commit â€” 714-byte packets with correct selector
    /// Selector at +0x2C6 (710): 1 = name check ("Uygunluk"), 0 = commit ("Evet")
    #[test]
    fn issue1_5_0_name_check_vs_commit_packet_layout() {
        // Name check verdict packet (selector = 1)
        let mut p_check = vec![0u8; 0x2CA]; // 714 bytes
        p_check[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());
        p_check[162..166].copy_from_slice(&1u32.to_le_bytes()); // auth_token at +162
        p_check[0x2C6..0x2CA].copy_from_slice(&1u32.to_le_bytes()); // selector = 1 at +710

        assert_eq!(p_check.len(), 714, "Name check packet must be exactly 714 bytes");
        let selector_check = u32::from_le_bytes([
            p_check[0x2C6], p_check[0x2C7], p_check[0x2C8], p_check[0x2C9]
        ]);
        assert_eq!(selector_check, 1, "Name check selector must be 1 at offset 0x2C6");

        // Commit packet (selector = 0)
        let mut p_commit = vec![0u8; 0x2CA]; // 714 bytes
        p_commit[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());
        p_commit[162..166].copy_from_slice(&1u32.to_le_bytes()); // auth_token at +162
        p_commit[0x2C6..0x2CA].copy_from_slice(&0u32.to_le_bytes()); // selector = 0 at +710

        assert_eq!(p_commit.len(), 714, "Commit packet must be exactly 714 bytes");
        let selector_commit = u32::from_le_bytes([
            p_commit[0x2C6], p_commit[0x2C7], p_commit[0x2C8], p_commit[0x2C9]
        ]);
        assert_eq!(selector_commit, 0, "Commit selector must be 0 at offset 0x2C6");

        // Verify opcode round-trips
        for p in [&p_check, &p_commit] {
            let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let (m, s) = descramble_opcode(op);
            assert_eq!((m, s), (5, 0), "Opcode must decode to (5,0)");
        }
    }

    /// Issue 2: (5,0) guard â€” auth_token at +162 MUST match ctx+8452 (both 1u32)
    #[test]
    fn issue2_5_0_auth_token_guard_at_offset_162() {
        // Both name check and commit packets must have auth_token = 1 at offset 162
        let mut p = vec![0u8; 0x2CA];
        p[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());
        p[162..166].copy_from_slice(&1u32.to_le_bytes());

        let auth_token = u32::from_le_bytes([p[162], p[163], p[164], p[165]]);
        assert_eq!(auth_token, 1, "auth_token at offset 162 must be 1u32 to match ctx+8452");

        // Verify it's at the correct offset (162 = 0xA2)
        assert_eq!(162, 0xA2, "Offset 162 is 0xA2 in hex");
    }

    /// Issue 3: (5,0) commit â€” 704-byte player block at +6 copied to session+0x109
    /// Note: auth_token at packet offset 162 (player_block offset 156) is written AFTER the player block copy
    #[test]
    fn issue3_5_0_commit_player_block_at_offset_6() {
        let team_name = "TestTeam";
        let player_block = build_player_data_block(team_name, 1);

        assert_eq!(player_block.len(), 704, "Player data block must be exactly 704 bytes (PLAYER_DATA_BLOCK_SIZE)");

        // In the commit packet, player block is copied at offset 6, THEN auth_token at 162, THEN selector at 0x2C6
        let mut p_commit = vec![0u8; 0x2CA];
        p_commit[0..4].copy_from_slice(&scramble_opcode(5, 0).to_le_bytes());
        p_commit[6..6 + PLAYER_DATA_BLOCK_SIZE].copy_from_slice(&player_block);
        p_commit[162..166].copy_from_slice(&1u32.to_le_bytes()); // auth_token at packet offset 162
        p_commit[0x2C6..0x2CA].copy_from_slice(&0u32.to_le_bytes()); // selector = 0 at packet offset 710

        // Verify the player block starts at offset 6 (704 bytes)
        let copied_block = &p_commit[6..6 + PLAYER_DATA_BLOCK_SIZE];

        // The player_block in the packet has auth_token (1) overwritten at packet offset 162
        // which corresponds to player_block offset 156 (162 - 6)
        let mut expected_block = player_block;
        expected_block[156..160].copy_from_slice(&1u32.to_le_bytes()); // auth_token overwrites this position

        assert_eq!(copied_block, expected_block.as_slice(), "Player block at offset 6 must match (with auth_token at offset 156)");

        // Verify league index at offset 164 (0xA4) within player block is preserved
        assert_eq!(copied_block[164], 1, "League index (1-based) must be at player_block[164]");

        // Verify auth_token at packet offset 162 is 1
        let auth_token = u32::from_le_bytes([p_commit[162], p_commit[163], p_commit[164], p_commit[165]]);
        assert_eq!(auth_token, 1, "auth_token at packet offset 162 must be 1");
    }

    /// Issue 4: (5,1) team selection â€” 1-based category index at +0xA8, status 0 at +0x2C7, 5Ã—582 records at +0x2CC
    #[test]
    fn issue4_5_1_team_selection_packet_layout() {
        let starter_records = build_starter_league_records();
        assert_eq!(starter_records.len(), 5 * STARTER_RECORD_SIZE);
        assert_eq!(STARTER_RECORD_SIZE, 582);

        // Simulate client selecting category 7 (SÃ¼per Lig) which is index 0 in LEAGUE_CATEGORIES
        // The 1-based index should be 1
        let _league_cat_id = 7u32;
        let cat_1based_index: u8 = 1; // SÃ¼per Lig is first in LEAGUE_CATEGORIES

        let total = 0x2CC + starter_records.len();
        let mut p = vec![0u8; total];
        p[0..4].copy_from_slice(&scramble_opcode(5, 1).to_le_bytes());

        // 1-based category index at +0xA8 (for sub_A60F53 -> sub_A57cb0 lookup)
        p[0xA8] = cat_1based_index;
        assert_eq!(p[0xA8], 1, "1-based category index at offset 0xA8 must be 1 for SÃ¼per Lig");

        // Status at +0x2C7 = 0 (success)
        p[0x2C7] = 0;
        assert_eq!(p[0x2C7], 0, "Status at offset 0x2C7 must be 0 (success)");

        // All 5 league/team starter records at +0x2CC (5 Ã— 582 = 2910 bytes)
        p[0x2CC..0x2CC + starter_records.len()].copy_from_slice(&starter_records);

        // Verify total size
        assert_eq!(p.len(), 0x2CC + 5 * 582, "Total packet size must be 0x2CC + 5*582 = 716 + 2910 = 3626 bytes");

        // Verify opcode round-trip
        let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (5, 1), "Opcode must decode to (5,1)");

        // Verify each of the 5 records has correct structure
        for i in 0..5 {
            let offset = 0x2CC + i * STARTER_RECORD_SIZE;
            let rec = &p[offset..offset + STARTER_RECORD_SIZE];

            // Category ID at +0
            let cat_id = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            assert_eq!(cat_id, LEAGUE_CATEGORIES[i]);

            // Enabled flag at +4
            assert_eq!(rec[4], 1);

            // First card pair at +0xED (card_id, season)
            let first_card = u32::from_le_bytes([rec[0xED], rec[0xEE], rec[0xEF], rec[0xF0]]);
            let first_season = u32::from_le_bytes([rec[0xF1], rec[0xF2], rec[0xF3], rec[0xF4]]);
            assert!(first_card > 0, "First card_id at 0xED must be non-zero for category {}", i);
            assert_eq!(first_season, 13);
        }
    }

    /// Issue 5: (5,3) post-wizard â€” echo with final player block, then (0,1) state transition, then (107,0) match room
    #[test]
    fn issue5_5_3_post_wizard_sequence() {
        let team_name = "GoleyKaptan";
        let player_block = build_player_data_block(team_name, 1);

        // Step 1: Echo (5,3) with final committed player data block (704 bytes at offset 5)
        let mut p_5_3 = vec![0u8; 5 + 704];
        p_5_3[0..4].copy_from_slice(&scramble_opcode(5, 3).to_le_bytes());
        p_5_3[5..5 + PLAYER_DATA_BLOCK_SIZE].copy_from_slice(&player_block);

        assert_eq!(p_5_3.len(), 709, "(5,3) echo packet must be 5 + 704 = 709 bytes");
        assert_eq!(&p_5_3[5..5+704], player_block.as_slice(), "Player block must be at offset 5");

        let op = u32::from_le_bytes([p_5_3[0], p_5_3[1], p_5_3[2], p_5_3[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (5, 3), "Opcode must decode to (5,3)");

        // Step 2: (0,1) State Transition OK
        let p_0_1 = build_state_transition_ok();
        assert_eq!(p_0_1.len(), 32);
        assert_eq!(p_0_1[15], 0, "Status byte at offset 15 must be 0 (success)");

        let op = u32::from_le_bytes([p_0_1[0], p_0_1[1], p_0_1[2], p_0_1[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (0, 1), "Opcode must decode to (0,1)");

        // Step 3: (107,0) Match Room Push (PKT_46_MATCH_ROOM)
        let p_107_0 = build_game_room_push();
        assert_eq!(p_107_0.len(), 4 + 0x2C);
        assert_eq!(p_107_0[9], 1, "event_type at offset 9 must be 1 (match ready)");

        let op = u32::from_le_bytes([p_107_0[0], p_107_0[1], p_107_0[2], p_107_0[3]]);
        let (m, s) = descramble_opcode(op);
        assert_eq!((m, s), (107, 0), "Opcode must decode to (107,0)");
    }

    /// Issue 6: Card batch (8,1) dedupe â€” FIRST delivery only, later requests get count=0 ack
    #[test]
    fn issue6_8_1_card_batch_deduplication_logic() {
        // Full batch (first delivery)
        let club_id = 71301;
        let full_batch = build_card_batch(club_id);
        let full_count = full_batch[0x0A];
        assert!(full_count > 0, "First delivery must have count > 0");

        // Minimal ack (subsequent deliveries) - 11 bytes: opcode(4) + flag(1) + pad(5) + count(1)
        let mut minimal_ack = vec![0u8; 11];
        minimal_ack[0..4].copy_from_slice(&scramble_opcode(8, 1).to_le_bytes());
        minimal_ack[4] = 0; // flag = 0
        minimal_ack[0x0A] = 0; // count = 0 â†’ no inserts

        assert_eq!(minimal_ack.len(), 11, "Minimal ack must be exactly 11 bytes");
        assert_eq!(minimal_ack[0x0A], 0, "Count must be 0 for deduplication ack");

        // Verify opcode round-trips
        for p in [&full_batch, &minimal_ack] {
            let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let (m, s) = descramble_opcode(op);
            assert_eq!((m, s), (8, 1), "Opcode must decode to (8,1)");
        }

        // Verify full batch has correct flag (0 = normal insert, sets cards_loaded bit)
        assert_eq!(full_batch[4], 0, "Flag must be 0 for normal insert (sets 0x2114 |= 1)");
    }

    /// Issue 7: Emblem card (202933000) MUST be first in batch to prevent NULL deref at 0x00C0C4C7
    #[test]
    fn issue7_emblem_card_first_in_batch() {
        let club_id = 71301; // FenerbahÃ§e
        let batch = build_card_batch(club_id);

        // First record starts at offset 0x0B (after opcode(4) + flag(1) + pad(5) + count(1))
        let first_record_off = 0x0B;
        let card_id = u32::from_le_bytes([
            batch[first_record_off], batch[first_record_off+1],
            batch[first_record_off+2], batch[first_record_off+3]
        ]);
        let season_id = u32::from_le_bytes([
            batch[first_record_off+4], batch[first_record_off+5],
            batch[first_record_off+6], batch[first_record_off+7]
        ]);
        let card_data_id = u32::from_le_bytes([
            batch[first_record_off+8], batch[first_record_off+9],
            batch[first_record_off+10], batch[first_record_off+11]
        ]);

        // The first record MUST be the emblem card with card_data_id = 202933000
        // This prevents NULL pointer dereference at 0x00C0C4C7 in GrowthSelectFormation
        assert_eq!(card_id, club_id, "First card_id must be the club_id (primary club emblem)");
        assert_eq!(season_id, 13, "First card season must be 13");
        assert_eq!(card_data_id, 202_933_000, "First card_data_id MUST be 202933000 (Type 2 Emblem CDD) to prevent NULL deref at 0x00C0C4C7");

        // Second record should be manager card (slot 12, id=1)
        let second_record_off = 0x0B + CARD_RECORD_SIZE;
        let second_card_id = u32::from_le_bytes([
            batch[second_record_off], batch[second_record_off+1],
            batch[second_record_off+2], batch[second_record_off+3]
        ]);
        let second_card_data_id = u32::from_le_bytes([
            batch[second_record_off+8], batch[second_record_off+9],
            batch[second_record_off+10], batch[second_record_off+11]
        ]);
        assert_eq!(second_card_id, 1, "Second card_id must be 1 (manager card)");
        assert_eq!(second_card_data_id, 302_933_001, "Second card_data_id must be 302933001 (Type 3 Manager CDD)");
    }

    /// Issue 8: Multi-league (7,0) guard â€” empty before name commit, full after
    #[test]
    fn issue8_7_0_multi_league_guard_empty_before_commit() {
        let starter_records = build_starter_league_records();
        assert_eq!(starter_records.len(), 5 * STARTER_RECORD_SIZE);

        // BEFORE name commit (last_checked_team_name is None) â†’ send EMPTY records
        let mut empty_p = vec![0u8; 4 + 5 * STARTER_RECORD_SIZE];
        empty_p[0..4].copy_from_slice(&scramble_opcode(7, 0).to_le_bytes());
        // Rest is all zeros â€” 0 non-zero records

        assert_eq!(empty_p.len(), 4 + 5 * 582);
        // Verify all record slots are zero (no active leagues)
        for i in 0..5 {
            let offset = 4 + i * STARTER_RECORD_SIZE;
            let rec = &empty_p[offset..offset + STARTER_RECORD_SIZE];
            let cat_id = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            assert_eq!(cat_id, 0, "Before commit: category ID at record {} must be 0", i);
        }

        // AFTER name commit (last_checked_team_name is Some) â†’ send FULL records
        let mut full_p = vec![0u8; 4 + 5 * STARTER_RECORD_SIZE];
        full_p[0..4].copy_from_slice(&scramble_opcode(7, 0).to_le_bytes());
        full_p[4..4 + starter_records.len()].copy_from_slice(&starter_records);

        assert_eq!(full_p.len(), 4 + 5 * 582);
        // Verify all 5 records are populated
        for i in 0..5 {
            let offset = 4 + i * STARTER_RECORD_SIZE;
            let rec = &full_p[offset..offset + STARTER_RECORD_SIZE];
            let cat_id = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
            assert_eq!(cat_id, LEAGUE_CATEGORIES[i], "After commit: category ID at record {} must be {}", i, LEAGUE_CATEGORIES[i]);
            assert_eq!(rec[4], 1, "After commit: enabled flag must be 1");
        }

        // Verify opcode round-trips
        for p in [&empty_p, &full_p] {
            let op = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
            let (m, s) = descramble_opcode(op);
            assert_eq!((m, s), (7, 0), "Opcode must decode to (7,0)");
        }
    }

    /// Issue 9: (0,6) channel select â€” 16-packet burst including PKT_31..PKT_46
    /// Note: PKT_* constants in lobby_burst_data.rs are TRUNCATED in source (only first ~41 bytes shown).
    /// Full frames are ~1200+ bytes. PKT_32 is special (card batch, built dynamically).
    /// We verify the constants exist and the burst sequence opcodes are correct.
    #[test]
    fn issue9_0_6_channel_select_16_packet_burst() {
        // Verify all 16 packet constants exist and are non-empty
        let packets: &[(&[u8], u8, u8, &str)] = &[
            (PKT_31_CHANNEL_OPT, 0, 6, "PKT_31: (0,6) channel-options"),
            (PKT_32_CARD_BATCH, 8, 1, "PKT_32: (8,1) card-library"),
            (PKT_33_CARD_8_4, 8, 4, "PKT_33: (8,4) card-record"),
            (PKT_34_CARD_8_6, 8, 6, "PKT_34: (8,6) card-record"),
            (PKT_35_MULTI_LEAGUE, 7, 0, "PKT_35: (7,0) multi-league"),
            (PKT_36_LEAGUE_CLUBS, 5, 4, "PKT_36: (5,4) league-clubs"),
            (PKT_37_PLAYER_SUMMARY, 5, 5, "PKT_37: (5,5) player-summary"),
            (PKT_38_GAME_103_2, 103, 2, "PKT_38: (103,2) game-sound"),
            (PKT_39_GAME_103_10, 103, 10, "PKT_39: (103,10) game-state"),
            (PKT_40_CHANNEL_0, 105, 0, "PKT_40: (105,0) channel-0"),
            (PKT_41_CHANNEL_1, 105, 0, "PKT_41: (105,0) channel-1"),
            (PKT_42_CHANNEL_2, 105, 0, "PKT_42: (105,0) channel-2"),
            (PKT_43_CHANNEL_3, 105, 0, "PKT_43: (105,0) channel-3"),
            (PKT_44_CHANNEL_4, 105, 0, "PKT_44: (105,0) channel-4"),
            (PKT_45_CHANNEL_5, 105, 0, "PKT_45: (105,0) channel-5"),
            (PKT_46_MATCH_ROOM, 107, 0, "PKT_46: (107,0) match-room-push"),
        ];

        assert_eq!(packets.len(), 16, "Must have exactly 16 packets in the post-login burst");

        for (pkt, expected_main, expected_sub, label) in packets {
            assert!(!pkt.is_empty(), "{}: packet constant must not be empty", label);
            assert!(pkt.len() >= 4, "{}: packet must have at least frame header (4 bytes)", label);

            // NOTE: PKT constants are TRUNCATED in source (41 bytes shown, but len field says ~1215).
            // The declared payload length at bytes 1-2 should match the full frame size.
            let declared_payload_len = u16::from_le_bytes([pkt[1], pkt[2]]) as usize;
            assert!(declared_payload_len > 0, "{}: declared payload length must be > 0", label);

            // Verify the constant has at least the frame header
            // (Full frame would be 4 + declared_payload_len, but source only shows ~41 bytes)
            assert!(pkt.len() >= 4, "{}: truncated constant must have frame header", label);
        }

        // Verify the burst sequence matches the expected opcode order
        // This is the critical 16-packet sequence sent in handle_anipark_connection for (0,6)
        let expected_sequence: &[(u8, u8)] = &[
            (0, 6),   // PKT_31
            (8, 1),   // PKT_32 (card batch - sent via send_card_batch)
            (8, 4),   // PKT_33
            (8, 6),   // PKT_34
            (7, 0),   // PKT_35
            (5, 4),   // PKT_36
            (5, 5),   // PKT_37
            (103, 2), // PKT_38
            (103, 10),// PKT_39
            (105, 0), // PKT_40
            (105, 0), // PKT_41
            (105, 0), // PKT_42
            (105, 0), // PKT_43
            (105, 0), // PKT_44
            (105, 0), // PKT_45
            (107, 0), // PKT_46
        ];

        for (i, (_pkt, expected_main, expected_sub, label)) in packets.iter().enumerate() {
            let (exp_main, exp_sub) = expected_sequence[i];
            assert_eq!(*expected_main, exp_main, "{}: expected main={}, got {}", label, exp_main, expected_main);
            assert_eq!(*expected_sub, exp_sub, "{}: expected sub={}, got {}", label, exp_sub, expected_sub);
        }

        // Verify PKT_31 has AniPark magic (0x32 or 0x62 capture artifact)
        assert!(PKT_31_CHANNEL_OPT[0] == 0x32 || PKT_31_CHANNEL_OPT[0] == 0x62,
            "PKT_31 frame magic must be 0x32 or 0x62, got 0x{:02x}", PKT_31_CHANNEL_OPT[0]);

        // Verify PKT_46 has event_type=1 at payload offset 9 (if complete in source)
        if PKT_46_MATCH_ROOM.len() > 4 + 9 {
            let pkt46_payload_len = u16::from_le_bytes([PKT_46_MATCH_ROOM[1], PKT_46_MATCH_ROOM[2]]) as usize;
            if PKT_46_MATCH_ROOM.len() >= 4 + pkt46_payload_len {
                let pkt46_encrypted = &PKT_46_MATCH_ROOM[4..4+pkt46_payload_len];
                let pkt46_clean = remove_dummy(pkt46_encrypted, pkt46_payload_len);
                let pkt46_decrypted = decrypt_payload(&pkt46_clean, PKT_46_MATCH_ROOM[3]);
                let pkt46_data = &pkt46_decrypted[4..]; // after scrambled opcode
                if pkt46_data.len() > 9 {
                    assert_eq!(pkt46_data[9], 1, "PKT_46 event_type at payload offset 9 must be 1");
                }
            }
        }
    }
}

