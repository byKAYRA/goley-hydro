//! In-game and Lobby Chat System for Goley Server.
//!
//! Provides channel chat, room chat, whispers, system announcements,
//! and slash command parsing (/ready, /start, /leave, /help, etc.).
//!
//! Ground truth references:
//! - `GOLEY_PROTOKOL_VE_OYUN_AKISI_SPESIFIKASYONU.md` (Ã‚Â§4.5, Ã‚Â§5.1)
//! - Measured IDA client handlers:
//!   - `sub_A8D7A0` (3, 16): Chat invitation / notice text resolution (10049, 10050, 10034, 10078)
//!   - `sub_A8D580` (3, 26): Multi-pane refresh (`GameRoomChat`, `Lobby`, `PlayChat`, `Messenger`)
//!   - `sub_A76AC0` (17, 0): Messenger / Social presence pane

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};


use crate::entry::scramble_opcode;

/// Chat scope / target audience.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatScope {
    /// Broadcast to all users in the lobby.
    Lobby,
    /// Broadcast only to players inside a specific game room.
    Room(u32),
    /// Direct message / whisper to an individual player account ID.
    Whisper(u64),
    /// System-wide global broadcast announcement.
    Announcement,
    /// Local system message to the current user.
    System,
}

/// A chat message instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub sender_id: u64,
    pub sender_name: String,
    pub scope: ChatScope,
    pub content: String,
    pub timestamp: u64,
}

impl ChatMessage {
    #[must_use]
    pub fn new(sender_id: u64, sender_name: String, scope: ChatScope, content: String) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        Self {
            sender_id,
            sender_name,
            scope,
            content,
            timestamp,
        }
    }

    #[must_use]
    pub fn system(content: String) -> Self {
        Self::new(0, "[SYSTEM]".to_string(), ChatScope::System, content)
    }

    #[must_use]
    pub fn announcement(content: String) -> Self {
        Self::new(
            0,
            "[DUYURU]".to_string(),
            ChatScope::Announcement,
            content,
        )
    }
}

/// Chat commands parsed from user input starting with '/'.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatCommand {
    Help,
    Ready,
    Start,
    Leave,
    Stadium(u32),
    Duration(u32),
    Difficulty(u32),
    Rooms,
    Unknown(String),
}

impl ChatCommand {
    #[must_use]
    pub fn parse(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if !trimmed.starts_with('/') {
            return None;
        }

        let parts: Vec<&str> = trimmed[1..].split_whitespace().collect();
        if parts.is_empty() {
            return Some(Self::Help);
        }

        match parts[0].to_ascii_lowercase().as_str() {
            "help" | "yardim" | "?" => Some(Self::Help),
            "ready" | "hazir" | "r" => Some(Self::Ready),
            "start" | "basla" | "go" => Some(Self::Start),
            "leave" | "cikis" | "l" => Some(Self::Leave),
            "stadium" | "stad" => {
                let id = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                Some(Self::Stadium(id))
            }
            "time" | "duration" | "sure" => {
                let mins = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
                Some(Self::Duration(mins))
            }
            "diff" | "zorluk" => {
                let diff = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
                Some(Self::Difficulty(diff))
            }
            "rooms" | "odalar" => Some(Self::Rooms),
            other => Some(Self::Unknown(other.to_string())),
        }
    }
}

/// Central manager and history keeper for chat communications.
#[derive(Debug)]
pub struct ChatManager {
    history: VecDeque<ChatMessage>,
    max_history: usize,
}

impl Default for ChatManager {
    fn default() -> Self {
        Self::new(200)
    }
}

impl ChatManager {
    #[must_use]
    pub fn new(max_history: usize) -> Self {
        Self {
            history: VecDeque::with_capacity(max_history),
            max_history,
        }
    }

    /// Stores a message in recent history.
    pub fn post_message(&mut self, msg: ChatMessage) {
        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(msg);
    }

    /// Gets recent messages for the lobby.
    #[must_use]
    pub fn get_lobby_history(&self, limit: usize) -> Vec<ChatMessage> {
        self.history
            .iter()
            .filter(|m| matches!(m.scope, ChatScope::Lobby | ChatScope::Announcement | ChatScope::System))
            .rev()
            .take(limit)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    /// Gets recent messages for a room.
    #[must_use]
    pub fn get_room_history(&self, room_id: u32, limit: usize) -> Vec<ChatMessage> {
        self.history
            .iter()
            .filter(|m| match m.scope {
                ChatScope::Room(rid) => rid == room_id,
                ChatScope::Announcement | ChatScope::System => true,
                _ => false,
            })
            .rev()
            .take(limit)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }
}

// =========================================================================
// PACKET BUILDERS: Chat Opcode Layouts
// =========================================================================

/// Builds opcode (3, 26) Multi-Pane Chat Refresh payload.
///
/// MEASURED `sub_A8D580`:
/// Solves record ID 10080 via `sub_A669E0` and refreshes:
/// 1. `GameRoomChatPane`
/// 2. `LobbyPane`
/// 3. `PlayChatPane`
/// 4. `MessengerPane`
#[must_use]
pub fn build_chat_refresh_3_26() -> Vec<u8> {
    let mut resp = vec![0u8; 16];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 26).to_le_bytes());
    resp
}

/// Builds opcode (3, 16) Chat / Invitation Notice payload.
///
/// MEASURED `sub_A8D7A0`:
/// Switch on `*(_DWORD*)(this + 7)`:
/// - 10049: Lobby invite notice
/// - 10050: Room invite accept
/// - 10034: Chat announcement
/// - 10078: System text notice
#[must_use]
pub fn build_chat_notice_3_16(code: u32) -> Vec<u8> {
    let mut resp = vec![0u8; 28];
    resp[0..4].copy_from_slice(&scramble_opcode(3, 16).to_le_bytes());
    resp[7..11].copy_from_slice(&code.to_le_bytes());
    resp
}

/// Builds an AniPark chat broadcast packet.
///
/// Formats sender and content string in a binary payload.
#[must_use]
pub fn build_chat_broadcast_payload(msg: &ChatMessage) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32 + msg.sender_name.len() + msg.content.len());
    // Opcode (3, 16) notice or chat channel opcode
    payload.extend_from_slice(&scramble_opcode(3, 16).to_le_bytes());
    payload.extend_from_slice(&[0u8; 3]); // padding

    // Text ID 10034 for chat message
    payload.extend_from_slice(&10034u32.to_le_bytes());

    // Sender Name (null-terminated)
    payload.extend_from_slice(msg.sender_name.as_bytes());
    payload.push(b':');
    payload.push(b' ');

    // Message Content (null-terminated)
    payload.extend_from_slice(msg.content.as_bytes());
    payload.push(0);

    if payload.len() < 28 {
        payload.resize(28, 0);
    }

    payload
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::descramble_opcode;

    #[test]
    fn chat_command_parsing() {
        assert_eq!(ChatCommand::parse("/help"), Some(ChatCommand::Help));
        assert_eq!(ChatCommand::parse("/ready"), Some(ChatCommand::Ready));
        assert_eq!(ChatCommand::parse("/r"), Some(ChatCommand::Ready));
        assert_eq!(ChatCommand::parse("/start"), Some(ChatCommand::Start));
        assert_eq!(ChatCommand::parse("/leave"), Some(ChatCommand::Leave));
        assert_eq!(ChatCommand::parse("/stadium 3"), Some(ChatCommand::Stadium(3)));
        assert_eq!(ChatCommand::parse("/time 10"), Some(ChatCommand::Duration(10)));
        assert_eq!(ChatCommand::parse("/rooms"), Some(ChatCommand::Rooms));
        assert_eq!(ChatCommand::parse("hello world"), None);
    }

    #[test]
    fn chat_notice_and_refresh_payloads() {
        let p_refresh = build_chat_refresh_3_26();
        let op_ref = u32::from_le_bytes([p_refresh[0], p_refresh[1], p_refresh[2], p_refresh[3]]);
        let (m_ref, s_ref) = descramble_opcode(op_ref);
        assert_eq!(m_ref, 3);
        assert_eq!(s_ref, 26);

        let p_notice = build_chat_notice_3_16(10049);
        let op_not = u32::from_le_bytes([p_notice[0], p_notice[1], p_notice[2], p_notice[3]]);
        let (m_not, s_not) = descramble_opcode(op_not);
        assert_eq!(m_not, 3);
        assert_eq!(s_not, 16);
        let code = u32::from_le_bytes(p_notice[7..11].try_into().unwrap());
        assert_eq!(code, 10049);
    }

    #[test]
    fn chat_manager_history() {
        let mut mgr = ChatManager::new(5);
        for i in 1..=6 {
            mgr.post_message(ChatMessage::new(
                i,
                format!("User{}", i),
                ChatScope::Lobby,
                format!("Msg {}", i),
            ));
        }

        let hist = mgr.get_lobby_history(10);
        assert_eq!(hist.len(), 5);
        assert_eq!(hist.first().unwrap().content, "Msg 2");
        assert_eq!(hist.last().unwrap().content, "Msg 6");
    }
}

#[cfg(test)]
mod hydro_chat_tests {
    use super::*;

    #[test]
    fn chat_manager_respects_lobby_history_limit() {
        let mut mgr = ChatManager::new(2);
        mgr.post_message(ChatMessage::system("one".into()));
        mgr.post_message(ChatMessage::system("two".into()));
        mgr.post_message(ChatMessage::system("three".into()));
        let history = mgr.get_lobby_history(10);
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].content, "three");
    }

    #[test]
    fn chat_command_parse_handles_non_commands() {
        assert!(ChatCommand::parse("hello world").is_none());
    }
}
#[cfg(test)]
mod hydro_chat_room_tests {
    use super::*;

    #[test]
    fn room_history_is_isolated_by_room_id() {
        let mut mgr = ChatManager::new(10);
        mgr.post_message(ChatMessage::new(1, "A".into(), ChatScope::Room(10), "r10".into()));
        mgr.post_message(ChatMessage::new(2, "B".into(), ChatScope::Room(20), "r20".into()));
        let r10 = mgr.get_room_history(10, 10);
        assert_eq!(r10.len(), 1);
        assert_eq!(r10[0].content, "r10");
    }
}