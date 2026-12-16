# Goley Hydro (`goley-hydro`)

Unified Goley Reverse Engineering, Rust Emulator Server (`goley-salgo` + `Gemini/goley-server`) & Client Launcher/Shim (`goley-calenton`) monorepo.

## Workspace Crates
| Crate | Role |
| :--- | :--- |
| `crates/server` | Auth (`8000/tcp`), Entry (`2270/tcp`), Lobby (`2271/tcp`), Battle Relay (`20260/udp`), Shop, Chat, Rewards |
| `crates/proudnet` | ProudNet framing, AES/RC4/RSA crypto, zlib compression, handshake codecs |
| `crates/glyproto` & `glyproto-schema` | `.gly` schema definitions and packet codecs |
| `crates/volante` | `.vlcache` binary cache reader |
| `crates/domain` & `persistence` | Core domain models and SQLx persistence |
| `crates/goley-boot` | Themida unpack & late-inject client launcher |
| `crates/goley-shim` | 32-bit client Winsock `netredirect` & memory hook DLL |
| `crates/goley-launcher-gui` | Desktop GUI launcher |
| `tools/gly-extract` & `tools/gly-cov` | Extraction and protocol coverage CLI tools |

## Build & Test
```powershell
cargo check --workspace
cargo test --workspace --lib
cargo build --release -p goley-server
```

## Roadmap
1. **Battle Relay (Port 20260):** UDP P2P handshake, telemetry (`BattleTelemetry`, `UdpSessionTracker`), and match state synchronization.
2. **Shop & Packs:** Currency deduction (`try_purchase_pack`) and pack reveal validation.
3. **Match End Rewards:** Post-match Gold, JoyPara, and Manager EXP (`crates/server/src/rewards.rs`).
