//! Executable entry point for the combined entry, lobby, and battle server.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use goley_server::{
    AuthServer, AuthServerConfig, BattleServer, BattleServerConfig, EntryServer,
    EntryServerConfig, LobbyServer, LobbyServerConfig, VariantChoice,
};
use proudnet::ServerRsaKeys;
use tracing::info;
use tracing_subscriber::{fmt, EnvFilter};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliVariant {
    /// Variant A: NetConfigDto field 8 present (317 bytes)
    A,
    /// Variant B: NetConfigDto field 8 absent (313 bytes)
    B,
}

impl From<CliVariant> for VariantChoice {
    fn from(v: CliVariant) -> Self {
        match v {
            CliVariant::A => Self::VariantA,
            CliVariant::B => Self::VariantB,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "goley-server",
    about = "Goley server emulator and ProudNet handshake probe"
)]
struct Cli {
    /// Bind address
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,

    /// Entry port to listen on (ProudNet / AniPark)
    #[arg(short, long, default_value_t = 2270)]
    port: u16,

    /// Auth port to listen on (Joygame Auth Gate)
    #[arg(long, default_value_t = 8000)]
    auth_port: u16,

    /// Lobby port to listen on (AniPark Lobby)
    #[arg(long, default_value_t = 2271)]
    lobby_port: u16,

    /// Battle port to listen on (ProudNet Battle / Match Relay)
    #[arg(long, default_value_t = 20260)]
    battle_port: u16,

    /// Opcode-4 connection hint variant (a: field-8 present, b: field-8 absent)
    #[arg(short, long, value_enum, default_value_t = CliVariant::A)]
    variant: CliVariant,
}

#[tokio::main]
async fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,goley_server=debug,proudnet=debug"));
    fmt().with_env_filter(filter).init();

    let args = Cli::parse();

    let bind_ip: std::net::IpAddr = args.bind.parse()?;
    let auth_addr = SocketAddr::new(bind_ip, args.auth_port);
    let entry_addr = SocketAddr::new(bind_ip, args.port);
    let lobby_addr = SocketAddr::new(bind_ip, args.lobby_port);
    let battle_addr = SocketAddr::new(bind_ip, args.battle_port);
    let variant: VariantChoice = args.variant.into();

    info!(
        event_type = "server_init",
        auth_bind_addr = %auth_addr,
        entry_bind_addr = %entry_addr,
        lobby_bind_addr = %lobby_addr,
        battle_bind_addr = %battle_addr,
        variant = variant.label(),
        "Initializing Goley Combined Emulator Server"
    );

    // Generate ephemeral 1024-bit RSA keypair (Goley/ProudNet uses RSA-1024 per live capture)
    info!("Generating 1024-bit RSA keypair...");
    let rsa_keys = Arc::new(ServerRsaKeys::generate_1024()?);
    info!(
        public_key_der_len = rsa_keys.public_key_pkcs1_der().len(),
        "RSA keypair generated successfully (PKCS#1 DER public key is {} bytes, RSA-1024)",
        rsa_keys.public_key_pkcs1_der().len()
    );

    let auth_config = AuthServerConfig {
        bind_addr: auth_addr,
    };
    let auth_server = AuthServer::new(auth_config);

    let entry_config = EntryServerConfig {
        bind_addr: entry_addr,
        variant,
    };
    let entry_server = EntryServer::new(entry_config, Arc::clone(&rsa_keys));

    let lobby_config = LobbyServerConfig {
        bind_addr: lobby_addr,
        variant,
    };
    let lobby_server = LobbyServer::new(lobby_config, Arc::clone(&rsa_keys));

    let battle_config = BattleServerConfig {
        bind_addr: battle_addr,
        udp_bind_addr: None,
        variant,
    };
    let battle_server = BattleServer::new(battle_config, Arc::clone(&rsa_keys));

    // Spawn lightweight HTTP notice/banner server on port 80 (patch/notice endpoint)
    tokio::spawn(async move {
        if let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:80").await {
            info!("HTTP notice server listening on 127.0.0.1:80");
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = stream.write_all(resp).await;
                    });
                }
            }
        } else {
            tracing::warn!("Could not bind HTTP notice server to 127.0.0.1:80 (may require admin or port in use)");
        }
    });

    tokio::try_join!(
        auth_server.run(),
        entry_server.run(),
        lobby_server.run(),
        battle_server.run(),
    )?;

    Ok(())
}
