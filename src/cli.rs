use crate::config::ConnectRoute;
use clap::{ArgGroup, Parser, Subcommand};
use iroh::RelayUrl;
use std::{net::SocketAddr, path::PathBuf};

#[derive(Parser)]
#[command(name = env!("CARGO_PKG_NAME"))]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = env!("CARGO_PKG_DESCRIPTION"))]
#[command(author = env!("CARGO_PKG_AUTHORS"))]
pub struct Cli {
    /// Sets custom log level for application
    #[arg(long, short = 'l', env = "RUST_LOG", default_value_t = String::from("ihnet2=info"))]
    pub logging: String,

    /// Custom relay url
    #[arg(long, short, env = "IHNET2_RELAY")]
    pub relay: Option<RelayUrl>,

    /// Custom listen address
    #[arg(long, short, env = "IHNET2_ADDRESS")]
    pub address: Option<SocketAddr>,

    /// Custom config directory
    #[arg(long, short = 'c', env = "IHNET2_CONFIG")]
    pub config: Option<PathBuf>,

    #[clap(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// IHNET2 daemon commands
    Daemon {
        #[clap(subcommand)]
        command: DaemonCommand,
    },
    /// Configure connections
    Route {
        #[clap(subcommand)]
        command: Box<RouteCommand>,
    },
}

#[derive(Subcommand)]
pub enum DaemonCommand {
    /// Start the daemon
    Up {
        #[arg(long, short)]
        foreground: bool,
    },
    /// Stop the running daemon
    Down,
    /// Reload the configuration and restart networking
    Restart,
}

#[derive(Subcommand)]
pub enum RouteCommand {
    /// Add a route
    Add {
        /// Encoded route
        ticket: ConnectRoute,

        /// Address to listen on
        #[arg(long, short)]
        address: Option<SocketAddr>,

        /// Path name
        #[arg(long, short)]
        name: Option<String>,
    },
    /// Create a route
    #[command(group(
        ArgGroup::new("protocol")
            .args(["tcp", "udp"])
            .required(true)
            .multiple(true)
    ))]
    Create {
        /// Local address to share
        address: SocketAddr,

        /// Share TCP
        #[arg(long, short = 't')]
        tcp: bool,

        /// Share UDP
        #[arg(long, short = 'u')]
        udp: bool,

        /// Authentication
        #[arg(long, short)]
        auth: Option<String>,

        /// Set ID
        #[arg(long, short)]
        id: Option<String>,

        /// Set name
        #[arg(long, short)]
        name: Option<String>,

        /// Local address for client to listen on
        #[arg(long, short)]
        local_addr: Option<SocketAddr>,

        /// Copy command to clipboard
        #[arg(long, short)]
        copy: bool,
    },
    /// Import a route
    Import {
        /// Path to route file
        path: PathBuf,

        /// Local address to listen on
        #[arg(long, short)]
        address: Option<SocketAddr>,

        /// Path name
        #[arg(long, short)]
        name: Option<String>,
    },
    /// Export a route
    #[command(group(
        ArgGroup::new("protocol")
            .args(["tcp", "udp"])
            .required(true)
            .multiple(true)
    ))]
    Export {
        /// Local address to share
        address: SocketAddr,

        /// Share TCP
        #[arg(long, short = 't')]
        tcp: bool,

        /// Share UDP
        #[arg(long, short = 'u')]
        udp: bool,

        /// Authentication
        #[arg(long, short)]
        auth: Option<String>,

        /// Set ID
        #[arg(long, short)]
        id: Option<String>,

        /// Set name
        #[arg(long, short)]
        name: Option<String>,

        /// Local address for client to listen on
        #[arg(long, short)]
        local_addr: Option<SocketAddr>,

        /// Output route path
        to: Option<PathBuf>,
    },
}
