//! Command-line interface.

use std::path::PathBuf;

use clap::Parser;

/// OhMyRASP host daemon — ingests Java-agent events, forwards them to the
/// cloud control plane, and serves a local single-host console.
#[derive(Debug, Parser)]
#[command(name = "ohmyrasp-daemon", version, about, long_about = None)]
pub struct Cli {
    /// Path to a TOML config file (defaults to ./ohmyrasp-daemon.toml if present).
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Override the agent event spool file to tail.
    #[arg(long, value_name = "FILE")]
    pub spool: Option<PathBuf>,

    /// Override the control file the daemon writes for the agent to poll.
    #[arg(long, value_name = "FILE")]
    pub control: Option<PathBuf>,

    /// Mode written to the control file when none exists yet: off, monitor or
    /// block (default monitor). An existing control file keeps its mode.
    #[arg(long, value_name = "MODE")]
    pub default_mode: Option<String>,

    /// Override the console TCP bind address (e.g. 127.0.0.1:7070, or "none" to disable TCP).
    #[arg(long, value_name = "ADDR")]
    pub console_bind: Option<String>,

    /// Optional Unix Domain Socket path for the local console (allows disabling TCP).
    #[arg(long, value_name = "FILE")]
    pub console_unix_socket: Option<PathBuf>,

    /// Path to a file containing the console Bearer auth token.
    #[arg(long, value_name = "FILE")]
    pub console_token_file: Option<PathBuf>,

    /// Disable Bearer authentication on the TCP console (UNSAFE; for local demos only).
    #[arg(long)]
    pub insecure_no_auth: bool,

    /// Cloud control-plane base URL; implies --cloud.
    #[arg(long, value_name = "URL")]
    pub backend_url: Option<String>,

    /// Enable the cloud uplink (requires app_id/app_secret/environment_id).
    #[arg(long)]
    pub cloud: bool,

    /// Replay the entire existing spool file on startup instead of tailing
    /// from the current end-of-file.
    #[arg(long)]
    pub from_start: bool,

    /// Evaluate-only loopback TCP bind for the semantic decision model broker
    /// (default 127.0.0.1:19801, or "none" to disable).
    #[arg(long, value_name = "ADDR")]
    pub decision_bind: Option<String>,

    /// Optional Unix Domain Socket path for the evaluate-only semantic decision broker.
    #[arg(long, value_name = "FILE")]
    pub decision_unix_socket: Option<PathBuf>,

    /// Optional path for the daemon-owned semantic broker bootstrap file (`decision-broker.json`).
    #[arg(long, value_name = "FILE")]
    pub decision_bootstrap: Option<PathBuf>,

    /// Enable the optional semantic decision model broker (default off).
    #[arg(long)]
    pub decision_enabled: bool,

    /// Semantic decision model provider: jev (default), openai_decisions, generic_http, or openai_compatible.
    #[arg(long, value_name = "PROVIDER")]
    pub decision_provider: Option<String>,

    /// Upstream semantic decision model HTTP/HTTPS endpoint URL.
    #[arg(long, value_name = "URL")]
    pub decision_endpoint: Option<String>,

    /// Upstream semantic decision model name (e.g. jev-latest).
    #[arg(long, value_name = "MODEL")]
    pub decision_model: Option<String>,
}

impl Cli {
    pub fn parse_args() -> Self {
        Cli::parse()
    }
}
