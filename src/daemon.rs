use crate::{
    cli::Cli,
    ipc::{self, Message},
    load_config,
    net::Network,
};
use color_eyre::eyre::{Context, ContextCompat};
use daemon_kit::{Daemon, DaemonConfig, DaemonError};
use std::{
    env, fs,
    path::{Path, PathBuf},
};
use tokio::{pin, runtime::Runtime, select, signal};

pub fn state_dir() -> color_eyre::Result<PathBuf> {
    Ok(env::home_dir()
        .context("Failed to get home directory")?
        .join(".config")
        .join("ihnet2"))
}

pub fn start(cli: Cli, foreground: bool) -> color_eyre::Result<()> {
    let state_dir = state_dir()?;
    prepare_state_dir(&state_dir)?;

    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_dir.join("daemon.lock"))?;
    lock.try_lock()
        .wrap_err("Could not lock daemon state (is IHNET2 already running?)")?;

    let config = DaemonConfig::new("ihnet2")
        .pid_dir(&state_dir)
        .log_file(state_dir.join("ihnet2.log"));

    Daemon::new(config).start(foreground, move || {
        let result = Runtime::new()
            .map_err(color_eyre::Report::from)
            .and_then(|runtime| runtime.block_on(run(&cli, &state_dir)));

        #[cfg(unix)]
        if !foreground {
            daemon_kit::PidFile::new(state_dir.join("ihnet2.pid")).remove();
        }
        result.map_err(|err| DaemonError::Service(format!("{err:#}")))
    })?;
    Ok(())
}

#[cfg(unix)]
fn prepare_state_dir(path: &Path) -> color_eyre::Result<()> {
    use color_eyre::eyre::ensure;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "Daemon state directory must be private: {}",
        path.display()
    );
    Ok(())
}

#[cfg(windows)]
fn prepare_state_dir(path: &Path) -> color_eyre::Result<()> {
    Ok(fs::create_dir_all(path)?)
}

async fn run(cli: &Cli, state_dir: &Path) -> color_eyre::Result<()> {
    let shutdown = shutdown_signal()?;
    pin!(shutdown);
    let listener = ipc::listen(state_dir)?;
    let mut network = Some(Network::start(load_config(cli).await?).await?);
    tracing::info!("Daemon ready");

    let result = loop {
        let request = select! {
            result = &mut shutdown => break result.map_err(Into::into),
            request = ipc::receive(&listener) => request,
        };
        let (message, connection) = match request {
            Ok(request) => request,
            Err(err) => break Err(err),
        };
        let result = match message {
            Message::Down => stop(&mut network).await,
            Message::Restart => restart(cli, &mut network).await,
        };
        if let Err(err) = ipc::respond(connection, result).await {
            tracing::warn!("IPC response failed: {err:#}");
        }
        if matches!(message, Message::Down) {
            break Ok(());
        }
    };

    tracing::info!("Quitting...");
    let stopped = stop(&mut network).await;
    result.and(stopped)
}

async fn restart(cli: &Cli, network: &mut Option<Network>) -> color_eyre::Result<()> {
    let config = load_config(cli).await?;
    config.key().context("Invalid identity")?;
    stop(network).await?;
    *network = Some(Network::start(config).await?);
    Ok(())
}

async fn stop(network: &mut Option<Network>) -> color_eyre::Result<()> {
    if let Some(network) = network.take() {
        network.shutdown().await?;
    }
    Ok(())
}

#[cfg(unix)]
fn shutdown_signal() -> std::io::Result<impl Future<Output = std::io::Result<()>>> {
    let mut interrupt = signal::unix::signal(signal::unix::SignalKind::interrupt())?;
    let mut terminate = signal::unix::signal(signal::unix::SignalKind::terminate())?;
    Ok(async move {
        select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        Ok(())
    })
}

#[cfg(windows)]
fn shutdown_signal() -> std::io::Result<impl Future<Output = std::io::Result<()>>> {
    Ok(signal::ctrl_c())
}
