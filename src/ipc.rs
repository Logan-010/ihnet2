use color_eyre::eyre::{Context, ContextCompat, bail};
use futures_util::{SinkExt, StreamExt};
use interprocess::local_socket::{
    ListenerOptions, Name,
    prelude::*,
    tokio::{Listener, Stream, prelude::*},
};
use serde::{Deserialize, Serialize};
use std::{path::Path, time::Duration};
use tokio::time::timeout;
use tokio_util::codec::{Framed, LengthDelimitedCodec};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
type Connection = Framed<Stream, LengthDelimitedCodec>;

#[cfg(unix)]
fn socket_name(state_dir: &Path) -> color_eyre::Result<Name<'static>> {
    use interprocess::local_socket::GenericFilePath;

    Ok(state_dir
        .join("ihnet2.sock")
        .to_fs_name::<GenericFilePath>()?)
}

#[cfg(windows)]
fn socket_name(_state_dir: &Path) -> color_eyre::Result<Name<'static>> {
    use interprocess::local_socket::GenericNamespaced;

    let domain = std::env::var("USERDOMAIN")?;
    let user = std::env::var("USERNAME")?;
    Ok(format!("ihnet2-{domain}-{user}.sock").to_ns_name::<GenericNamespaced>()?)
}

pub fn listen(state_dir: &Path) -> color_eyre::Result<Listener> {
    #[cfg(unix)]
    {
        use std::{fs, io::ErrorKind, os::unix::fs::FileTypeExt};

        // The daemon holds the startup lock for this directory, so an existing
        // socket belongs to a previous instance that couldn't remove it.
        let path = state_dir.join("ihnet2.sock");
        match fs::symlink_metadata(&path) {
            Ok(entry) if entry.file_type().is_socket() => fs::remove_file(&path)?,
            Ok(_) => bail!("IPC path is not a socket: {}", path.display()),
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    let options = ListenerOptions::new().name(socket_name(state_dir)?);

    #[cfg(windows)]
    let options = {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        use widestring::u16cstr;

        options.security_descriptor(SecurityDescriptor::deserialize(u16cstr!(
            "D:P(A;;GA;;;OW)(A;;GA;;;SY)"
        ))?)
    };

    options
        .create_tokio()
        .wrap_err("Could not listen for daemon commands")
}

#[derive(Serialize, Deserialize)]
pub enum Message {
    Down,
    Restart,
}

#[derive(Serialize, Deserialize)]
enum Response {
    Ok,
    Error(String),
}

pub async fn send(state_dir: &Path, msg: Message) -> color_eyre::Result<()> {
    let conn = timeout(IO_TIMEOUT, Stream::connect(socket_name(state_dir)?))
        .await
        .wrap_err("Timed out connecting to the IHNET2 daemon")?
        .wrap_err("Could not connect to the IHNET2 daemon")?;
    let mut stream = Framed::new(conn, LengthDelimitedCodec::new());
    let bytes = postcard::to_stdvec(&msg)?;
    timeout(IO_TIMEOUT, stream.send(bytes.as_slice())).await??;

    let bytes = timeout(Duration::from_secs(30), stream.next())
        .await
        .wrap_err("Timed out waiting for the IHNET2 daemon")?
        .context("Daemon closed the connection without replying")??;
    match postcard::from_bytes(&bytes)? {
        Response::Ok => Ok(()),
        Response::Error(error) => bail!("Daemon command failed: {error}"),
    }
}

pub async fn receive(listener: &Listener) -> color_eyre::Result<(Message, Connection)> {
    loop {
        let conn = listener.accept().await.wrap_err("IPC accept failed")?;
        let mut stream = Framed::new(conn, LengthDelimitedCodec::new());
        let message = async {
            let bytes = timeout(IO_TIMEOUT, stream.next())
                .await?
                .context("Connection closed without a command")??;
            Ok::<Message, color_eyre::Report>(postcard::from_bytes(&bytes)?)
        }
        .await;
        match message {
            Ok(message) => return Ok((message, stream)),
            Err(err) => tracing::warn!("IPC request failed: {err:#}"),
        }
    }
}

pub async fn respond(
    mut stream: Connection,
    result: color_eyre::Result<()>,
) -> color_eyre::Result<()> {
    let response = match result {
        Ok(()) => Response::Ok,
        Err(err) => {
            tracing::error!("Daemon command failed: {err:#}");
            Response::Error(format!("{err:#}"))
        }
    };
    let bytes = postcard::to_stdvec(&response)?;
    timeout(IO_TIMEOUT, stream.send(bytes.as_slice())).await??;
    Ok(())
}
