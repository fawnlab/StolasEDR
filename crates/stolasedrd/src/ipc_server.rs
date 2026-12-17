//! Control socket served to the `stolasedr` CLI.

use std::{fs, io, os::unix::fs::PermissionsExt, path::Path, sync::Arc, time::Duration};

use anyhow::{bail, Context, Result};
use stolasedr_core::{
    events,
    ipc::{read_message, write_message, IpcError, Request, Response},
    VERSION,
};
use tokio::{
    io::BufReader,
    net::{UnixListener, UnixStream},
};
use tracing::{debug, warn};

use crate::daemon::Daemon;

/// Idle connections are closed after this long without a request.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Creates the control socket, replacing a stale one left by a crash.
pub async fn bind(path: &Path) -> Result<UnixListener> {
    if let Some(dir) = path.parent() {
        tokio::fs::create_dir_all(dir)
            .await
            .with_context(|| format!("creating {}", dir.display()))?;
    }

    match UnixStream::connect(path).await {
        Ok(_) => bail!(
            "another stolasedrd instance is already listening on {}",
            path.display()
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            // The file exists but nobody is listening: a leftover socket.
            fs::remove_file(path)
                .with_context(|| format!("removing stale socket {}", path.display()))?;
        }
    }

    let listener =
        UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
    // The runtime directory is already root-only under systemd; restricting
    // the socket itself is defence in depth, and peers are checked as well.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restricting permissions of {}", path.display()))?;
    Ok(listener)
}

/// Accepts connections forever. Cancelled by aborting the task.
pub async fn serve(listener: UnixListener, daemon: Arc<Daemon>) {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move {
                    if let Err(e) = handle_connection(stream, daemon).await {
                        debug!("control connection closed with error: {e}");
                    }
                });
            }
            Err(e) => {
                warn!("failed to accept control connection: {e}");
                // Avoid a hot loop on persistent errors such as EMFILE.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

pub fn cleanup(path: &Path) {
    if let Err(e) = fs::remove_file(path) {
        if e.kind() != io::ErrorKind::NotFound {
            warn!("failed to remove control socket {}: {e}", path.display());
        }
    }
}

async fn handle_connection(stream: UnixStream, daemon: Arc<Daemon>) -> Result<(), IpcError> {
    let peer = stream.peer_cred()?;
    let (read_half, mut write_half) = stream.into_split();

    if !is_authorized(peer.uid()) {
        warn!(uid = peer.uid(), pid = ?peer.pid(), "rejected control connection from unprivileged user");
        let denied = Response::Error {
            message: "permission denied: run as root (sudo)".to_owned(),
        };
        return write_message(&mut write_half, &denied).await;
    }

    let mut reader = BufReader::new(read_half);
    loop {
        let request =
            match tokio::time::timeout(IDLE_TIMEOUT, read_message::<Request, _>(&mut reader)).await
            {
                Ok(Ok(Some(request))) => request,
                Ok(Ok(None)) | Err(_) => return Ok(()),
                Ok(Err(e)) => {
                    let response = Response::Error {
                        message: e.to_string(),
                    };
                    let _ = write_message(&mut write_half, &response).await;
                    return Err(e);
                }
            };
        debug!(?request, "control request");
        let response = dispatch(request, &daemon).await;
        write_message(&mut write_half, &response).await?;
    }
}

/// Root is always allowed. The daemon's own user is allowed too, which only
/// matters for unprivileged development runs.
fn is_authorized(uid: u32) -> bool {
    uid == 0 || uid == nix::unistd::geteuid().as_raw()
}

async fn dispatch(request: Request, daemon: &Arc<Daemon>) -> Response {
    match request {
        Request::Ping => Response::Pong {
            version: VERSION.to_owned(),
        },
        Request::Status => Response::Status(daemon.status()),
        Request::ReloadConfig => match daemon.reload() {
            Ok(()) => Response::Ok {
                message: "configuration reloaded".to_owned(),
            },
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        },
        Request::TestAlert => {
            let alert = events::test_alert(&daemon.config());
            match daemon.notifier().send_test(&alert).await {
                Ok(()) => Response::Ok {
                    message: "test alert delivered to Telegram".to_owned(),
                },
                Err(message) => Response::Error { message },
            }
        }
        Request::Events { limit } => Response::Events {
            events: daemon.notifier().recent_events(limit.min(500)),
        },
        Request::ScanNow => {
            daemon.request_scan();
            Response::Ok {
                message:
                    "full file scan started; findings arrive as alerts and in `stolasedr events`"
                        .to_owned(),
            }
        }
        Request::SendReport => {
            let text = crate::report::build(daemon, false, false).await;
            if daemon.notifier().telegram_enabled() {
                if let Err(e) = daemon.notifier().send_text(&text).await {
                    return Response::Error {
                        message: format!("report built but not delivered: {e}"),
                    };
                }
            }
            Response::Ok { message: text }
        }
        Request::Api { request } => Response::Api {
            response: crate::api::handle(daemon, request, stolasedr_core::api::Origin::Cli).await,
        },
        Request::ReloadRules => Response::Ok {
            message: daemon.reload_rules(),
        },
    }
}
