//! Synchronous lifecycle for embedding a board in a test or launcher.
use crate::{replica, server};
use anyhow::{Context, Result};
use std::{path::Path, sync::mpsc, thread};
use tokio::sync::oneshot;

pub struct ThreadedServer {
    pub url: String,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<Result<()>>>,
}
impl ThreadedServer {
    /// Open an initialized board on an ephemeral loopback port.
    pub fn start(dir: impl AsRef<Path>) -> Result<Self> {
        Self::bind(dir, "127.0.0.1", 0, None)
    }
    pub fn bind(
        dir: impl AsRef<Path>,
        host: &str,
        port: u16,
        replica: Option<replica::State>,
    ) -> Result<Self> {
        let dir = dir.as_ref().to_owned();
        let host = host.to_owned();
        let (stop, rx) = oneshot::channel();
        let (ready, started) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("msgboard-server".into())
            .spawn(move || {
                tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()?
                    .block_on(async move {
                        let listener = tokio::net::TcpListener::bind((host, port)).await?;
                        server::serve_listener(
                            &dir,
                            listener,
                            replica,
                            false,
                            async move {
                                let _ = rx.await;
                            },
                            Some(ready),
                        )
                        .await
                    })
            })?;
        let mut server = Self {
            url: String::new(),
            stop: Some(stop),
            thread: Some(worker),
        };
        match started.recv() {
            Ok(url) => server.url = url,
            Err(e) => {
                server.stop()?;
                return Err(e).context("board failed to start");
            }
        }
        Ok(server)
    }
    /// Wait for ongoing writes and the optional final replica snapshot.
    pub fn stop(&mut self) -> Result<()> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(worker) = self.thread.take() {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("board thread panicked"))??;
        }
        Ok(())
    }
}
impl Drop for ThreadedServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
