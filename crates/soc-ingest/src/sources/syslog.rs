//! Syslog receiver over UDP or TCP (newline framed).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::{TcpListener, UdpSocket};

use super::{Batcher, FLUSH_EVERY};
use crate::parsers::Parser;
use crate::registry::{BuildEnv, SourceConfig};
use crate::{IngestError, Result, Source, SourceContext};

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
}

#[derive(Debug, Deserialize)]
struct Options {
    listen: String,
    #[serde(default = "default_protocol")]
    protocol: Protocol,
    #[serde(default = "default_parser")]
    parser: String,
    #[serde(default = "default_batch")]
    batch_size: usize,
}

fn default_protocol() -> Protocol {
    Protocol::Udp
}
fn default_parser() -> String {
    "syslog".into()
}
fn default_batch() -> usize {
    500
}

/// Syslog source.
pub struct SyslogSource {
    inner: Arc<Inner>,
}

struct Inner {
    name: String,
    listen: SocketAddr,
    protocol: Protocol,
    parser: Arc<dyn Parser>,
    batch_size: usize,
    /// Set once bound, so tests can listen on port 0.
    bound: std::sync::OnceLock<SocketAddr>,
}

pub(crate) fn build(cfg: &SourceConfig, env: &BuildEnv) -> Result<Arc<dyn Source>> {
    Ok(Arc::new(SyslogSource::from_config(cfg, env)?))
}

impl SyslogSource {
    pub fn from_config(cfg: &SourceConfig, env: &BuildEnv) -> Result<Self> {
        let o: Options = cfg.options()?;
        let listen = o
            .listen
            .parse()
            .map_err(|e| IngestError::Config(format!("source {}: listen: {e}", cfg.name)))?;
        let parser = env.parsers.get(&o.parser).ok_or_else(|| {
            IngestError::Config(format!("source {}: unknown parser {}", cfg.name, o.parser))
        })?;
        Ok(Self {
            inner: Arc::new(Inner {
                name: cfg.name.clone(),
                listen,
                protocol: o.protocol,
                parser,
                batch_size: o.batch_size.max(1),
                bound: std::sync::OnceLock::new(),
            }),
        })
    }

    /// The bound address, once `run` has started.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.bound.get().copied()
    }
}

impl Inner {
    fn handle_line(&self, ctx: &SourceContext, peer: &str, line: &str, batch: &mut Batcher) {
        let line = line.trim_end_matches(['\r', '\n', '\0']);
        if line.is_empty() {
            return;
        }
        ctx.metrics
            .bytes
            .fetch_add(line.len() as u64, Ordering::Relaxed);
        match self.parser.parse(&self.name, line) {
            Ok(mut events) => {
                for e in &mut events {
                    if e.device_hostname.is_none() {
                        e.device_hostname = Some(peer.to_string());
                    }
                }
                batch.push(events)
            }
            Err(err) => ctx.parse_failed(peer, &err.0, line),
        }
    }

    async fn run_udp(&self, ctx: SourceContext) -> Result<()> {
        let sock = UdpSocket::bind(self.listen).await?;
        let addr = sock.local_addr()?;
        let _ = self.bound.set(addr);
        tracing::info!(source = %self.name, %addr, "syslog UDP listening");
        let mut buf = vec![0u8; 65536];
        let mut batch = Batcher::new(self.batch_size);
        let mut tick = tokio::time::interval(FLUSH_EVERY);
        loop {
            tokio::select! {
                r = sock.recv_from(&mut buf) => {
                    let (n, peer) = r?;
                    let text = String::from_utf8_lossy(&buf[..n]);
                    let peer = peer.ip().to_string();
                    for line in text.split('\n') {
                        self.handle_line(&ctx, &peer, line, &mut batch);
                    }
                    if batch.is_full() {
                        batch.flush(&ctx).await?;
                    }
                }
                _ = tick.tick() => batch.flush(&ctx).await?,
                _ = ctx.shutdown.cancelled() => {
                    batch.flush(&ctx).await?;
                    return Ok(());
                }
            }
        }
    }

    async fn run_tcp(self: Arc<Self>, ctx: SourceContext) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        let addr = listener.local_addr()?;
        let _ = self.bound.set(addr);
        tracing::info!(source = %self.name, %addr, "syslog TCP listening");
        let mut conns = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                r = listener.accept() => {
                    let (stream, peer) = r?;
                    let this = self.clone();
                    let ctx = ctx.clone();
                    conns.spawn(async move {
                        if let Err(e) = this.serve_tcp(stream, peer, ctx).await {
                            tracing::warn!(error = %e, %peer, "syslog TCP connection ended");
                        }
                    });
                }
                _ = ctx.shutdown.cancelled() => {
                    // Connections flush their batches on shutdown.
                    while conns.join_next().await.is_some() {}
                    return Ok(());
                }
            }
        }
    }

    async fn serve_tcp(
        &self,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        ctx: SourceContext,
    ) -> Result<()> {
        let peer = peer.ip().to_string();
        let mut lines = BufReader::new(stream).lines();
        let mut batch = Batcher::new(self.batch_size);
        let mut tick = tokio::time::interval(FLUSH_EVERY);
        loop {
            tokio::select! {
                line = lines.next_line() => match line? {
                    Some(l) => {
                        self.handle_line(&ctx, &peer, &l, &mut batch);
                        if batch.is_full() {
                            batch.flush(&ctx).await?;
                        }
                    }
                    None => return batch.flush(&ctx).await,
                },
                _ = tick.tick() => batch.flush(&ctx).await?,
                _ = ctx.shutdown.cancelled() => return batch.flush(&ctx).await,
            }
        }
    }
}

#[async_trait]
impl Source for SyslogSource {
    fn name(&self) -> &str {
        &self.inner.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        match self.inner.protocol {
            Protocol::Udp => self.inner.run_udp(ctx).await,
            Protocol::Tcp => self.inner.clone().run_tcp(ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soc_wal::{Wal, WalOptions};
    use tokio::io::AsyncWriteExt;

    fn source(protocol: &str) -> Arc<SyslogSource> {
        let cfg: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "sys", "type": "syslog", "listen": "127.0.0.1:0", "protocol": protocol
        }))
        .unwrap();
        let env = BuildEnv {
            parsers: crate::parsers::ParserRegistry::with_builtins(),
            http: Default::default(),
            mcp: Default::default(),
        };
        Arc::new(SyslogSource::from_config(&cfg, &env).unwrap())
    }

    async fn addr_of(s: &SyslogSource) -> SocketAddr {
        for _ in 0..200 {
            if let Some(a) = s.local_addr() {
                return a;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("not bound");
    }

    async fn run_and_send(
        protocol: &str,
        send: impl AsyncFnOnce(SocketAddr),
    ) -> (Wal, SourceContext) {
        let dir = tempfile::tempdir().unwrap().keep();
        let wal = Wal::open(
            &dir,
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        let ctx = SourceContext::for_test("sys", wal.clone());
        let src = source(protocol);
        let c2 = ctx.clone();
        let s2 = src.clone();
        let h = tokio::spawn(async move { s2.run(c2).await });
        let addr = addr_of(&src).await;
        send(addr).await;
        for _ in 0..200 {
            if wal.last_seq() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        ctx.shutdown.cancel();
        h.await.unwrap().unwrap();
        (wal, ctx)
    }

    #[tokio::test]
    async fn receives_udp() {
        let (wal, ctx) = run_and_send("udp", async |addr| {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.send_to(b"<13>Nov 26 10:00:00 host1 app: hello", addr)
                .await
                .unwrap();
            s.send_to(b"<14>1 2026-11-26T10:00:00Z host2 app - - - world", addr)
                .await
                .unwrap();
            s.send_to(b"garbage", addr).await.unwrap();
        })
        .await;
        assert_eq!(wal.last_seq(), 2);
        assert_eq!(ctx.dead_letter.count(), 1);
    }

    #[tokio::test]
    async fn receives_tcp() {
        let (wal, _) = run_and_send("tcp", async |addr| {
            let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
            s.write_all(
                b"<13>Nov 26 10:00:00 host1 app: one\n<13>Nov 26 10:00:01 host1 app: two\n",
            )
            .await
            .unwrap();
            s.shutdown().await.unwrap();
        })
        .await;
        assert_eq!(wal.last_seq(), 2);
    }
}
