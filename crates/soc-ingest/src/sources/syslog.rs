//! Syslog receiver over UDP or TCP (newline framed).
//!
//! Syslog senders do not repeat what was not stored and often cannot be told,
//! so the listener outlives errors: events the WAL refuses are held and sent
//! again, and a failed receive or accept is tried again. What one sender can
//! make it hold is limited (line length, connections, idle time).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Instant;

use super::{Batcher, FLUSH_EVERY, Times};
use crate::parsers::Parser;
use crate::parsers::zone::{self, Zone};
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
    /// Longest TCP line; the rest of a longer one is dropped.
    #[serde(default = "default_max_line")]
    max_line_bytes: usize,
    /// Most TCP connections at a time.
    #[serde(default = "default_max_connections")]
    max_connections: usize,
    /// Close a TCP connection after this long without data. 0: never.
    #[serde(default = "default_idle_timeout")]
    idle_timeout_secs: u64,
    #[serde(flatten)]
    times: Times,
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
fn default_max_line() -> usize {
    256 * 1024
}
fn default_max_connections() -> usize {
    1024
}
fn default_idle_timeout() -> u64 {
    3600
}

/// Wait after a failed receive or accept, so that an error that stays (too
/// many open files) does not spin.
const SOCKET_RETRY: Duration = Duration::from_millis(200);

/// Shortest time between two log lines about refused connections.
const REFUSED_LOG_EVERY: Duration = Duration::from_secs(60);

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
    max_line: usize,
    max_connections: usize,
    idle_timeout: Option<Duration>,
    zone: Option<Zone>,
    late_notices: bool,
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
                max_line: o.max_line_bytes.max(1),
                max_connections: o.max_connections.max(1),
                idle_timeout: (o.idle_timeout_secs > 0)
                    .then(|| Duration::from_secs(o.idle_timeout_secs)),
                zone: o.times.zone(&cfg.name)?,
                late_notices: o.times.late_notices,
                bound: std::sync::OnceLock::new(),
            }),
        })
    }

    /// The bound address, once `run` has started.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.bound.get().copied()
    }
}

/// Splits a byte stream into lines of at most `max` bytes.
struct LineBuffer {
    buf: Vec<u8>,
    max: usize,
    /// The current line was longer than `max`; its end is dropped.
    cut: bool,
}

impl LineBuffer {
    fn new(max: usize) -> Self {
        Self {
            buf: Vec::new(),
            max,
            cut: false,
        }
    }

    /// Takes bytes off `data` up to the end of a line, and returns that line
    /// and whether it was cut. `None` when `data` ran out before that.
    fn next(&mut self, data: &mut &[u8]) -> Option<(Vec<u8>, bool)> {
        let end = data.iter().position(|b| *b == b'\n');
        let part = &data[..end.unwrap_or(data.len())];
        let room = self.max - self.buf.len();
        self.cut |= part.len() > room;
        self.buf.extend_from_slice(&part[..part.len().min(room)]);
        *data = &data[end.map_or(data.len(), |e| e + 1)..];
        end.map(|_| self.rest())
    }

    /// What came after the last newline.
    fn rest(&mut self) -> (Vec<u8>, bool) {
        (std::mem::take(&mut self.buf), std::mem::take(&mut self.cut))
    }
}

impl Inner {
    /// Parses one line into `batch`. `cut`: the end of the line is missing.
    fn handle_line(
        &self,
        ctx: &SourceContext,
        peer: &str,
        line: &[u8],
        cut: bool,
        batch: &mut Batcher,
    ) {
        let line = String::from_utf8_lossy(line);
        let line = line.trim_end_matches(['\r', '\n', '\0']);
        if line.is_empty() {
            return;
        }
        ctx.metrics
            .bytes
            .fetch_add(line.len() as u64, Ordering::Relaxed);
        match zone::within(self.zone, || self.parser.parse(&self.name, line)) {
            Ok(mut events) => {
                for e in &mut events {
                    if e.device_hostname.is_none() {
                        e.device_hostname = Some(peer.to_string());
                    }
                    if cut
                        && let serde_json::Value::Object(extra) = e
                            .unmapped
                            .get_or_insert_with(|| serde_json::Value::Object(Default::default()))
                    {
                        extra.insert("truncated".into(), true.into());
                    }
                }
                batch.push(events, line.len())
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
                    let (n, peer) = match r {
                        Ok(r) => r,
                        Err(e) => {
                            self.socket_error(&ctx, "receive", &e).await;
                            continue;
                        }
                    };
                    let peer = peer.ip().to_string();
                    for line in buf[..n].split(|b| *b == b'\n') {
                        self.handle_line(&ctx, &peer, line, false, &mut batch);
                    }
                    if batch.is_full() {
                        batch.flush_until_stored(&ctx).await;
                    }
                }
                _ = tick.tick() => batch.flush_until_stored(&ctx).await,
                _ = ctx.shutdown.cancelled() => {
                    batch.flush_until_stored(&ctx).await;
                    return Ok(());
                }
            }
        }
    }

    /// Counts and logs a failed socket call, and waits before the next one.
    async fn socket_error(&self, ctx: &SourceContext, what: &str, e: &std::io::Error) {
        ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
        tracing::warn!(source = %self.name, error = %e, "syslog {what} failed; trying again");
        tokio::time::sleep(SOCKET_RETRY).await;
    }

    async fn run_tcp(self: Arc<Self>, ctx: SourceContext) -> Result<()> {
        let listener = TcpListener::bind(self.listen).await?;
        let addr = listener.local_addr()?;
        let _ = self.bound.set(addr);
        tracing::info!(source = %self.name, %addr, "syslog TCP listening");
        let mut conns = tokio::task::JoinSet::new();
        let mut refused_logged: Option<Instant> = None;
        loop {
            tokio::select! {
                r = listener.accept() => {
                    let (stream, peer) = match r {
                        Ok(r) => r,
                        Err(e) => {
                            self.socket_error(&ctx, "accept", &e).await;
                            continue;
                        }
                    };
                    // Forget the connections that ended.
                    while conns.try_join_next().is_some() {}
                    if conns.len() >= self.max_connections {
                        ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                        if refused_logged.is_none_or(|t| t.elapsed() >= REFUSED_LOG_EVERY) {
                            refused_logged = Some(Instant::now());
                            tracing::warn!(
                                source = %self.name, %peer, max_connections = self.max_connections,
                                "too many syslog TCP connections; closing new ones"
                            );
                        }
                        continue;
                    }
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
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        ctx: SourceContext,
    ) -> Result<()> {
        let peer = peer.ip().to_string();
        let mut chunk = vec![0u8; 8192];
        let mut lines = LineBuffer::new(self.max_line);
        let mut batch = Batcher::new(self.batch_size);
        let mut tick = tokio::time::interval(FLUSH_EVERY);
        let mut heard = Instant::now();
        // How it ended, and whether the sender had finished its last line.
        let (end, finished) = loop {
            let idle = async {
                match self.idle_timeout {
                    Some(t) => tokio::time::sleep_until(heard + t).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                // In this order: after a long wait for the WAL the connection
                // looks idle, and what came in meanwhile must be read first.
                biased;
                _ = ctx.shutdown.cancelled() => break (Ok(()), false),
                _ = tick.tick() => batch.flush_until_stored(&ctx).await,
                r = stream.read(&mut chunk) => match r {
                    Ok(0) => break (Ok(()), true),
                    Ok(n) => {
                        heard = Instant::now();
                        let mut data = &chunk[..n];
                        while let Some((line, cut)) = lines.next(&mut data) {
                            self.handle_line(&ctx, &peer, &line, cut, &mut batch);
                            if batch.is_full() {
                                batch.flush_until_stored(&ctx).await;
                            }
                        }
                    }
                    Err(e) => break (Err(e.into()), false),
                },
                _ = idle => {
                    tracing::debug!(source = %self.name, %peer, "closing an idle syslog TCP connection");
                    break (Ok(()), false);
                }
            }
        };
        // Keep what came in, whatever ended the connection.
        let (line, cut) = lines.rest();
        self.handle_line(&ctx, &peer, &line, cut || !finished, &mut batch);
        batch.flush_until_stored(&ctx).await;
        end
    }
}

#[async_trait]
impl Source for SyslogSource {
    fn name(&self) -> &str {
        &self.inner.name
    }

    async fn run(&self, mut ctx: SourceContext) -> Result<()> {
        if self.inner.late_notices {
            ctx.out = ctx.out.watching_late(&self.inner.name);
        }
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
        source_with(protocol, serde_json::json!({}))
    }

    fn source_with(protocol: &str, options: serde_json::Value) -> Arc<SyslogSource> {
        let mut cfg = serde_json::json!({
            "name": "sys", "type": "syslog", "listen": "127.0.0.1:0", "protocol": protocol,
            // The messages below have fixed times, long past.
            "late_notices": false
        });
        let more = options.as_object().unwrap().clone();
        cfg.as_object_mut().unwrap().extend(more);
        let cfg: SourceConfig = serde_json::from_value(cfg).unwrap();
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

    /// The source's own options about time: a BSD stamp in its zone, and a
    /// notice for a host that is days behind.
    #[tokio::test]
    async fn local_stamps_and_late_hosts() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), WalOptions::default()).unwrap();
        let ctx = SourceContext::for_test("sys", wal.clone());
        let src = source_with(
            "udp",
            serde_json::json!({"timezone": "Asia/Taipei", "late_notices": true}),
        );
        let (s2, c2) = (src.clone(), ctx.clone());
        let h = tokio::spawn(async move { s2.run(c2).await });
        let addr = addr_of(&src).await;
        let now = chrono::Utc::now();
        let stamp = |days: i64, hours: i64| {
            let t = now - chrono::Duration::days(days) + chrono::Duration::hours(hours);
            t.format("%b %e %H:%M:%S").to_string()
        };
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Taipei is eight hours ahead of UTC.
        let msg = format!(
            "<34>{} fw1 app: now\n<34>{} fw2 app: old\n",
            stamp(0, 8),
            stamp(30, 8)
        );
        sock.send_to(msg.as_bytes(), addr).await.unwrap();
        for _ in 0..200 {
            if wal.last_seq() >= 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        ctx.shutdown.cancel();
        h.await.unwrap().unwrap();
        let got: Vec<soc_schema::Event> = (wal.reader_from(1).next_batch(10).unwrap().iter())
            .map(|(_, p)| soc_schema::decode_event(p).unwrap())
            .collect();
        assert_eq!(got.len(), 3);
        assert!((now - got[0].time).num_seconds().abs() <= 1, "{:?}", got[0]);
        assert_eq!((now - got[1].time).num_days(), 30);
        assert_eq!(got[2].source_type, crate::LATE_EVENTS_TYPE);
        assert_eq!(got[2].device_hostname.as_deref(), Some("fw2"));

        let bad: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "sys", "type": "syslog", "listen": "127.0.0.1:0", "timezone": "Taipei"
        }))
        .unwrap();
        let e = crate::SourceRegistry::with_builtins()
            .build(&bad)
            .err()
            .unwrap();
        assert!(e.to_string().contains("unknown timezone"), "{e}");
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

    /// A running source and the WAL behind it.
    struct Running {
        dir: tempfile::TempDir,
        wal: Wal,
        ctx: SourceContext,
        addr: SocketAddr,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    impl Running {
        async fn start(protocol: &str, options: serde_json::Value) -> Self {
            let dir = tempfile::tempdir().unwrap();
            // Every write after the first starts a new segment file, so
            // moving the folder away makes writes fail.
            let wal = Wal::open(
                dir.path().join("wal"),
                WalOptions {
                    segment_bytes: 1,
                    sync: false,
                },
            )
            .unwrap();
            let ctx = SourceContext::for_test("sys", wal.clone());
            let src = source_with(protocol, options);
            let task = tokio::spawn({
                let (src, ctx) = (src.clone(), ctx.clone());
                async move { src.run(ctx).await }
            });
            let addr = addr_of(&src).await;
            Self {
                dir,
                wal,
                ctx,
                addr,
                task,
            }
        }

        fn move_wal(&self, from: &str, to: &str) {
            std::fs::rename(self.dir.path().join(from), self.dir.path().join(to)).unwrap();
        }

        async fn until(&self, what: &str, f: impl Fn(&Self) -> bool) {
            for _ in 0..1000 {
                if f(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            panic!("not within 10 s: {what}");
        }

        async fn stored(&self, n: u64) {
            self.until(&format!("{n} events stored"), |r| r.wal.last_seq() >= n)
                .await;
        }

        fn events(&self) -> Vec<soc_schema::Event> {
            self.wal
                .reader()
                .next_batch(1000)
                .unwrap()
                .iter()
                .map(|(_, p)| soc_schema::decode_event(p).unwrap())
                .collect()
        }

        fn messages(&self) -> Vec<String> {
            self.events()
                .into_iter()
                .filter_map(|e| e.message)
                .collect()
        }

        async fn stop(self) {
            self.ctx.shutdown.cancel();
            self.task.await.unwrap().unwrap();
        }
    }

    fn line(msg: &str) -> String {
        format!("<13>Nov 26 10:00:00 host1 app: {msg}\n")
    }

    /// Regression: one failed write ended the source until the server was
    /// restarted, and the events being written were lost.
    #[tokio::test]
    async fn events_the_wal_refuses_are_stored_once_it_takes_them() {
        for protocol in ["udp", "tcp"] {
            let r = Running::start(protocol, serde_json::json!({})).await;
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut tcp = match protocol {
                "tcp" => Some(tokio::net::TcpStream::connect(r.addr).await.unwrap()),
                _ => None,
            };
            let mut send = async |msg: &str| match &mut tcp {
                Some(s) => s.write_all(line(msg).as_bytes()).await.unwrap(),
                None => {
                    udp.send_to(line(msg).as_bytes(), r.addr).await.unwrap();
                }
            };
            send("one").await;
            r.stored(1).await;
            r.move_wal("wal", "away");
            send("two").await;
            r.until("a failed write", |r| {
                r.ctx.metrics.errors.load(Ordering::Relaxed) > 0
            })
            .await;
            send("three").await;
            r.move_wal("away", "wal");
            r.stored(3).await;
            assert_eq!(r.messages(), ["one", "two", "three"], "{protocol}");
            r.stop().await;
        }
    }

    /// Health can tell that a source waits for the WAL, and a shutdown does
    /// not wait for it.
    #[tokio::test]
    async fn a_stalled_source_says_so_and_stops() {
        let r = Running::start("udp", serde_json::json!({})).await;
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(line("one").as_bytes(), r.addr).await.unwrap();
        r.stored(1).await;
        r.move_wal("wal", "away");
        s.send_to(line("two").as_bytes(), r.addr).await.unwrap();
        let stalled = |r: &Running| r.ctx.metrics.stalled.load(Ordering::Relaxed);
        r.until("stalled", stalled).await;
        r.move_wal("away", "wal");
        r.until("not stalled", |r| !stalled(r)).await;
        r.move_wal("wal", "away");
        s.send_to(line("three").as_bytes(), r.addr).await.unwrap();
        r.until("stalled", stalled).await;
        tokio::time::timeout(Duration::from_secs(5), r.stop())
            .await
            .expect("stops while the WAL refuses writes");
    }

    /// Regression: a line had no maximum length, so a sender that never sent
    /// a newline used up memory.
    #[tokio::test]
    async fn a_long_tcp_line_is_cut_and_marked() {
        let r = Running::start("tcp", serde_json::json!({ "max_line_bytes": 100 })).await;
        let mut s = tokio::net::TcpStream::connect(r.addr).await.unwrap();
        let long = line(&"x".repeat(100_000));
        s.write_all(long.as_bytes()).await.unwrap();
        s.write_all(line("next").as_bytes()).await.unwrap();
        r.stored(2).await;
        let events = r.events();
        assert_eq!(events[0].raw_data.as_deref(), Some(&long[..100]));
        assert_eq!(events[0].unmapped.as_ref().unwrap()["truncated"], true);
        assert_eq!(events[1].message.as_deref(), Some("next"));
        assert!(events[1].unmapped.as_ref().unwrap()["truncated"].is_null());
        r.stop().await;
    }

    /// Regression: one byte that is not UTF-8 closed the TCP connection, and
    /// the lines before it that were not stored yet were lost.
    #[tokio::test]
    async fn bytes_that_are_not_utf8_do_not_close_the_connection() {
        let r = Running::start("tcp", serde_json::json!({})).await;
        let mut s = tokio::net::TcpStream::connect(r.addr).await.unwrap();
        let mut bytes = line("before").into_bytes();
        bytes.extend(b"<13>Nov 26 10:00:00 host1 app: bad \xff byte\n");
        bytes.extend(line("after").into_bytes());
        // The last line has no newline when the sender closes.
        bytes.extend(line("last").trim_end().as_bytes());
        s.write_all(&bytes).await.unwrap();
        drop(s);
        r.stored(4).await;
        assert_eq!(
            r.messages(),
            ["before", "bad \u{fffd} byte", "after", "last"]
        );
        r.stop().await;
    }

    #[tokio::test]
    async fn tcp_connections_are_limited() {
        let r = Running::start("tcp", serde_json::json!({ "max_connections": 1 })).await;
        let mut first = tokio::net::TcpStream::connect(r.addr).await.unwrap();
        first.write_all(line("first").as_bytes()).await.unwrap();
        r.stored(1).await;
        let mut second = tokio::net::TcpStream::connect(r.addr).await.unwrap();
        let mut buf = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), second.read(&mut buf)).await;
        assert_eq!(closed.expect("closed").unwrap(), 0);
        // The first one still works, and its end makes room.
        first.write_all(line("again").as_bytes()).await.unwrap();
        r.stored(2).await;
        drop(first);
        for _ in 0..100 {
            let mut s = tokio::net::TcpStream::connect(r.addr).await.unwrap();
            let _ = s.write_all(line("third").as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            if r.wal.last_seq() >= 3 {
                break;
            }
        }
        assert_eq!(r.messages()[..3], ["first", "again", "third"]);
        r.stop().await;
    }

    #[tokio::test]
    async fn idle_tcp_connections_are_closed() {
        let r = Running::start("tcp", serde_json::json!({ "idle_timeout_secs": 1 })).await;
        let mut s = tokio::net::TcpStream::connect(r.addr).await.unwrap();
        s.write_all(b"<13>Nov 26 10:00:00 host1 app: half")
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await;
        assert_eq!(closed.expect("closed").unwrap(), 0);
        // The line it had begun is kept, marked as not whole.
        r.stored(1).await;
        assert_eq!(r.messages(), ["half"]);
        assert_eq!(r.events()[0].unmapped.as_ref().unwrap()["truncated"], true);
        r.stop().await;
    }

    #[test]
    fn lines_are_the_same_however_the_bytes_arrive() {
        let input = b"one\n\ntwo\r\n123456789\nend";
        let want: Vec<(&[u8], bool)> = vec![
            (b"one", false),
            (b"", false),
            (b"two\r", false),
            (b"12345678", true),
        ];
        for size in 1..=input.len() {
            let mut lines = LineBuffer::new(8);
            let mut got = Vec::new();
            for mut part in input.chunks(size) {
                while let Some(l) = lines.next(&mut part) {
                    got.push(l);
                }
            }
            let got_ref: Vec<_> = got.iter().map(|(l, c)| (l.as_slice(), *c)).collect();
            assert_eq!(got_ref, want, "chunks of {size}");
            assert_eq!(lines.rest(), (b"end".to_vec(), false));
        }
    }
}
