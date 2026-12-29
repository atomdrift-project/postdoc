//! ClamAV, through clamd over a local Unix socket (Unix) or TCP loopback
//! (Windows, or Unix when configured with `TCPSocket`).
//!
//! The bytes are streamed (`INSTREAM`) rather than named by path, so the
//! daemon needs no access to this process's files and the same call serves a
//! download held in memory. clamd keeps its signature database loaded, which
//! `clamscan` would reload, for tens of seconds, on every sample.
//!
//! Only file types where ClamAV's rules have real coverage are sent to clamd:
//! native executables, Office/PDF/CHM documents, and binary-carrying archives
//! and installers. Source files, configs, media and source-package ecosystems
//! are skipped without touching the socket.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, BufWriter, Cursor, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Result;
use serde_json::{Value, json};

use super::{Input, MAX_ERROR, failed};
use crate::bounded;

/// clamd configurations, in the places each platform's package puts them.
#[cfg(unix)]
const CONFIGS: [&str; 6] = [
    "/etc/clamav/clamd.conf",
    "/etc/clamd.d/scan.conf",
    "/etc/clamd.conf",
    "/usr/local/etc/clamd.conf",
    "/opt/homebrew/etc/clamav/clamd.conf",
    "/usr/local/etc/clamav/clamd.conf",
];

/// Where packaged clamds put their socket, for a configuration that is not
/// in one of [`CONFIGS`].
#[cfg(unix)]
const SOCKETS: [&str; 5] = [
    "/run/clamav/clamd.ctl",
    "/var/run/clamav/clamd.ctl",
    "/run/clamd.scan/clamd.sock",
    "/var/run/clamav/clamd.sock",
    "/opt/homebrew/var/run/clamav/clamd.sock",
];

/// Default TCP loopback address when clamd is reached over TCP.
#[cfg(not(unix))]
const DEFAULT_TCP: &str = "127.0.0.1:3310";

/// How clamd is reached: a Unix domain socket on Unix, or a TCP `host:port`
/// (standard on Windows, also accepted on Unix via `--clamav host:port` or
/// `TCPSocket` in `clamd.conf`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Endpoint {
    #[cfg(unix)]
    Unix(PathBuf),
    Tcp(String),
}

impl Endpoint {
    fn as_arg(&self) -> OsString {
        match self {
            #[cfg(unix)]
            Self::Unix(path) => path.as_os_str().to_owned(),
            Self::Tcp(addr) => OsString::from(addr),
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(unix)]
            Self::Unix(path) => write!(f, "{}", path.display()),
            Self::Tcp(addr) => f.write_str(addr),
        }
    }
}

/// clamd, spoken to over its local Unix socket or TCP loopback.
#[derive(Debug)]
pub(super) struct ClamAv {
    endpoint: Endpoint,
    version_cache: Mutex<Option<(Instant, (String, String))>>,
}

impl ClamAv {
    /// clamd at `target` (a Unix socket path or `host:port`), or discovered
    /// from its configuration, asked its version to prove it answers.
    pub(super) fn start(target: Option<PathBuf>) -> Result<Self> {
        let endpoint = match target {
            Some(path) => parse_endpoint(path)?,
            None => find_endpoint()?,
        };
        let clamd = Self {
            endpoint,
            version_cache: Mutex::new(None),
        };
        let (engine, db) = clamd.version().map_err(|e| {
            anyhow::anyhow!("clamav: clamd at {} does not answer: {e}", clamd.endpoint)
        })?;
        {
            let mut cache = clamd
                .version_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *cache = Some((Instant::now(), (engine.clone(), db.clone())));
        }
        tracing::info!(endpoint = %clamd.endpoint, engine, db, "clamav ready");
        Ok(clamd)
    }

    pub(super) fn arg(&self) -> OsString {
        self.endpoint.as_arg()
    }
}

fn parse_endpoint(path: PathBuf) -> Result<Endpoint> {
    if let Some(addr) = parse_tcp_addr(&path) {
        return Ok(Endpoint::Tcp(addr));
    }
    #[cfg(unix)]
    {
        Ok(Endpoint::Unix(path))
    }
    #[cfg(not(unix))]
    {
        anyhow::bail!(
            "clamav: {} is not a host:port address (on Windows clamd is reached over TCP, e.g. {DEFAULT_TCP})",
            path.display()
        )
    }
}

/// Recognize a `host:port` TCP address (e.g. `127.0.0.1:3310`, `localhost:3310`,
/// `[::1]:3310`) without confusing it with a filesystem path.
fn parse_tcp_addr(path: &Path) -> Option<String> {
    let text = path.to_str()?.trim();
    if text.parse::<SocketAddr>().is_ok() {
        return Some(text.to_owned());
    }
    if text.contains('/') || text.contains('\\') {
        return None;
    }
    let (host, port) = text.rsplit_once(':')?;
    if !host.is_empty() && port.parse::<u16>().is_ok() {
        return Some(text.to_owned());
    }
    None
}

/// The first configured or conventional clamd endpoint.
#[cfg(unix)]
fn find_endpoint() -> Result<Endpoint> {
    if let Some(socket) = CONFIGS
        .iter()
        .filter_map(|conf| std::fs::read_to_string(conf).ok())
        .filter_map(|text| local_socket(&text))
        .chain(SOCKETS.iter().map(PathBuf::from))
        .find(|socket| socket.exists())
    {
        return Ok(Endpoint::Unix(socket));
    }
    if let Some(tcp) = CONFIGS
        .iter()
        .filter_map(|conf| std::fs::read_to_string(conf).ok())
        .find_map(|text| tcp_endpoint(&text))
    {
        return Ok(Endpoint::Tcp(tcp));
    }
    anyhow::bail!(
        "clamav: no clamd socket: no clamd.conf in {} names a LocalSocket that \
         exists or a TCPSocket, and none of {} does (is clamd installed and running?)",
        CONFIGS.join(", "),
        SOCKETS.join(", ")
    )
}

#[cfg(not(unix))]
fn find_endpoint() -> Result<Endpoint> {
    let mut candidates = Vec::new();
    if let Ok(pf) = std::env::var("ProgramFiles") {
        candidates.push(PathBuf::from(pf).join("ClamAV").join("clamd.conf"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        candidates.push(PathBuf::from(pd).join("clamav").join("clamd.conf"));
    }
    candidates.push(PathBuf::from(r"C:\Program Files\ClamAV\clamd.conf"));
    candidates.push(PathBuf::from(r"C:\ClamAV\clamd.conf"));
    if let Some(tcp) = candidates
        .iter()
        .filter_map(|conf| std::fs::read_to_string(conf).ok())
        .find_map(|text| tcp_endpoint(&text))
    {
        return Ok(Endpoint::Tcp(tcp));
    }
    Ok(Endpoint::Tcp(DEFAULT_TCP.to_owned()))
}

/// The `LocalSocket` a clamd configuration sets, if it sets one.
#[cfg(any(unix, test))]
fn local_socket(conf: &str) -> Option<PathBuf> {
    conf.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        let key = words.next()?;
        let value = words.next()?;
        key.eq_ignore_ascii_case("LocalSocket")
            .then(|| PathBuf::from(value))
    })
}

/// The `TCPAddr` + `TCPSocket` a clamd configuration sets, if `TCPSocket` is set.
fn tcp_endpoint(conf: &str) -> Option<String> {
    let mut port = None;
    let mut addr = None;
    for line in conf.lines() {
        let mut words = line.split_whitespace();
        let Some(key) = words.next() else { continue };
        let Some(value) = words.next() else { continue };
        if key.eq_ignore_ascii_case("TCPSocket") && value.parse::<u16>().is_ok() {
            port = Some(value.to_owned());
        } else if key.eq_ignore_ascii_case("TCPAddr") {
            addr = Some(value.to_owned());
        }
    }
    let port = port?;
    let host = addr.as_deref().unwrap_or("127.0.0.1");
    if host.contains(':') && !host.starts_with('[') {
        Some(format!("[{host}]:{port}"))
    } else {
        Some(format!("{host}:{port}"))
    }
}

/// Whether `file_type` (scan's label for it) is a format where ClamAV's
/// signature database has meaningful coverage.
///
/// ClamAV's official rules are overwhelmingly PE (~92%), with meaningful
/// coverage of Office documents (~3.6%), PDF (~1.5%), ELF (~1.1%, active in
/// daily.cvd), Mach-O (~0.9%), Android APKs (~0.4%), and binary installers.
/// Generic archive formats (`zip`, `tar.gz`, `7z`, `rar`, etc.) and source
/// package ecosystems (`npm`, `whl`, `crate`, `gem`, etc.) are NOT listed here:
/// they are scanned if and only if cleave finds a covered member inside them
/// (see `Scanners::record_all`), so source-only packages incur zero overhead.
pub(in crate::scanners) fn supported(file_type: &str) -> bool {
    matches!(
        file_type,
        // Native executables
        "pe" | "ne" | "elf" | "macho"
            // Office & document formats ClamAV parses/targets
            | "ole_doc" | "ooxml" | "rtf" | "pdf" | "chm"
            // Installers, binary packages & Windows shortcuts
            | "msi" | "cab" | "dmg" | "pkg_macos" | "iso" | "apk_android" | "deb" | "rpm" | "nupkg" | "lnk"
    )
}

/// Whether `input` is a direct covered binary/document format worth streaming
/// to clamd in parallel with native analysis, before `ScanResult::file_type`
/// is known.
///
/// Generic archives and source packages return `false` here so pure-source
/// archives (such as npm/PyPI packages) incur zero ClamAV overhead; if cleave
/// finds a covered member (e.g. PE or ELF) inside any archive or package,
/// `Scanners::record_all` streams it to clamd after native analysis.
pub(in crate::scanners) fn should_prescan(input: Input<'_>, file_type_hint: Option<&str>) -> bool {
    if let Some(hint) = file_type_hint
        && !hint.is_empty()
        && !matches!(hint, "unknown" | "data")
    {
        return supported(hint);
    }
    let mut buf = [0u8; 64];
    let head = match input {
        Input::Bytes { bytes, .. } => {
            let n = bytes.len().min(buf.len());
            bytes.get(..n).unwrap_or_default()
        }
        Input::Path(path) => {
            let Ok(mut file) = std::fs::File::open(path) else {
                return false;
            };
            let n = std::io::Read::read(&mut file, &mut buf).unwrap_or(0);
            buf.get(..n).unwrap_or_default()
        }
    };
    looks_like_covered_magic(head)
}

fn looks_like_covered_magic(head: &[u8]) -> bool {
    if head.len() < 2 {
        return false;
    }
    head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xca, 0xfe, 0xba, 0xbe])
        || head.starts_with(&[0xbe, 0xba, 0xfe, 0xca])
        || head.starts_with(&[0xd0, 0xcf, 0x11, 0xe0])
        || head.starts_with(b"%PDF-")
        || head.starts_with(b"{\\rtf")
        || head.starts_with(b"ITSF")
        || head.starts_with(b"MSCF")
        || head.starts_with(b"!<arch>\n")
        || head.starts_with(&[0xed, 0xab, 0xee, 0xdb])
        || head.starts_with(&[0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00])
        || head.starts_with(b"xar!")
}

/// Longest a clamd exchange may go without progress. A stalled daemon
/// must not hold an analysis slot forever.
const CLAMD_TIMEOUT: Duration = Duration::from_secs(300);

/// Connect timeout for TCP endpoints.
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a cached `VERSION` reply is reused before asking clamd again.
/// Avoids opening a second socket on every scan while still picking up
/// `freshclam` database reloads within a minute.
const VERSION_CACHE_TTL: Duration = Duration::from_secs(60);

/// Brief pause before a single retry on a transient socket error (such as
/// clamd reloading its signature database).
const RETRY_BACKOFF: Duration = Duration::from_millis(200);

/// INSTREAM chunk size. clamd takes any size up to its
/// `StreamMaxLength`; 256 KiB keeps syscalls low while staying L2-friendly.
const CLAMD_CHUNK: usize = 256 * 1024;

/// Maximum number of embedded members scanned per archive, so a pathological
/// archive with thousands of binaries cannot monopolize clamd.
const MAX_ARCHIVE_MEMBERS: usize = 64;

/// Maximum bytes extracted for a single embedded archive member (matches
/// `cleave::ArchiveMembers`'s 64 MiB cap).
const MAX_MEMBER_BYTES: u64 = 64 * 1024 * 1024;

enum ClamdStream {
    #[cfg(unix)]
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl Read for ClamdStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ClamdStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

impl ClamAv {
    fn connect(&self) -> io::Result<ClamdStream> {
        match &self.endpoint {
            #[cfg(unix)]
            Endpoint::Unix(socket) => {
                let stream = UnixStream::connect(socket)?;
                stream.set_read_timeout(Some(CLAMD_TIMEOUT))?;
                stream.set_write_timeout(Some(CLAMD_TIMEOUT))?;
                Ok(ClamdStream::Unix(stream))
            }
            Endpoint::Tcp(addr) => {
                // Fast path: IP literal (e.g. `127.0.0.1:3310`) skips resolver overhead.
                if let Ok(sock_addr) = addr.parse::<SocketAddr>() {
                    let stream = TcpStream::connect_timeout(&sock_addr, TCP_CONNECT_TIMEOUT)?;
                    let _ = stream.set_nodelay(true);
                    stream.set_read_timeout(Some(CLAMD_TIMEOUT))?;
                    stream.set_write_timeout(Some(CLAMD_TIMEOUT))?;
                    return Ok(ClamdStream::Tcp(stream));
                }
                let mut last_err = None;
                for sock_addr in addr.to_socket_addrs()? {
                    match TcpStream::connect_timeout(&sock_addr, TCP_CONNECT_TIMEOUT) {
                        Ok(stream) => {
                            let _ = stream.set_nodelay(true);
                            stream.set_read_timeout(Some(CLAMD_TIMEOUT))?;
                            stream.set_write_timeout(Some(CLAMD_TIMEOUT))?;
                            return Ok(ClamdStream::Tcp(stream));
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::AddrNotAvailable,
                        format!("could not resolve {addr}"),
                    )
                }))
            }
        }
    }

    /// clamd's engine version and signature database version.
    pub(super) fn version(&self) -> io::Result<(String, String)> {
        let mut stream = self.connect()?;
        stream.write_all(b"zVERSION\0")?;
        let reply = read_reply(&mut stream)?;
        parse_version(&reply).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected VERSION reply {reply:?}"),
            )
        })
    }

    /// Cached engine and database version, refreshed every [`VERSION_CACHE_TTL`].
    /// Falls back to the last known version if a refresh transiently fails.
    fn cached_version(&self) -> io::Result<(String, String)> {
        let mut stale = None;
        {
            let cache = self
                .version_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((at, version)) = cache.as_ref() {
                if at.elapsed() < VERSION_CACHE_TTL {
                    return Ok(version.clone());
                }
                stale = Some(version.clone());
            }
        }
        match self.version() {
            Ok(fresh) => {
                let mut cache = self
                    .version_cache
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                *cache = Some((Instant::now(), fresh.clone()));
                Ok(fresh)
            }
            Err(e) => stale.ok_or(e),
        }
    }

    /// Stream `input` to clamd unconditionally and return its opinion,
    /// retrying once on a transient socket error (e.g. during a DB reload).
    pub(in crate::scanners) fn scan_raw(
        &self,
        input: Input<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Value {
        let reply = match self.instream_with_retry(input, cancel) {
            Ok(reply) => reply,
            Err(e) if is_timeout(&e) => return failed("timeout", &e.to_string()),
            Err(e) => return failed("error", &format!("clamd: {e}")),
        };
        let mut object = clamd_opinion(&reply);
        if let (Ok((engine, db)), Some(fields)) = (self.cached_version(), object.as_object_mut()) {
            fields.insert("engine".to_owned(), engine.into());
            fields.insert("db".to_owned(), db.into());
        }
        object
    }

    /// Extract and scan only the named archive `member_paths` (never the
    /// archive wrapper itself), returning the worst opinion across the members
    /// that could be extracted. Short-circuits on the first `hostile` hit.
    ///
    /// For in-memory ZIP, gzip-tar (`.tgz`/`.npm`), and plain tar archives,
    /// members are extracted directly from memory with zero disk I/O. Other
    /// formats (`.tar.xz`, `.tar.bz2`, `.tar.zst`, or on-disk archives) use
    /// [`cleave::ArchiveMembers`].
    pub(in crate::scanners) fn scan_members(
        &self,
        input: Input<'_>,
        member_paths: &[&str],
        cancel: Option<&AtomicBool>,
    ) -> Option<Value> {
        let wanted: Vec<&str> = member_paths
            .iter()
            .copied()
            .filter(|p| !p.contains('!'))
            .take(MAX_ARCHIVE_MEMBERS)
            .collect();
        if wanted.is_empty() {
            return None;
        }
        let mut best: Option<(u8, Value)> = None;
        let mut consider = |member_path: &str, bytes: &[u8]| -> bool {
            let mut opinion = self.scan_raw(
                Input::Bytes {
                    bytes,
                    name: member_path,
                },
                cancel,
            );
            let rank = opinion_rank(&opinion);
            if rank >= 2
                && let Some(fields) = opinion.as_object_mut()
            {
                fields.insert("member".to_owned(), bounded(member_path, MAX_ERROR).into());
            }
            if best.as_ref().is_none_or(|(best_rank, _)| rank > *best_rank) {
                best = Some((rank, opinion));
            }
            rank == 3
        };

        if let Input::Bytes { bytes, .. } = input {
            // Fast in-memory path for ZIP (wheels, zips, etc.) — zero disk I/O.
            if bytes.starts_with(b"PK\x03\x04")
                && let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(bytes))
            {
                let mut buf = Vec::new();
                for &member_path in &wanted {
                    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                        break;
                    }
                    let Ok(entry) = zip.by_name(member_path) else {
                        continue;
                    };
                    buf.clear();
                    if entry.take(MAX_MEMBER_BYTES).read_to_end(&mut buf).is_err() {
                        continue;
                    }
                    if consider(member_path, &buf) {
                        break;
                    }
                }
                return best.map(|(_, opinion)| opinion);
            }
            // Fast in-memory single-pass path for gzip-tar (.tgz/.npm) and plain tar — zero disk I/O.
            if bytes.starts_with(&[0x1f, 0x8b]) {
                let mut pending: HashSet<&str> = wanted.iter().copied().collect();
                let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(Cursor::new(bytes)));
                if scan_tar_members(&mut tar, &mut pending, cancel, &mut consider) {
                    return best.map(|(_, opinion)| opinion);
                }
            } else if bytes.get(257..262) == Some(b"ustar") {
                let mut pending: HashSet<&str> = wanted.iter().copied().collect();
                let mut tar = tar::Archive::new(Cursor::new(bytes));
                if scan_tar_members(&mut tar, &mut pending, cancel, &mut consider) {
                    return best.map(|(_, opinion)| opinion);
                }
            }
        }

        // On-disk archives or other compressed tar formats (.tar.xz, .tar.bz2, .tar.zst, APK).
        let staged;
        let archive_path = match input {
            Input::Path(path) => path,
            Input::Bytes { bytes, .. } => {
                let mut tmp = tempfile::Builder::new()
                    .prefix("postdoc-clamav-members")
                    .tempfile()
                    .ok()?;
                if tmp.write_all(bytes).is_err() || tmp.flush().is_err() {
                    return None;
                }
                staged = tmp;
                staged.path()
            }
        };
        let members = cleave::ArchiveMembers::open(archive_path).ok().flatten()?;
        for &member_path in &wanted {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                break;
            }
            let Ok(Some(bytes)) = members.member_view(member_path) else {
                continue;
            };
            if consider(member_path, &bytes) {
                break;
            }
        }
        best.map(|(_, opinion)| opinion)
    }

    /// What ClamAV makes of `input`, an artifact of type `file_type`
    /// (scan's name for it). `None` when `file_type` is outside ClamAV's
    /// coverage, without contacting clamd.
    #[cfg(test)]
    pub(in crate::scanners) fn scan(&self, input: Input<'_>, file_type: &str) -> Option<Value> {
        supported(file_type).then(|| self.scan_raw(input, None))
    }

    fn instream_with_retry(
        &self,
        input: Input<'_>,
        cancel: Option<&AtomicBool>,
    ) -> io::Result<String> {
        match self.instream(input, cancel) {
            Err(e) if is_transient(&e) && !cancel.is_some_and(|c| c.load(Ordering::Relaxed)) => {
                std::thread::sleep(RETRY_BACKOFF);
                self.instream(input, cancel)
            }
            other => other,
        }
    }

    fn instream(&self, input: Input<'_>, cancel: Option<&AtomicBool>) -> io::Result<String> {
        let mut stream = self.connect()?;
        let sent = send_stream(&mut stream, input, cancel);
        // A daemon that refuses the stream part-way (over
        // `StreamMaxLength`) replies and closes, so its reply explains a
        // failed write.
        if sent
            .as_ref()
            .is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
        {
            return Err(sent.err().unwrap_or_else(|| io::Error::other("cancelled")));
        }
        match (sent, read_reply(&mut stream)) {
            (_, Ok(reply)) if !reply.is_empty() => Ok(reply),
            (Err(e), _) | (Ok(()), Err(e)) => Err(e),
            (Ok(()), Ok(_)) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "clamd closed without a reply",
            )),
        }
    }
}

/// Single-pass streaming extraction of `pending` member paths from a tar archive.
/// Returns `true` if the stream was read as a valid tar (even if no entry matched).
fn scan_tar_members<R: Read>(
    archive: &mut tar::Archive<R>,
    pending: &mut HashSet<&str>,
    cancel: Option<&AtomicBool>,
    consider: &mut impl FnMut(&str, &[u8]) -> bool,
) -> bool {
    let Ok(entries) = archive.entries() else {
        return false;
    };
    let mut buf = Vec::new();
    for entry in entries {
        if pending.is_empty() || cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            break;
        }
        let Ok(entry) = entry else {
            break;
        };
        let Ok(path) = entry.path() else {
            continue;
        };
        let path_str = path.to_string_lossy();
        let trimmed = path_str.trim_start_matches("./");
        let matched = if pending.remove(path_str.as_ref()) {
            Some(path_str.into_owned())
        } else if pending.remove(trimmed) {
            Some(trimmed.to_owned())
        } else {
            None
        };
        let Some(member_path) = matched else {
            continue;
        };
        buf.clear();
        if entry.take(MAX_MEMBER_BYTES).read_to_end(&mut buf).is_err() {
            continue;
        }
        if consider(&member_path, &buf) {
            break;
        }
    }
    true
}

/// `input` as one clamd `INSTREAM` command: length-prefixed chunks, then
/// a zero-length one. Uses a `BufWriter` so small files coalesce command,
/// length prefix, payload, and terminator into a single write syscall.
fn send_stream<S: Write>(
    stream: &mut S,
    input: Input<'_>,
    cancel: Option<&AtomicBool>,
) -> io::Result<()> {
    let mut out = BufWriter::with_capacity(CLAMD_CHUNK + 16, stream);
    out.write_all(b"zINSTREAM\0")?;
    let check_cancel = || -> io::Result<()> {
        if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        Ok(())
    };
    match input {
        Input::Bytes { bytes, .. } => {
            for chunk in bytes.chunks(CLAMD_CHUNK) {
                check_cancel()?;
                let len = u32::try_from(chunk.len())
                    .map_err(|_too_long| io::Error::other("chunk over 4 GiB"))?;
                out.write_all(&len.to_be_bytes())?;
                out.write_all(chunk)?;
            }
        }
        Input::Path(path) => {
            let mut file = std::fs::File::open(path)?;
            let mut buf = vec![0u8; CLAMD_CHUNK];
            loop {
                check_cancel()?;
                let n = file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let len =
                    u32::try_from(n).map_err(|_too_long| io::Error::other("chunk over 4 GiB"))?;
                out.write_all(&len.to_be_bytes())?;
                out.write_all(buf.get(..n).unwrap_or_default())?;
            }
        }
    }
    out.write_all(&0u32.to_be_bytes())?;
    out.flush()
}

/// One NUL-terminated clamd reply, without the terminator.
///
/// Stops as soon as the `\0` terminator arrives rather than waiting for
/// EOF, matching clamd's `z*` protocol.
fn read_reply<S: Read>(stream: &mut S) -> io::Result<String> {
    let mut reply = Vec::new();
    let mut buf = [0u8; 1024];
    let limit = 64 * 1024;
    while reply.len() < limit {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        if let Some(end) = chunk.iter().position(|&b| b == 0) {
            reply.extend_from_slice(chunk.get(..end).unwrap_or_default());
            break;
        }
        reply.extend_from_slice(chunk);
    }
    Ok(String::from_utf8_lossy(&reply).trim().to_owned())
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
    )
}

/// `ClamAV 1.4.1/28044/Thu Nov 12 09:24:02 2026` as its engine and database
/// versions.
fn parse_version(reply: &str) -> Option<(String, String)> {
    let mut parts = reply.strip_prefix("ClamAV ")?.split('/');
    let engine = parts.next()?.trim();
    let db = parts.next().map_or("", str::trim);
    (!engine.is_empty()).then(|| (engine.to_owned(), db.to_owned()))
}

/// What clamd's reply to a stream says, as an opinion.
///
/// A signature is hostile unless it is ClamAV's own hedge or a noisy/grayware
/// category: `PUA.` names unwanted software, `Heuristics.` a structural or
/// heuristic flag, and the `Adware`, `Packed`, `Tool` and `Joke` categories
/// fire on legitimate software often enough to be suspicious rather than
/// hostile. A limit reached is no reading at all.
fn clamd_opinion(reply: &str) -> Value {
    let body = reply.strip_prefix("stream:").map_or(reply, str::trim);
    if body == "OK" {
        return json!({"class": "benign"});
    }
    if let Some(signature) = body.strip_suffix(" FOUND").map(str::trim) {
        if signature.starts_with("Heuristics.Limits.Exceeded") {
            return failed("unsupported", &format!("scan limit reached: {signature}"));
        }
        let class = if is_suspicious_signature(signature) {
            "suspicious"
        } else {
            "hostile"
        };
        return json!({"class": class, "signature": bounded(signature, MAX_ERROR)});
    }
    if body.contains("size limit exceeded") {
        return failed("unsupported", body);
    }
    failed("error", &format!("clamd: {body}"))
}

fn opinion_rank(opinion: &Value) -> u8 {
    match opinion.get("class").and_then(Value::as_str) {
        Some("hostile") => 3,
        Some("suspicious") => 2,
        Some("benign") => 1,
        _ => 0,
    }
}

fn is_suspicious_signature(signature: &str) -> bool {
    if signature.starts_with("PUA.") || signature.starts_with("Heuristics.") {
        return true;
    }
    let name = signature.strip_prefix("BC.").unwrap_or(signature);
    matches!(
        name.split('.').nth(1),
        Some("Adware" | "Packed" | "Tool" | "Joke")
    )
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::io::{Read, Write};

    use super::*;
    use crate::scanners::Input;

    #[test]
    fn clamd_versions_are_read_from_its_banner() {
        assert_eq!(
            parse_version("ClamAV 1.4.1/28044/Thu Nov 12 09:24:02 2026"),
            Some(("1.4.1".to_owned(), "28044".to_owned()))
        );
        assert_eq!(
            parse_version("ClamAV 1.4.1"),
            Some(("1.4.1".to_owned(), String::new()))
        );
        assert_eq!(parse_version("UNKNOWN COMMAND"), None);
    }

    #[test]
    fn the_socket_is_read_from_clamds_configuration() {
        let conf = "# LocalSocket /tmp/commented.sock\nExample\nLocalSocket /run/clamav/clamd.ctl\nFixStaleSocket true\n";
        assert_eq!(
            local_socket(conf),
            Some(PathBuf::from("/run/clamav/clamd.ctl"))
        );
        assert_eq!(local_socket("#LocalSocket /x\nTCPSocket 3310\n"), None);
    }

    #[test]
    fn clamd_replies_become_opinions() {
        assert_eq!(clamd_opinion("stream: OK"), json!({"class": "benign"}));
        assert_eq!(
            clamd_opinion("stream: Js.Trojan.Agent-1 FOUND"),
            json!({"class": "hostile", "signature": "Js.Trojan.Agent-1"})
        );
        assert_eq!(
            clamd_opinion("stream: PUA.Win.Packer.Upx-1 FOUND")["class"],
            "suspicious"
        );
        assert_eq!(
            clamd_opinion("stream: Heuristics.Encrypted.Zip FOUND")["class"],
            "suspicious"
        );
        for sig in [
            "Win.Adware.Mplug-2164",
            "Win.Packed.Trickbot-6333881-0",
            "Osx.Tool.LocalXpose-7148699-2",
            "Win.Joke.FakeAlert-1",
            "BC.Win.Packed.Generic-1",
        ] {
            assert_eq!(
                clamd_opinion(&format!("stream: {sig} FOUND"))["class"],
                "suspicious",
                "{sig} should be suspicious"
            );
        }
        assert_eq!(
            clamd_opinion("stream: Win.Trojan.Packed-1 FOUND")["class"],
            "hostile",
            "only the category segment is checked"
        );
        assert_eq!(
            clamd_opinion("stream: Heuristics.Limits.Exceeded.MaxFileSize FOUND")["outcome"],
            "unsupported",
            "a limit reached is no reading"
        );
        assert_eq!(
            clamd_opinion("INSTREAM size limit exceeded. ERROR")["outcome"],
            "unsupported"
        );
        assert_eq!(
            clamd_opinion("stream: Can't allocate memory ERROR")["outcome"],
            "error"
        );
    }

    /// A stand-in clamd on a socket: it answers `VERSION` every time it is
    /// asked, and an `INSTREAM` with `reply` once it has read every chunk.
    fn fake_clamd(
        reply: &'static str,
        connections: usize,
    ) -> (tempfile::TempDir, PathBuf, std::thread::JoinHandle<Vec<u8>>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let served = std::thread::spawn(move || {
            let mut streamed = Vec::new();
            for _ in 0..connections {
                let (mut conn, _) = listener.accept().expect("accept");
                let mut command = Vec::new();
                let mut byte = [0u8; 1];
                while conn.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                    command.push(byte[0]);
                }
                if command == b"zVERSION" {
                    conn.write_all(b"ClamAV 1.5.4/28044/Sat Jun 27 02:24:28 2026\0")
                        .expect("reply");
                    continue;
                }
                assert_eq!(command, b"zINSTREAM");
                loop {
                    let mut len = [0u8; 4];
                    conn.read_exact(&mut len).expect("chunk length");
                    let len = u32::from_be_bytes(len) as usize;
                    if len == 0 {
                        break;
                    }
                    let mut chunk = vec![0; len];
                    conn.read_exact(&mut chunk).expect("chunk");
                    streamed.extend(chunk);
                }
                conn.write_all(format!("{reply}\0").as_bytes())
                    .expect("reply");
            }
            streamed
        });
        (dir, socket, served)
    }

    #[test]
    fn clamav_runs_only_on_covered_file_types() {
        for covered in [
            "pe",
            "ne",
            "elf",
            "macho",
            "ole_doc",
            "ooxml",
            "rtf",
            "pdf",
            "chm",
            "msi",
            "cab",
            "dmg",
            "pkg_macos",
            "iso",
            "apk_android",
            "deb",
            "rpm",
            "nupkg",
            "lnk",
        ] {
            assert!(supported(covered), "expected {covered} to be covered");
        }
        for skipped in [
            "npm",
            "whl",
            "python_sdist",
            "egg",
            "go_module",
            "gem",
            "crate",
            "jar",
            "zip",
            "rar",
            "7z",
            "tar",
            "tar.gz",
            "gz",
            "javascript",
            "python",
            "shell",
            "php",
            "html",
            "json",
            "text",
            "markdown",
            "png",
            "unknown",
        ] {
            assert!(!supported(skipped), "expected {skipped} to be skipped");
        }
    }

    #[test]
    fn clamd_is_checked_at_start_then_streamed_the_bytes() {
        // Only 2 connections: VERSION at start (cached for 60s) + INSTREAM.
        let (_dir, socket, served) = fake_clamd("stream: Eicar-Test-Signature FOUND", 2);
        let clamd = ClamAv::start(Some(socket)).expect("the stand-in answers VERSION");
        let bytes = vec![7u8; CLAMD_CHUNK * 2 + 5];
        let opinion = clamd.scan(
            Input::Bytes {
                bytes: &bytes,
                name: "x.com",
            },
            "pe",
        );
        assert_eq!(
            opinion,
            Some(
                json!({"class": "hostile", "signature": "Eicar-Test-Signature", "engine": "1.5.4", "db": "28044"})
            )
        );
        assert_eq!(
            served.join().expect("fake clamd"),
            bytes,
            "every chunk, in order"
        );
    }

    #[test]
    fn clamd_over_tcp_works_the_same_way() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept version");
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            conn.write_all(b"ClamAV 1.5.4/28044/Sat Jun 27 02:24:28 2026\0")
                .expect("reply version");
            drop(conn);
            let (mut conn, _) = listener.accept().expect("accept instream");
            let mut cmd = Vec::new();
            let mut byte = [0u8; 1];
            while conn.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                cmd.push(byte[0]);
            }
            assert_eq!(cmd, b"zINSTREAM");
            let mut got = Vec::new();
            loop {
                let mut len = [0u8; 4];
                conn.read_exact(&mut len).expect("len");
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0; n];
                conn.read_exact(&mut chunk).expect("chunk");
                got.extend(chunk);
            }
            conn.write_all(b"stream: Eicar-Test-Signature FOUND\0")
                .expect("reply found");
            got
        });
        let clamd = ClamAv::start(Some(PathBuf::from(addr.to_string()))).expect("start tcp");
        assert_eq!(clamd.arg(), OsString::from(addr.to_string()));
        let opinion = clamd.scan(
            Input::Bytes {
                bytes: b"MZ\x90\x00",
                name: "x.exe",
            },
            "pe",
        );
        assert_eq!(
            opinion,
            Some(
                json!({"class": "hostile", "signature": "Eicar-Test-Signature", "engine": "1.5.4", "db": "28044"})
            )
        );
        assert_eq!(server.join().expect("server"), b"MZ\x90\x00");
        assert_eq!(
            tcp_endpoint("#TCPSocket 9999\nTCPAddr 127.0.0.1\nTCPSocket 3310\n"),
            Some("127.0.0.1:3310".to_owned())
        );
        assert_eq!(
            tcp_endpoint("TCPSocket 3310\n"),
            Some("127.0.0.1:3310".to_owned())
        );
    }

    #[test]
    fn prescan_checks_hint_then_magic() {
        let pe = Input::Bytes {
            bytes: b"MZ\x90\x00",
            name: "a.bin",
        };
        let js = Input::Bytes {
            bytes: b"console.log(1);",
            name: "index.js",
        };
        let tgz = Input::Bytes {
            bytes: b"\x1f\x8b\x08\x00rest",
            name: "pkg-1.0.tgz",
        };
        let zip = Input::Bytes {
            bytes: b"PK\x03\x04rest",
            name: "archive.zip",
        };
        assert!(should_prescan(pe, None));
        assert!(should_prescan(pe, Some("unknown")));
        assert!(should_prescan(js, Some("pe")));
        assert!(!should_prescan(pe, Some("npm")));
        assert!(!should_prescan(js, None));
        assert!(!should_prescan(tgz, None));
        assert!(!should_prescan(zip, None));
    }

    #[test]
    fn a_silent_clamd_stops_the_start_and_fails_a_scan() {
        let missing = PathBuf::from("/nonexistent/clamd.sock");
        let err = ClamAv::start(Some(missing.clone()))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(err.contains("does not answer"), "{err}");
        let clamd = ClamAv {
            endpoint: Endpoint::Unix(missing),
            version_cache: Mutex::new(None),
        };
        assert_eq!(
            clamd.scan(
                Input::Bytes {
                    bytes: b"x",
                    name: "pkg.tgz"
                },
                "npm",
            ),
            None,
            "skipped file types never contact clamd"
        );
        assert_eq!(
            clamd
                .scan(
                    Input::Bytes {
                        bytes: b"x",
                        name: "x.exe"
                    },
                    "pe",
                )
                .expect("covered file type runs")["outcome"],
            "error"
        );
    }

    #[test]
    fn transient_disconnect_is_retried_once() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let server = std::thread::spawn(move || {
            // 1: startup VERSION
            let (mut conn, _) = listener.accept().expect("accept version");
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            conn.write_all(b"ClamAV 1.5.4/28044/Sat Jun 27 02:24:28 2026\0")
                .expect("reply version");
            drop(conn);
            // 2: first INSTREAM dropped immediately (simulates DB reload)
            let (conn, _) = listener.accept().expect("accept drop");
            drop(conn);
            // 3: retry INSTREAM succeeds
            let (mut conn, _) = listener.accept().expect("accept retry");
            let mut cmd = Vec::new();
            let mut byte = [0u8; 1];
            while conn.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                cmd.push(byte[0]);
            }
            assert_eq!(cmd, b"zINSTREAM");
            loop {
                let mut len = [0u8; 4];
                conn.read_exact(&mut len).expect("len");
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0; n];
                conn.read_exact(&mut chunk).expect("chunk");
            }
            conn.write_all(b"stream: OK\0").expect("reply ok");
        });
        let clamd = ClamAv::start(Some(socket)).expect("start");
        let opinion = clamd.scan(
            Input::Bytes {
                bytes: b"MZ\x90\x00",
                name: "ok.exe",
            },
            "pe",
        );
        assert_eq!(
            opinion,
            Some(json!({"class": "benign", "engine": "1.5.4", "db": "28044"}))
        );
        server.join().expect("server");
    }

    #[test]
    fn clamav_runs_in_parallel_with_native_analysis() {
        use std::sync::{Arc, Barrier};

        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("clamd.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let barrier = Arc::new(Barrier::new(2));
        let server_barrier = Arc::clone(&barrier);
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().expect("accept version");
            let mut buf = [0u8; 32];
            let _ = conn.read(&mut buf);
            conn.write_all(b"ClamAV 1.5.4/28044/Sat Jun 27 02:24:28 2026\0")
                .expect("reply version");
            drop(conn);
            let (mut conn, _) = listener.accept().expect("accept instream");
            // Meet the native analysis closure at the barrier: this would
            // deadlock if ClamAV and native analysis ran sequentially.
            server_barrier.wait();
            let mut cmd = Vec::new();
            let mut byte = [0u8; 1];
            while conn.read_exact(&mut byte).is_ok() && byte[0] != 0 {
                cmd.push(byte[0]);
            }
            assert_eq!(cmd, b"zINSTREAM");
            loop {
                let mut len = [0u8; 4];
                conn.read_exact(&mut len).expect("len");
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0; n];
                conn.read_exact(&mut chunk).expect("chunk");
            }
            conn.write_all(b"stream: OK\0").expect("reply ok");
        });
        let scanners = crate::scanners::Scanners::start(crate::scanners::Settings {
            names: vec![scan::engine::Scanner::Clamav],
            clamav: Some(socket),
            ..crate::scanners::Settings::default()
        })
        .expect("start scanners");
        let input = Input::Bytes {
            bytes: b"MZ\x90\x00",
            name: "sample.exe",
        };
        let err = scanners
            .run_with(input, Some("pe"), None, || {
                barrier.wait();
                Err(anyhow::anyhow!("stop after rendezvous"))
            })
            .expect_err("analyze returned err");
        assert!(err.to_string().contains("stop after rendezvous"), "{err}");
        server.join().expect("server");
    }

    #[test]
    fn archive_scans_only_the_matching_member_bytes() {
        let pe_bytes = b"MZ\x90\x00embedded-pe-payload";
        let mut tgz = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tgz, flate2::Compression::fast());
            let mut tar = tar::Builder::new(gz);
            let mut js_hdr = tar::Header::new_gnu();
            let js = b"console.log('hi');";
            js_hdr.set_size(js.len() as u64);
            js_hdr.set_cksum();
            tar.append_data(&mut js_hdr, "package/index.js", &js[..])
                .expect("append js");
            let mut pe_hdr = tar::Header::new_gnu();
            pe_hdr.set_size(pe_bytes.len() as u64);
            pe_hdr.set_cksum();
            tar.append_data(&mut pe_hdr, "package/bin/helper.exe", &pe_bytes[..])
                .expect("append pe");
            tar.into_inner().expect("finish tar").finish().expect("gz");
        }
        let (_dir, socket, served) = fake_clamd("stream: Win.Trojan.Test-1 FOUND", 2);
        let clamd = ClamAv::start(Some(socket)).expect("start");
        let opinion = clamd.scan_members(
            Input::Bytes {
                bytes: &tgz,
                name: "pkg-1.0.tgz",
            },
            &["package/bin/helper.exe"],
            None,
        );
        assert_eq!(
            opinion,
            Some(json!({
                "class": "hostile",
                "signature": "Win.Trojan.Test-1",
                "member": "package/bin/helper.exe",
                "engine": "1.5.4",
                "db": "28044"
            }))
        );
        assert_eq!(
            served.join().expect("fake clamd"),
            pe_bytes,
            "only the matching member bytes are streamed to clamd, never the archive"
        );
    }
}
