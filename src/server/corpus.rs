//! Deferring a lookup to hopper when the local index has nothing.
//!
//! A scan worker holds a verdict index and a set of filters; hopper holds the
//! corpus behind them. Asking one question and getting one answer is the point:
//! a caller should not have to know that two services exist, nor which of them
//! to reconcile against the other, so a worker that does not know finds out
//! rather than reporting absence.
//!
//! Reads go to the primary (`--hopper`), and fall back to a replica
//! (`--hopper-replica`) only when the primary does not answer. Never the
//! replica first: it lags, and a lagging replica reports a verdict the primary
//! already holds as absent. Each list resolves to one address at startup, the
//! first that answers in its role (`scan::hopper::primary`).
//!
//! A primary that fails is rested rather than retried on the next request: the
//! cost of an unreachable address is a timeout, and paying that in front of
//! every lookup would be worse than the outage it is reacting to.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use scan::server::locate::{CorpusSource, Reached};

/// How long a hopper read may take before the endpoint counts as unreachable.
///
/// Short on purpose. Hopper answers this route from an in-memory record pool
/// and never reads its largest column, so a slow answer means something is
/// wrong rather than something is big — and there is a caller waiting on the
/// far end of two hops.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// A transient Hopper failure gets a small, bounded retry before the reader
/// gives the next address a chance. This catches a restarted backend without
/// turning a lookup into an unbounded wait.
const READ_RETRIES: usize = 2;
const READ_BACKOFF: Duration = Duration::from_millis(100);

/// How long the primary stops leading after a failure.
///
/// Long enough that a restart or a failover is not fronted by a timeout on
/// every lookup, short enough that a recovered address takes the load back
/// without an operator doing anything.
const REST: Duration = Duration::from_secs(10);

/// Largest corpus record accepted. A record is a verdict and a handful of
/// findings — kilobytes; this stops a peer streaming until memory runs out.
const MAX_RECORD_BODY: usize = 16 * 1024 * 1024;

/// How long a full result may take: hopper rebuilds it from several tables.
const FULL_RESULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Largest full result read. Hopper keeps the reports in one to 32 MiB.
const MAX_FULL_RESULT: usize = 64 * 1024 * 1024;

/// How long one appeal attempt may take. Hopper's side is one idempotent row
/// write, so a slower answer means hopper is unwell, and a customer is waiting
/// on the far end of beamline.
const APPEAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Largest appeal answer read: a status word, or an error code and message.
const MAX_APPEAL_BODY: usize = 64 * 1024;

/// Where an appealed verdict stands, as hopper reports it. A status outside
/// this set is not an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AppealStatus {
    /// Accepted for review.
    Queued,
    /// This organization's earlier appeal was reviewed, and the verdict stands.
    Upheld,
    /// The bytes are already ruled benign.
    Cleared,
    /// Hopper holds no verdict for these bytes to appeal.
    Unanalyzed,
}

impl AppealStatus {
    /// The wire spelling, the same one hopper uses.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Upheld => "upheld",
            Self::Cleared => "cleared",
            Self::Unanalyzed => "unanalyzed",
        }
    }
}

/// Who made an appeal: the organization, and either the customer token's
/// fingerprint or, for a visitor to our own site, their address. Hopper keeps
/// it for the operators who answer the appeal; it never reaches the review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Appellant {
    pub(crate) oid: String,
    pub(crate) token: Option<String>,
    pub(crate) ip: Option<std::net::IpAddr>,
}

/// What hopper's primary said to an appeal.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Appealed {
    /// Answered within the contract.
    Status(AppealStatus),
    /// Refused as malformed (400), with hopper's error code and message.
    Refused { code: String, message: String },
    /// No usable answer: unreachable, too slow, or a reply outside the
    /// contract. The cause names internal addresses: log it, do not serve it.
    Unavailable(String),
}

/// Sample bytes hopper served, and their digest.
#[derive(Debug)]
pub(crate) struct Sample {
    pub(crate) bytes: bytes::Bytes,
    /// Lowercase hex SHA-256 of `bytes`, computed as they arrived.
    pub(crate) sha256: String,
}

/// Where corpus lookups went, for `/_/stats`.
#[derive(Debug, serde::Serialize)]
pub(crate) struct CorpusStats {
    /// Every deferral, and what came back. `unreachable` is the one that
    /// reaches a caller as a decision about us rather than the artifact.
    pub(super) found: u64,
    pub(super) nothing: u64,
    pub(super) unreachable: u64,
    /// Non-zero `failed` on the first address with traffic on a later one is
    /// a failover in progress, whether or not anyone has noticed.
    preferred_resting: bool,
    pub(super) by_address: Vec<AddressStats>,
}

#[derive(Debug, serde::Serialize)]
pub(super) struct AddressStats {
    pub(super) address: String,
    asked: u64,
    pub(super) answered: u64,
    pub(super) failed: u64,
}

/// The corpus behind this worker's index.
#[derive(Debug)]
pub(crate) struct Corpus {
    /// The primary, then the replica when one is configured.
    bases: Vec<String>,
    /// Per-address traffic, parallel to `bases`.
    ///
    /// Failover is otherwise invisible: a fleet quietly reading from the
    /// primary because the replica stopped answering looks exactly like one
    /// reading from the replica, and the first sign is the primary's load. This
    /// is what turns that into a number an operator can see before it becomes a
    /// page.
    traffic: Vec<Address>,
    client: reqwest::Client,
    /// When the primary may lead again, or `None` while it leads.
    rested: Mutex<Option<Instant>>,
    /// What the corpus said, across every address.
    found: AtomicU64,
    nothing: AtomicU64,
    unreachable: AtomicU64,
}

/// One address's share of the traffic.
#[derive(Debug, Default)]
struct Address {
    asked: AtomicU64,
    answered: AtomicU64,
    failed: AtomicU64,
}

/// Whether `body` starts as a version 8 result about `sha`: a header, then the
/// line of the scanned artifact.
fn full_result_names(body: &[u8], sha: &str) -> bool {
    #[derive(serde::Deserialize)]
    struct Header {
        v: u32,
    }
    #[derive(serde::Deserialize)]
    struct Artifact {
        sha256: String,
    }
    let mut lines = body.split(|&b| b == b'\n');
    let header = lines
        .next()
        .and_then(|line| serde_json::from_slice::<Header>(line).ok());
    let artifact = lines
        .next()
        .and_then(|line| serde_json::from_slice::<Artifact>(line).ok());
    header.is_some_and(|h| h.v == 8) && artifact.is_some_and(|a| a.sha256.eq_ignore_ascii_case(sha))
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Corpus {
    /// A corpus reader, or `None` when `--hopper` named nothing and there is
    /// nothing behind this worker to defer to. Without a primary a replica is
    /// a fallback from nothing, so it alone is not a corpus.
    pub(crate) fn new(hopper: Option<&str>, replica: Option<&str>) -> Option<Arc<Self>> {
        let hopper = hopper?;
        // Asked at once, so an unreachable address in one list does not
        // delay the other.
        let (primary, replica) = std::thread::scope(|s| {
            let replica = s.spawn(|| replica.and_then(scan::hopper::replica));
            (scan::hopper::primary(hopper), replica.join().ok().flatten())
        });
        let bases: Vec<String> = std::iter::once(primary?).chain(replica).collect();
        // No fallback to `Client::default()`: it has no timeout, and it panics
        // on the same TLS-backend failure that failed this build.
        //
        // Hopper never redirects. Following one would let whoever answers as
        // hopper aim this server at its own network, and reqwest keeps the
        // bearer token on a same-host scheme downgrade.
        let client = reqwest::Client::builder()
            .timeout(READ_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(crate::USER_AGENT)
            .build()
            .inspect_err(|e| {
                tracing::error!(error = %e, "cannot build the corpus HTTP client; lookups answer from the local index alone");
            })
            .ok()?;
        let traffic = bases.iter().map(|_| Address::default()).collect();
        Some(Arc::new(Self {
            bases,
            traffic,
            client,
            rested: Mutex::new(None),
            found: AtomicU64::new(0),
            nothing: AtomicU64::new(0),
            unreachable: AtomicU64::new(0),
        }))
    }

    /// The addresses this corpus can be reached at, for a startup log line.
    pub(crate) fn addresses(&self) -> String {
        self.bases.join(", ")
    }

    /// Read immutable sample bytes from Hopper's authoritative side, hashing
    /// them as they arrive.
    ///
    /// The response is accumulated only up to Scan's configured upload limit;
    /// callers pass that limit so this path has the same memory bound as a
    /// direct `/v1/analyze` upload. Sample bytes are immutable, so a miss can
    /// simply fall through to the replica. The error
    /// names internal addresses: log it, do not serve it.
    pub(crate) async fn sample(&self, sha: &str, max_bytes: usize) -> Result<Sample, String> {
        use sha2::Digest as _;
        let path = format!("/v1/files/{sha}");
        let mut last = "Hopper did not serve the sample".to_string();
        for base in self.order_at(Instant::now()) {
            let mut request = self
                .client
                .get(format!("{base}{path}"))
                .timeout(Duration::from_secs(5 * 60));
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let mut response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    last = format!("Hopper sample request failed: {error}");
                    self.note_at(base, false, Instant::now());
                    continue;
                }
            };
            if !response.status().is_success() {
                last = format!("Hopper sample request returned {}", response.status());
                if response.status().is_server_error() {
                    self.note_at(base, false, Instant::now());
                }
                // An address may know the row but not have the backing file.
                // Unlike a lookup 404, that is not an authoritative absence:
                // let the replica try.
                continue;
            }
            if response
                .content_length()
                .is_some_and(|length| length > max_bytes as u64)
            {
                return Err(format!("Hopper sample exceeds the {max_bytes} byte limit"));
            }
            // The length was checked against `max_bytes` just above, so it
            // sizes the buffer once instead of doubling into one up to twice
            // the sample.
            let mut body = bytes::BytesMut::with_capacity(
                response
                    .content_length()
                    .and_then(|length| usize::try_from(length).ok())
                    .unwrap_or(0),
            );
            let mut digest = sha2::Sha256::new();
            let mut complete = false;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        if body.len().saturating_add(chunk.len()) > max_bytes {
                            return Err(format!(
                                "Hopper sample exceeds the {max_bytes} byte limit"
                            ));
                        }
                        digest.update(&chunk);
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => {
                        complete = true;
                        break;
                    }
                    Err(error) => {
                        last = format!("Hopper sample download failed: {error}");
                        break;
                    }
                }
            }
            if complete && !body.is_empty() {
                self.note_at(base, true, Instant::now());
                return Ok(Sample {
                    bytes: body.freeze(),
                    sha256: crate::worker::hex(&digest.finalize()),
                });
            }
        }
        Err(last)
    }

    /// Stream immutable sample bytes from Hopper into a `drift-` temp file,
    /// verifying `sha` and `max_bytes` without buffering the whole artifact in
    /// RAM. Returns `(file, bytes_written)`.
    pub(crate) async fn sample_to_file(
        &self,
        sha: &str,
        name: &str,
        max_bytes: u64,
    ) -> anyhow::Result<(tempfile::TempPath, u64)> {
        use sha2::Digest as _;
        use tokio::io::AsyncWriteExt as _;

        anyhow::ensure!(
            burton::parse_sha256_hex(sha).is_some(),
            "invalid baseline digest"
        );
        let suffix = std::path::Path::new(name)
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .unwrap_or("baseline");
        let path = format!("/v1/files/{sha}");
        let mut last = "Hopper did not serve the baseline sample".to_string();
        for base in self.order_at(Instant::now()) {
            let mut request = self
                .client
                .get(format!("{base}{path}"))
                .timeout(Duration::from_secs(5 * 60));
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let mut response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    last = format!("Hopper baseline sample request failed: {error}");
                    self.note_at(base, false, Instant::now());
                    continue;
                }
            };
            if !response.status().is_success() {
                last = format!("Hopper baseline sample returned {}", response.status());
                if response.status().is_server_error() {
                    self.note_at(base, false, Instant::now());
                }
                continue;
            }
            if response
                .content_length()
                .is_some_and(|length| length > max_bytes)
            {
                anyhow::bail!("Hopper baseline sample exceeds the {max_bytes} byte limit");
            }
            let named = tempfile::Builder::new()
                .prefix("drift-")
                .suffix(suffix)
                .tempfile()?;
            let (std_file, temp_path) = named.into_parts();
            let mut file = tokio::fs::File::from_std(std_file);
            let mut digest = sha2::Sha256::new();
            let mut written = 0_u64;
            let mut complete = false;
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        written = written.saturating_add(chunk.len() as u64);
                        if written > max_bytes {
                            anyhow::bail!(
                                "Hopper baseline sample exceeds the {max_bytes} byte limit"
                            );
                        }
                        digest.update(&chunk);
                        if let Err(error) = file.write_all(&chunk).await {
                            last = format!("writing baseline temp file failed: {error}");
                            break;
                        }
                    }
                    Ok(None) => {
                        complete = true;
                        break;
                    }
                    Err(error) => {
                        last = format!("Hopper baseline download failed: {error}");
                        break;
                    }
                }
            }
            if complete && written > 0 {
                file.flush().await?;
                drop(file);
                let actual = crate::worker::hex(&digest.finalize());
                if actual.eq_ignore_ascii_case(sha) {
                    self.note_at(base, true, Instant::now());
                    return Ok((temp_path, written));
                }
                last = format!("Hopper baseline digest mismatch: got {actual}, expected {sha}");
            }
        }
        anyhow::bail!("{last}")
    }

    /// Ask Hopper for the latest prior release it holds for `purl` (used when
    /// upstream registry metadata is unavailable or removed).
    pub(crate) async fn drift_predecessor(
        &self,
        purl: &str,
        file_name: Option<&str>,
    ) -> anyhow::Result<Option<crate::drift::BaselineArtifact>> {
        let mut query = vec![("purl", purl), ("predecessor", "1")];
        if let Some(name) = file_name.filter(|name| !name.is_empty()) {
            query.push(("file_name", name));
        }
        let mut last_error = None;
        for base in self.order_at(Instant::now()) {
            let mut request = self
                .client
                .get(format!("{base}/v1/lookup"))
                .query(&query)
                .timeout(Duration::from_secs(3));
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    self.note_at(base, false, Instant::now());
                    last_error = Some(anyhow::Error::from(error));
                    continue;
                }
            };
            if matches!(
                response.status(),
                reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::BAD_REQUEST
            ) {
                self.note_at(base, true, Instant::now());
                return Ok(None);
            }
            if response.status().is_server_error() {
                self.note_at(base, false, Instant::now());
                last_error = Some(anyhow::anyhow!("Hopper returned {}", response.status()));
                continue;
            }
            let body = crate::worker::read_capped(response.error_for_status()?, 4096).await?;
            self.note_at(base, true, Instant::now());
            return crate::drift::parse_predecessor_artifact(&body);
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Hopper predecessor lookup unavailable")))
    }

    /// Look up Hopper's stamp for a baseline artifact by SHA-256 digest.
    pub(crate) async fn drift_artifact_by_digest(
        &self,
        sha: &str,
    ) -> anyhow::Result<crate::drift::BaselineArtifact> {
        anyhow::ensure!(
            burton::parse_sha256_hex(sha).is_some(),
            "invalid baseline digest"
        );
        let mut stamp = self.drift_artifact(&[("sha256", sha)]).await?;
        if stamp.sha256.is_empty() {
            stamp.sha256 = sha.to_owned();
        }
        anyhow::ensure!(stamp.sha256 == sha, "baseline stamp digest changed");
        Ok(stamp)
    }

    /// Look up Hopper's stamp (`?artifact=1`) for a baseline artifact.
    pub(crate) async fn drift_artifact(
        &self,
        query: &[(&str, &str)],
    ) -> anyhow::Result<crate::drift::BaselineArtifact> {
        let mut last_error = None;
        for base in self.order_at(Instant::now()) {
            let mut request = self
                .client
                .get(format!("{base}/v1/lookup"))
                .query(query)
                .query(&[("artifact", "1")])
                .timeout(Duration::from_secs(3));
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    self.note_at(base, false, Instant::now());
                    last_error = Some(anyhow::Error::from(error));
                    continue;
                }
            };
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                let body = crate::worker::read_capped(response, 4096).await?;
                crate::drift::ensure_unknown_artifact_404(&body)?;
                self.note_at(base, true, Instant::now());
                return Ok(crate::drift::BaselineArtifact::default());
            }
            if response.status().is_server_error() {
                self.note_at(base, false, Instant::now());
                last_error = Some(anyhow::anyhow!("Hopper returned {}", response.status()));
                continue;
            }
            let body = crate::worker::read_capped(response.error_for_status()?, 4096).await?;
            self.note_at(base, true, Instant::now());
            return Ok(serde_json::from_slice(&body)?);
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("Hopper artifact lookup unavailable")))
    }

    /// The full result hopper holds for `sha`: the version 8 body a scan of
    /// those bytes uploads. `None` when it holds none, or could not say: the
    /// caller has the decision either way, so this is logged, never an outage.
    /// `fresh` asks for the primary's, as in [`Self::known_with_source`].
    pub(crate) async fn full_result(
        &self,
        sha: &str,
        fresh: bool,
    ) -> Option<(bytes::Bytes, Option<CorpusSource>)> {
        let query = if fresh { "?fresh=1" } else { "" };
        for base in self.order_at(Instant::now()) {
            let url = format!("{base}/v1/files/{sha}/result{query}");
            let mut request = self.client.get(&url).timeout(FULL_RESULT_TIMEOUT);
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    tracing::warn!(endpoint = %base, sha256 = %sha, %error, "full result request failed");
                    self.note_at(base, !error.is_connect(), Instant::now());
                    continue;
                }
            };
            let status = response.status();
            // Believed, as a lookup's 404 is. A hopper from before this route
            // answers one too.
            if status == reqwest::StatusCode::NOT_FOUND {
                return None;
            }
            if !status.is_success() {
                tracing::warn!(endpoint = %base, sha256 = %sha, %status, "hopper refused a full result");
                continue;
            }
            let source = hopper_source(&response);
            match crate::worker::read_capped(response, MAX_FULL_RESULT).await {
                Ok(body) if full_result_names(&body, sha) => return Some((body, source)),
                Ok(_) => {
                    tracing::error!(endpoint = %base, sha256 = %sha, "hopper served a full result for other bytes, or a malformed one");
                }
                Err(error) => {
                    tracing::warn!(endpoint = %base, sha256 = %sha, error = %format!("{error:#}"), "full result could not be read");
                }
            }
        }
        None
    }

    /// File `who`'s false-positive appeal of `sha` with the primary, and report what it said, with its HTTP status when it
    /// answered at all.
    ///
    /// The primary only, and regardless of whether it is resting from a failed
    /// read: an appeal is a write, and a replica refuses writes. Hopper's write
    /// is idempotent, so one retry on a refused connection or a 5xx is safe.
    pub(crate) async fn appeal(&self, sha: &str, who: &Appellant) -> (Appealed, Option<u16>) {
        #[derive(serde::Deserialize)]
        struct Reply {
            status: AppealStatus,
        }
        #[derive(serde::Deserialize)]
        struct Refusal {
            error: Detail,
        }
        #[derive(serde::Deserialize)]
        struct Detail {
            code: String,
            message: String,
        }

        // `new` refuses to build a corpus without a primary, so this is only
        // the type system not knowing that.
        let Some(primary) = self.bases.first() else {
            return (Appealed::Unavailable("no primary".into()), None);
        };
        let url = format!("{primary}/v1/triage/appeals");
        let mut body = serde_json::json!({ "sha256": sha, "oid": who.oid });
        if let Some(token) = &who.token {
            body["token"] = token.as_str().into();
        }
        if let Some(ip) = who.ip {
            body["ip"] = ip.to_string().into();
        }
        let mut retried = false;
        loop {
            let mut request = self.client.post(&url).timeout(APPEAL_TIMEOUT).json(&body);
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) if error.is_connect() && !retried => {
                    retried = true;
                    tokio::time::sleep(READ_BACKOFF).await;
                    continue;
                }
                Err(error) => {
                    return (Appealed::Unavailable(format!("{url}: {error}")), None);
                }
            };
            let status = response.status().as_u16();
            if response.status().is_server_error() && !retried {
                retried = true;
                tokio::time::sleep(READ_BACKOFF).await;
                continue;
            }
            let body = match status {
                200 | 400 => crate::worker::read_capped(response, MAX_APPEAL_BODY).await,
                // A 404 or 405 is a hopper from before appeals; every other
                // status is hopper failing to take this one. Either way,
                // nothing about the verdict.
                _ => {
                    return (
                        Appealed::Unavailable(format!("{url} answered HTTP {status}")),
                        Some(status),
                    );
                }
            };
            let outcome = match body {
                Err(error) => Appealed::Unavailable(format!("{url}: {error:#}")),
                Ok(body) if status == 200 => match serde_json::from_slice::<Reply>(&body) {
                    Ok(reply) => Appealed::Status(reply.status),
                    Err(error) => Appealed::Unavailable(format!(
                        "{url} answered outside the appeal contract: {error}"
                    )),
                },
                // A refusal that does not parse is still a refusal: the
                // request was wrong, and asking again will not change that.
                Ok(body) => match serde_json::from_slice::<Refusal>(&body) {
                    Ok(Refusal { error }) => Appealed::Refused {
                        code: error.code,
                        message: error.message,
                    },
                    Err(_) => Appealed::Refused {
                        code: String::new(),
                        message: String::new(),
                    },
                },
            };
            return (outcome, Some(status));
        }
    }

    /// The addresses to try, in order.
    ///
    /// A rested head goes last rather than being dropped: if everything behind
    /// it is also down, an address we believe to be failing still beats no
    /// address, and trying it costs nothing when something earlier answers.
    fn order_at(&self, now: Instant) -> Vec<&str> {
        let mut order: Vec<&str> = self.bases.iter().map(String::as_str).collect();
        if order.len() > 1 && lock(&self.rested).is_some_and(|until| now < until) {
            order.rotate_left(1);
        }
        order
    }

    /// Record how an address behaved. Only the primary's standing changes: the
    /// replica is where it falls back to, and demoting that would leave
    /// nowhere to fall.
    fn note_at(&self, base: &str, reachable: bool, now: Instant) {
        if self.bases.first().map(String::as_str) != Some(base) {
            return;
        }
        let mut rested = lock(&self.rested);
        *rested = if reachable { None } else { Some(now + REST) };
    }

    /// Ask the corpus and retain the serving source for the HTTP response.
    ///
    /// `fresh` asks Hopper's authoritative side even when the answer comes
    /// from the replica: an explicit refresh is a read-after-write request,
    /// which accepting replication lag would defeat.
    pub(crate) async fn known_with_source(
        &self,
        sha: Option<&str>,
        purl: Option<&str>,
        fresh: bool,
    ) -> (Reached, Option<CorpusSource>) {
        let mut query = Vec::with_capacity(2);
        if let Some(sha) = sha {
            query.push(format!("sha256={sha}"));
        }
        if let Some(purl) = purl {
            query.push(format!("purl={}", percent_encode(purl)));
        }
        if query.is_empty() {
            return (Reached::Nothing, None);
        }
        let mut path = format!("/v1/lookup?{}", query.join("&"));
        if purl.is_some() {
            path.push_str("&files=0");
        }
        // Hopper's read-after-write hatch: a replica relays it to the primary,
        // and the primary, with no relay, ignores it.
        if fresh {
            path.push_str("&fresh=1");
        }

        for base in self.order_at(Instant::now()) {
            match self.ask(base, &path, sha).await {
                // An answer, whichever kind. A 404 is believed: from the
                // primary it is the truth, and from the replica, reached only
                // when the primary is down, it is the best answer there is.
                Some((reached, source)) => {
                    self.note_at(base, true, Instant::now());
                    self.count(base, |a| &a.answered);
                    let outcome = match &reached {
                        Reached::Record(_) => &self.found,
                        _ => &self.nothing,
                    };
                    outcome.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(
                        endpoint = %base,
                        sha256 = sha.unwrap_or(""),
                        purl = purl.unwrap_or(""),
                        fresh,
                        outcome = match &reached {
                            Reached::Record(_) => "record",
                            Reached::Nothing => "nothing",
                            Reached::Unreachable => "unreachable",
                        },
                        source = source.map_or("unknown", |s| match s {
                            CorpusSource::Replica => "replica",
                            CorpusSource::Primary => "primary",
                        }),
                        "corpus lookup answered",
                    );
                    return (reached, source);
                }
                None => {
                    self.note_at(base, false, Instant::now());
                    self.count(base, |a| &a.failed);
                    tracing::warn!(
                        endpoint = %base,
                        sha256 = sha.unwrap_or(""),
                        purl = purl.unwrap_or(""),
                        "corpus unreachable",
                    );
                }
            }
        }
        // Every address failed, which the per-address warnings above say one at
        // a time and nobody reads that way. Say it once, plainly: this is the
        // case where a caller gating installs gets `unavailable` and has to
        // decide what to do without us.
        tracing::error!(
            endpoints = %self.addresses(),
            sha256 = sha.unwrap_or(""),
            purl = purl.unwrap_or(""),
            "corpus unreachable at every address; answering unavailable",
        );
        self.unreachable.fetch_add(1, Ordering::Relaxed);
        (Reached::Unreachable, None)
    }

    /// Bump one of an address's counters.
    fn count(&self, base: &str, pick: impl Fn(&Address) -> &AtomicU64) {
        if let Some(i) = self.bases.iter().position(|b| b == base) {
            pick(&self.traffic[i]).fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A snapshot for `/_/stats`.
    pub(crate) fn stats(&self) -> CorpusStats {
        CorpusStats {
            found: self.found.load(Ordering::Relaxed),
            nothing: self.nothing.load(Ordering::Relaxed),
            unreachable: self.unreachable.load(Ordering::Relaxed),
            preferred_resting: lock(&self.rested).is_some_and(|until| Instant::now() < until),
            by_address: self
                .bases
                .iter()
                .zip(&self.traffic)
                .map(|(base, a)| AddressStats {
                    address: base.clone(),
                    asked: a.asked.load(Ordering::Relaxed),
                    answered: a.answered.load(Ordering::Relaxed),
                    failed: a.failed.load(Ordering::Relaxed),
                })
                .collect(),
        }
    }

    /// One endpoint's answer, or `None` when it could not give one.
    /// A record for other bytes than the `sha` asked about is no answer about
    /// them.
    async fn ask(
        &self,
        base: &str,
        path: &str,
        sha: Option<&str>,
    ) -> Option<(Reached, Option<CorpusSource>)> {
        for attempt in 0..=READ_RETRIES {
            self.count(base, |a| &a.asked);
            let mut request = self.client.get(format!("{base}{path}"));
            if let Some(token) = scan::hopper::token() {
                request = request.bearer_auth(token);
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) if attempt < READ_RETRIES => {
                    tracing::warn!(
                        endpoint = %base,
                        path = %path,
                        attempt = attempt + 1,
                        max_attempts = READ_RETRIES + 1,
                        %error,
                        "retrying transient corpus read",
                    );
                    tokio::time::sleep(read_backoff(attempt)).await;
                    continue;
                }
                Err(error) => {
                    tracing::warn!(endpoint = %base, %error, "corpus read failed");
                    return None;
                }
            };
            let status = response.status().as_u16();
            let source = hopper_source(&response);
            if (status == 408 || status == 429 || status >= 500) && attempt < READ_RETRIES {
                tracing::warn!(
                    endpoint = %base,
                    path = %path,
                    status,
                    attempt = attempt + 1,
                    max_attempts = READ_RETRIES + 1,
                    "retrying transient corpus response",
                );
                tokio::time::sleep(read_backoff(attempt)).await;
                continue;
            }
            return match status {
                200 => match crate::worker::read_capped(response, MAX_RECORD_BODY)
                    .await
                    .and_then(|body| Ok(serde_json::from_slice::<scan::hopper::Record>(&body)?))
                {
                    // A pending record is "held, nobody has looked at it": no
                    // verdict, and no failure either.
                    Ok(record) if record.is_pending() => Some((Reached::Nothing, source)),
                    Ok(record) if !names(&record, sha) => {
                        tracing::warn!(
                            endpoint = %base,
                            asked = sha.unwrap_or_default(),
                            answered = record.sha256.as_deref().unwrap_or_default(),
                            "corpus answered for other bytes; answering unavailable",
                        );
                        Some((Reached::Unreachable, source))
                    }
                    Ok(record) => Some((Reached::Record(Box::new(record)), source)),
                    // Reachable, but not speaking our protocol — a proxy's error
                    // page, a schema we do not know, a body past the cap. Not a
                    // reason to try the other endpoint, which is running the
                    // same build; but no answer either, so never `Nothing`,
                    // which would tell a gate the artifact was never analyzed
                    // and let it fail open.
                    Err(error) => {
                        tracing::warn!(endpoint = %base, error = %format!("{error:#}"), "corpus record did not parse; answering unavailable");
                        Some((Reached::Unreachable, source))
                    }
                },
                // 404 is "nothing stored"; 202 is how a hopper before the
                // pending state said "held, nobody has looked at it". Neither
                // is a verdict, and neither is a failure.
                404 | 202 => Some((Reached::Nothing, source)),
                // Being turned away is about this endpoint, not about the query:
                // a credential can be wrong for one address and right for the
                // next, and 403 is exactly how a replica declines a route it will
                // not serve. Answering "nothing known" here would be a claim about
                // the artifact made on the strength of never having asked, and it
                // would strand every lookup on an address whose token went stale.
                401 | 403 => {
                    tracing::warn!(endpoint = %base, status = response.status().as_u16(), "corpus turned us away");
                    None
                }
                // Any other 4xx is this request being wrong, which the next
                // endpoint would also say, so it is not retried elsewhere. It is
                // still no answer about the artifact: `Nothing` would tell a gate
                // the bytes were never analyzed and let it fail open. 5xx is the
                // endpoint being unwell, which the next might not be.
                status if (400..500).contains(&status) => {
                    tracing::warn!(endpoint = %base, status, "corpus refused the query; answering unavailable");
                    Some((Reached::Unreachable, source))
                }
                status => {
                    tracing::warn!(endpoint = %base, status, "corpus returned an error");
                    None
                }
            };
        }
        None
    }
}

impl scan::server::locate::Corpus for Corpus {
    fn known(
        &self,
        sha: Option<&str>,
        purl: Option<&str>,
        fresh: bool,
    ) -> impl std::future::Future<Output = (Reached, Option<CorpusSource>)> + Send {
        self.known_with_source(sha, purl, fresh)
    }
}

fn hopper_source(response: &reqwest::Response) -> Option<CorpusSource> {
    match response
        .headers()
        .get("X-Hopper-Source")
        .and_then(|value| value.to_str().ok())
    {
        Some("replica") => Some(CorpusSource::Replica),
        Some("primary") => Some(CorpusSource::Primary),
        _ => None,
    }
}

fn read_backoff(attempt: usize) -> Duration {
    READ_BACKOFF.saturating_mul(1u32 << attempt.min(4))
}

/// Percent-encode a PURL for a query string. A PURL's own grammar carries `?`,
/// `#` and `&`, every one of which would otherwise end the value early and ask
/// about a different artifact than the caller named.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

/// Whether `record` is about the bytes `sha` names, when a digest was asked
/// about. A record naming none (feed-only rows send `""`) is about the
/// coordinate, and stands.
fn names(record: &scan::hopper::Record, sha: Option<&str>) -> bool {
    match (sha, record.sha256.as_deref().filter(|s| !s.is_empty())) {
        (Some(asked), Some(answered)) => asked.eq_ignore_ascii_case(answered),
        _ => true,
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn corpus(primary: &str, replica: &str) -> Arc<Corpus> {
        Corpus::new(Some(primary), Some(replica)).expect("configured")
    }

    #[test]
    fn nothing_configured_is_no_corpus() {
        assert!(Corpus::new(None, None).is_none());
        // A blank setting is not an address, and treating it as one would put a
        // doomed request in front of every lookup.
        assert!(Corpus::new(Some("  "), None).is_none());
        assert!(Corpus::new(Some(" , , "), None).is_none());
        // A replica is a fallback, never a corpus of its own.
        assert!(Corpus::new(None, Some("http://ro")).is_none());
    }

    #[test]
    fn lookup_records_retain_the_traits_version() {
        let record: scan::hopper::Record = serde_json::from_str(
            r#"{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","traits_version":"abc12"}"#,
        )
        .expect("corpus record");
        assert_eq!(record.traits_version.as_deref(), Some("abc12"));
    }

    /// Reads belong on the primary; the replica is where they fall back to.
    #[test]
    fn the_primary_leads() {
        let c = corpus("http://rw/", "http://ro");
        assert_eq!(c.order_at(Instant::now()), vec!["http://rw", "http://ro"]);
    }

    /// A failing primary must not be retried in front of every lookup: the cost
    /// of an unreachable endpoint is a timeout, and paying it on the way to
    /// every answer is worse than the outage it reacts to.
    #[test]
    fn a_failed_primary_stops_leading_then_takes_it_back() {
        let c = corpus("http://rw", "http://ro");
        let t0 = Instant::now();

        c.note_at("http://rw", false, t0);
        assert_eq!(
            c.order_at(t0),
            vec!["http://ro", "http://rw"],
            "a failing primary still leads",
        );

        // Tried last rather than not at all: if the replica is down too, an
        // endpoint we doubt beats no endpoint.
        assert_eq!(
            c.order_at(t0 + REST - Duration::from_millis(1)).first(),
            Some(&"http://ro")
        );
        assert_eq!(
            c.order_at(t0 + REST).first(),
            Some(&"http://rw"),
            "a rested primary never took the load back",
        );
    }

    /// A primary that answers is trusted again immediately — the rest is a
    /// reaction to failure, not a penalty to serve out.
    #[test]
    fn a_recovered_primary_leads_again_at_once() {
        let c = corpus("http://rw", "http://ro");
        let t0 = Instant::now();
        c.note_at("http://rw", false, t0);
        c.note_at("http://rw", true, t0);
        assert_eq!(c.order_at(t0).first(), Some(&"http://rw"));
    }

    /// The replica is the floor. Demoting it on a failure would leave the
    /// fallback order pointing at nothing.
    #[test]
    fn the_replica_is_never_demoted() {
        let c = corpus("http://rw", "http://ro");
        let t0 = Instant::now();
        c.note_at("http://ro", false, t0);
        assert_eq!(c.order_at(t0), vec!["http://rw", "http://ro"]);
    }

    /// One address is the ordinary deployment, and it must not be demoted into
    /// nothing: with nowhere to fall back to, resting the only address we have
    /// would answer `unavailable` for the whole cooldown.
    #[test]
    fn one_address_is_a_valid_deployment() {
        let c = corpus("http://only", "");
        let t0 = Instant::now();
        assert_eq!(c.order_at(t0), vec!["http://only"]);
        c.note_at("http://only", false, t0);
        assert_eq!(
            c.order_at(t0),
            vec!["http://only"],
            "the only address stopped being tried",
        );
    }

    /// The distinction the whole reliability contract rests on, at the layer
    /// that decides it. A corpus that cannot be reached must report exactly
    /// that: `Nothing` would become `unknown` one layer up and tell a caller
    /// nobody has analyzed the package — a claim about the package rather than
    /// about us, and the one that lets a gate fail open during an outage.
    #[tokio::test]
    async fn an_unreachable_corpus_reports_itself() {
        // Port 1 refuses immediately, so this measures the decision rather than
        // a timeout.
        let c = corpus("http://127.0.0.1:1", "");
        assert_eq!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Unreachable,
        );
    }

    /// And a failed read rests the address, so the next lookup does not pay the
    /// same timeout again before falling back.
    #[tokio::test]
    async fn a_failed_read_rests_the_address() {
        let c = corpus("http://127.0.0.1:1", "http://127.0.0.1:2");
        let before = c.order_at(Instant::now());
        assert_eq!(before.first(), Some(&"http://127.0.0.1:1"));
        let _ = c
            .known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
            .await;
        assert_eq!(
            c.order_at(Instant::now()).first(),
            Some(&"http://127.0.0.1:2"),
            "the address that just failed is still being tried first",
        );
    }

    /// A scoped endpoint for the failover tests. Joining its server thread on
    /// drop keeps nextest's leak detector quiet and prevents one test's fixture
    /// from surviving into another test process.
    struct TestEndpoint {
        url: String,
        stop: Option<std::sync::mpsc::Sender<()>>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl std::fmt::Display for TestEndpoint {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.url)
        }
    }

    impl std::ops::Deref for TestEndpoint {
        type Target = str;

        fn deref(&self) -> &Self::Target {
            &self.url
        }
    }

    impl Drop for TestEndpoint {
        fn drop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
        }
    }

    fn endpoint_with_response(
        mut response: impl FnMut(u64) -> (&'static str, &'static str) + Send + 'static,
    ) -> TestEndpoint {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        listener.set_nonblocking(true).expect("nonblocking");
        let (stop_tx, stop_rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut request = 0;
            loop {
                if stop_rx.try_recv().is_ok() {
                    break;
                }
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // On macOS/BSD an accepted socket inherits the listener's
                        // non-blocking flag, so a request still in flight reads as
                        // `WouldBlock` and the fixture answers and closes with the
                        // request unread — which sends an RST and fails the client's
                        // read. Serve each connection blocking (bounded, so a client
                        // that never sends cannot wedge the join on drop).
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.read(&mut [0u8; 2048]);
                        let (status, body) = response(request);
                        request += 1;
                        let _ = write!(
                            stream,
                            "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\
                             content-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len(),
                        );
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        TestEndpoint {
            url: format!("http://127.0.0.1:{port}"),
            stop: Some(stop_tx),
            thread: Some(thread),
        }
    }

    /// An endpoint that answers every request with `status`, for the failover
    /// tests. Stays up for the life of the fixture: a corpus may ask it twice.
    fn endpoint(status: &'static str, body: &'static str) -> TestEndpoint {
        endpoint_with_response(move |_| (status, body))
    }

    /// An endpoint that fails once and then answers, for the retry test.
    fn flaky_endpoint() -> (TestEndpoint, Arc<Mutex<u64>>) {
        let attempts = Arc::new(Mutex::new(0));
        let seen = Arc::clone(&attempts);
        let endpoint = endpoint_with_response(move |_| {
            let mut attempts = lock(&seen);
            let attempt = *attempts;
            *attempts += 1;
            drop(attempts);
            if attempt == 0 {
                ("500 Internal Server Error", "{}")
            } else {
                ("200 OK", r#"{"sha256":"recovered"}"#)
            }
        });
        (endpoint, attempts)
    }

    /// A transient 5xx is retried with backoff before the lookup is failed over.
    #[tokio::test]
    async fn a_transient_read_is_retried_before_failing_over() {
        let (base, attempts) = flaky_endpoint();
        let c = corpus(&base, "");
        assert!(matches!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Record(_)
        ));
        assert_eq!(*lock(&attempts), 2);
    }

    #[tokio::test]
    async fn sample_bytes_fall_through_a_miss_and_stay_bounded() {
        let missing = endpoint("404 Not Found", r#"{"error":"not found"}"#);
        let held = endpoint("200 OK", "hello");
        let c = corpus(&missing, &held);
        let sample = c
            .sample(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                5,
            )
            .await
            .expect("replica bytes");
        assert_eq!(sample.bytes, bytes::Bytes::from_static(b"hello"));
        assert_eq!(
            sample.sha256, "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            "hashed as it arrived"
        );

        let c = corpus(&held, "");
        assert!(
            c.sample(
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                4,
            )
            .await
            .expect_err("over-limit response")
            .contains("byte limit")
        );
    }

    /// A refused credential must not read as an empty corpus.
    ///
    /// 401 and 403 are the endpoint declining us, not the corpus reporting on
    /// the artifact — and a credential can be wrong for one address and right
    /// for the next. Taking either as "nothing known" would answer `unknown`
    /// for every package in the corpus, indefinitely, without ever asking the
    /// replica behind it.
    #[tokio::test]
    async fn a_refused_credential_falls_through_to_the_replica() {
        for status in ["401 Unauthorized", "403 Forbidden"] {
            let primary = endpoint(status, r#"{"error":"nope"}"#);
            let replica = endpoint("200 OK", r#"{"sha256":"abc","fires_at":-1}"#);
            let c = corpus(&primary, &replica);
            let reached = c
                .known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0;
            let Reached::Record(record) = reached else {
                panic!("{status} at the primary became {reached:?}");
            };
            assert_eq!(record.sha256.as_deref(), Some("abc"));
        }
    }

    /// And when every address turns us away there is no answer to give. Saying
    /// `Nothing` there would be a statement about the artifact resting on
    /// nothing but our own inability to ask.
    #[tokio::test]
    async fn a_corpus_that_refuses_everywhere_is_unreachable() {
        let a = endpoint("401 Unauthorized", r#"{"error":"nope"}"#);
        let b = endpoint("403 Forbidden", r#"{"error":"nope"}"#);
        let c = corpus(&a, &b);
        assert_eq!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Unreachable,
        );
    }

    /// A malformed query, though, really is wrong everywhere: the next address
    /// is running the same build and would say the same thing. Failing over on
    /// it would double every bad request.
    #[tokio::test]
    async fn a_bad_request_is_not_retried_elsewhere() {
        let primary = endpoint("400 Bad Request", r#"{"error":"nope"}"#);
        let replica = endpoint("200 OK", r#"{"sha256":"abc","fires_at":-1}"#);
        let c = corpus(&primary, &replica);
        assert_eq!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Unreachable,
            "no answer about the artifact, and not asked again elsewhere",
        );
    }

    /// A record for other bytes than those asked about says nothing of them.
    #[tokio::test]
    async fn a_record_for_other_bytes_is_unavailable() {
        let other: &'static str =
            format!(r#"{{"sha256":"{}","fires_at":0}}"#, "b".repeat(64)).leak();
        let c = corpus(&endpoint("200 OK", other), "");
        let asked = "a".repeat(64);
        assert_eq!(
            c.known_with_source(Some(&asked), None, false).await.0,
            Reached::Unreachable,
        );
    }

    /// Held bytes nobody has analyzed are no verdict, and nothing is wrong.
    #[tokio::test]
    async fn a_pending_record_is_nothing() {
        // Bound, so the fixture outlives the lookup.
        let pending = endpoint("200 OK", r#"{"sha256":"abc","state":"pending"}"#);
        let c = corpus(&pending, "");
        assert_eq!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Nothing,
        );
    }

    /// A 200 that is not a record — a proxy's error page — answered nothing.
    /// Reading it as `Nothing` would tell a gate the artifact was never
    /// analyzed, which is exactly the fail-open an outage must not cause.
    #[tokio::test]
    async fn an_unreadable_record_is_unavailable_not_unknown() {
        let c = corpus(&endpoint("200 OK", "<html>gateway error</html>"), "");
        assert_eq!(
            c.known_with_source(None, Some("pkg:npm/left-pad@1.3.0"), false)
                .await
                .0,
            Reached::Unreachable,
        );
    }

    /// A PURL carries `?`, `#` and `&` in its own grammar. Left raw, everything
    /// after the first of them is parsed as somebody else's query parameter and
    /// the corpus is asked about a different artifact than the caller named.
    #[test]
    fn a_purl_survives_the_query_string() {
        assert_eq!(
            percent_encode("pkg:npm/@scope/name@1.0.0?arch=x64#sub"),
            "pkg%3Anpm%2F%40scope%2Fname%401.0.0%3Farch%3Dx64%23sub",
        );
    }
}
