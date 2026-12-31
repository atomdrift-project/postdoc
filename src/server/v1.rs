//! The `/v1` routes: a decision a firewall can act on, for an artifact named
//! by package URL, exact URL or digest, or sent as bytes.
//!
//! Every error here is the v1 shape, `{"error": {"code", "message"}}` — see
//! [`ApiError::v1`] — whichever layer produced it.

use axum::body::HttpBody as _;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Json, Response};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::AppState;
use super::access::{RequestId, Subject, with_subject};
use super::analyze::{self, Job, RequestFollow};
use super::error::ApiError;
use super::flight::{Attachment, FlightKey, Outcome};
use super::handlers::sanitize_upload_filename;
use super::release;
use scan::corpus_precheck::same_analyzer;
use scan::server::decision::{FprSelection, V1Decision};
use scan::server::locate::{
    Ask, Key, Reached, Source, decide, index_query, normalize_pkg_purl, valid_http_url,
    valid_upload_source_url,
};
use scan::upload::Origin;

/// Query for `GET /v1/lookup` and `POST /v1/analyze`. `purl`, `url` and
/// `sha256` repeat; one `sha256` names one artifact, and only a lookup takes
/// several.
///
/// Parsed from the raw query rather than through `Query<T>`: a repeated key is
/// a sequence, and `serde_urlencoded` — what axum's `Query` is built on —
/// cannot deserialize one. It silently rejects the whole request instead, which
/// would make `?purl=a&purl=b` a 400 with no explanation.
pub(super) struct V1LookupQuery {
    purl: Vec<String>,
    url: Vec<String>,
    sha256: Vec<String>,
    /// Caller's false-positive policy selector (`level=0..9`, `fpr=0..32767`, or
    /// legacy `false_positive_budget=0..32767`). Chosen by them, unlike `fires_at`,
    /// which is measured.
    policy: Option<FprSelection>,
    /// A budget that was sent but is not a number. Held rather than silently
    /// defaulted: a caller who meant to loosen their budget and got the strict
    /// default back would see verdicts they never asked for and never learn why.
    bad_budget: Option<String>,
    /// Whether the caller insists on a fresh run.
    ///
    /// `/v1/analyze` answers from a verdict it already holds, which is what
    /// makes asking twice cheap. Somebody re-checking an artifact under a new
    /// engine needs a way to say so, and without one the only way to force a
    /// re-analysis would be to have no verdict — which is not a state a caller
    /// can arrange. Meaningless to `/v1/lookup`, which never analyzes.
    reanalyze: bool,
    /// Whether the caller wants the authoritative answer rather than the cheap
    /// one.
    ///
    /// Distinct from [`Self::reanalyze`], which is about spending an analysis slot.
    /// This is about which layer may answer: the bloom filters are membership
    /// rebuilt on a schedule, so a caller who needs current truth — reading
    /// after a write, or checking whether a revocation has landed — must be able
    /// to say "not from a filter". It bypasses both bloom paths and applies to
    /// `/v1/lookup` as much as to `/v1/analyze`, because a stale bless is a
    /// lookup problem too.
    ///
    /// Spelled to match hopper's own escape hatch (`?fresh=1`), so one word
    /// means the same thing at both hops.
    fresh: bool,
    /// Bypass outer verdict caches and reconcile a SHA with Hopper. Hopper's
    /// result is reusable only when it was produced by this worker's traits;
    /// otherwise the immutable sample bytes are fetched and analyzed here.
    refresh: bool,
    /// Return the full result, the version 8 body that is uploaded to hopper,
    /// instead of the decision. It says how to answer, not to analyze: a held
    /// verdict is answered with the full result hopper holds for it, and
    /// `/v1/analyze` runs only when there is none, where `/v1/lookup` answers
    /// with the decision. [`Self::reanalyze`] is how a caller asks for a new one.
    full: bool,
    /// Which references discovered inside the root artifact the caller wants
    /// followed. Repeated keys and comma-separated values are both accepted.
    /// Empty means use the deployment policy.
    follow: Vec<String>,
}

/// The spellings that opt in to a boolean flag. Anything else — including a
/// bare `=` — leaves the default in place, because the reading that costs
/// something must never be reached by an ambiguous value.
fn affirmative(value: &str) -> bool {
    matches!(value, "1" | "true" | "yes")
}

/// `X-Hopper-Fresh`, the header spelling of `?fresh=1`.
///
/// Named for hopper's own escape hatch rather than for scan, because it is the
/// same request travelling: a caller sets it once and every hop that can answer
/// from something cheaper stands down. Accepts the same spellings the query
/// parameter does — hopper itself only reads `1`, and accepting a superset here
/// costs nothing and surprises nobody.
fn header_wants_fresh(headers: &HeaderMap) -> bool {
    headers
        .get("x-hopper-fresh")
        .and_then(|v| v.to_str().ok())
        .is_some_and(affirmative)
}

impl V1LookupQuery {
    /// Fold the header alias into the parsed query. Either spelling opts in;
    /// neither can opt back out, so a proxy that adds the header cannot be
    /// defeated by a stale `fresh=0` further down the chain.
    fn with_fresh_header(mut self, headers: &HeaderMap) -> Self {
        self.fresh = self.fresh || header_wants_fresh(headers);
        self
    }

    fn parse(raw: Option<&str>) -> Self {
        let mut q = Self {
            purl: Vec::new(),
            url: Vec::new(),
            sha256: Vec::new(),
            policy: None,
            bad_budget: None,
            reanalyze: false,
            fresh: false,
            refresh: false,
            full: false,
            follow: Vec::new(),
        };
        for (key, value) in form_urlencoded::parse(raw.unwrap_or("").as_bytes()) {
            match key.as_ref() {
                "purl" => q.purl.push(value.into_owned()),
                "url" => q.url.push(value.into_owned()),
                "sha256" => q.sha256.push(value.into_owned()),
                // `level` is the documented selector; `fpr` and the legacy
                // `false_positive_budget` stay for existing callers.
                "false_positive_budget" | "fpr" | "level" => {
                    let budget = || {
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|&n| n <= scan::model::MAX_FPR)
                    };
                    let parsed = match key.as_ref() {
                        "level" => value
                            .parse::<u8>()
                            .ok()
                            .filter(|&n| n <= 9)
                            .map(FprSelection::Preset),
                        "fpr" => budget().map(FprSelection::Exact),
                        _ => budget().map(FprSelection::Legacy),
                    };
                    if q.policy.is_some() || parsed.is_none() {
                        q.bad_budget = Some(value.into_owned());
                    } else {
                        q.policy = parsed;
                    }
                }
                // Only an affirmative spelling forces a run, because the
                // expensive reading of an ambiguous value is the one that
                // burns an analysis slot. `fresh` follows the same rule, for
                // the same reason: an ambiguous value must not silently change
                // which layer answers.
                // `force` is its older name.
                "reanalyze" | "force" => q.reanalyze = affirmative(value.as_ref()),
                "fresh" => q.fresh = affirmative(value.as_ref()),
                // This is intentionally stricter than the older boolean
                // spellings: `refresh=1` is the one public wire contract.
                "refresh" => q.refresh = value.as_ref() == "1",
                "full" => q.full = value.as_ref() == "1",
                "follow" => q.follow.push(value.into_owned()),
                // Unknown parameters are ignored, so a caller can carry their
                // own tracing keys through without us rejecting the request.
                _ => {}
            }
        }
        q
    }

    /// The caller's budget, or a 400 naming what they sent instead.
    fn budget(&self) -> Result<FprSelection, ApiError> {
        if let Some(bad) = self.bad_budget.as_deref() {
            return Err(ApiError::bad_request(
                "invalid_false_positive_budget",
                format!("Supply one policy parameter: level, 0 to 9; rejected {bad:?}."),
            ));
        }
        Ok(self.policy.unwrap_or(FprSelection::Preset(5)))
    }
}

/// Resolve a request's follow selection: the configured policy, restricted to
/// what the request names. A request may follow less than the operator allows;
/// asking for more is refused rather than quietly trimmed, so a caller never
/// mistakes a shallower answer for the one it asked for.
fn v1_follow_policy(
    q: &V1LookupQuery,
    configured: scan::fetch::FetchPolicy,
) -> Result<scan::fetch::FetchPolicy, ApiError> {
    if q.follow.is_empty() {
        return Ok(configured);
    }
    let selected = scan::fetch::FetchPolicy::parse_follow(&q.follow.join(","))
        .map_err(|message| ApiError::bad_request("invalid_follow_policy", message))?;
    configured.restricted_to(selected).ok_or_else(|| {
        ApiError::bad_request(
            "follow_not_allowed",
            format!(
                "This server follows {}; follow= may only narrow that.",
                configured
                    .follow_name()
                    .unwrap_or_else(|| "a custom selection".to_owned())
            ),
        )
    })
}

/// How long the ordinary response still applies.
///
/// Only long enough to catch an outcome that needed no work to reach — a
/// refusal, or a run that was already finished when this request joined it.
/// Capacity is refused the instant a slot is asked for, which is what keeps
/// `429 At capacity` a real 429 the router can act on rather than a decision
/// buried in a 200 body.
const V1_ANALYZE_GRACE: Duration = Duration::from_millis(250);

/// When the first progress frame goes out, for an analysis still running.
const V1_PROGRESS_FIRST: Duration = Duration::from_secs(1);

/// How often progress is reported after that.
const V1_PROGRESS_EVERY: Duration = Duration::from_secs(5);

/// One `/v1/analyze` request, its query validated before any body is read.
struct V1Analyze {
    request_id: u64,
    started: Instant,
    q: V1LookupQuery,
    budget: FprSelection,
    follow: RequestFollow,
    /// The package as the caller spelled it, and its normalized key.
    purl: Option<(String, String)>,
    /// The exact URL, validated.
    url: Option<String>,
    /// Who the request is on behalf of: its `Atomdrift-Origin`, or failing
    /// that its User-Agent's product token. Sent with every artifact the
    /// analysis files in hopper.
    origin: Option<Origin>,
    /// For a package, the release its answer lists the files of.
    release: Option<release::Release>,
}

impl V1Analyze {
    /// Validate everything the query says. A refusal is a finished response:
    /// an unparseable PURL names what the caller sent on the access line.
    fn parse(
        state: &AppState,
        request_id: u64,
        q: V1LookupQuery,
        origin: Option<Origin>,
    ) -> Result<Self, Box<Response>> {
        let started = Instant::now();
        let reject =
            |code, message: &'static str| Box::new(ApiError::bad_request(code, message).v1());
        let locators = usize::from(!q.purl.is_empty())
            + usize::from(!q.url.is_empty())
            + usize::from(!q.sha256.is_empty());
        if locators > 1 || q.sha256.len() > 1 {
            return Err(Box::new(
                ApiError::new(
                    StatusCode::CONFLICT,
                    "multiple_locators",
                    "Use ?purl=, ?url=, or ?sha256=, not more than one.",
                )
                .v1(),
            ));
        }
        if let Some(raw_sha) = q.sha256.first()
            && burton::parse_sha256_hex(raw_sha).is_none()
        {
            return Err(reject(
                "invalid_sha256",
                "sha256 must be 64 hexadecimal characters.",
            ));
        }
        if !q.sha256.is_empty() && !q.refresh {
            return Err(reject(
                "refresh_required",
                "?sha256= on /v1/analyze requires refresh=1.",
            ));
        }
        if q.refresh && q.sha256.is_empty() {
            return Err(if q.purl.is_empty() && q.url.is_empty() {
                reject("missing_sha256", "refresh=1 requires ?sha256=.")
            } else {
                reject(
                    "multiple_locators",
                    "refresh=1 names exactly one artifact with ?sha256=.",
                )
            });
        }
        // A budget that is not a number is the caller's mistake whichever way
        // they named the artifact, and answering it only after the body has
        // been read would make the same request a 400 or a 503 depending on
        // whether the model happened to be loaded.
        let budget = q.budget().map_err(|e| Box::new(e.v1()))?;
        // Everything this server analyses is filed, whatever policy produced
        // it: a corpus that records a shallower answer than it might have is
        // worth more than one that records nothing at all.
        //
        // TODO(t): Refactor the data model to allow realtime follow reassembly.
        // Dependencies, references, and CI actions belong in their own tables
        // rather than folded into one verdict; a caller's `follow=` is then a
        // view assembled from what is stored, and the question of which policy
        // owns the row stops being asked. Until then hopper is deliberately
        // policy-blind and the last writer wins.
        let follow = RequestFollow {
            policy: v1_follow_policy(&q, state.config.fetch).map_err(|e| Box::new(e.v1()))?,
            refresh: q.refresh,
        };
        let url = match q.url.as_slice() {
            [] => None,
            [url] => {
                let url = url.trim();
                if !valid_upload_source_url(url) {
                    return Err(reject(
                        "invalid_url",
                        "url must be an absolute http, https, ftp, scp, sftp, or tcp URL with no credentials.",
                    ));
                }
                Some(url.to_owned())
            }
            _ => {
                return Err(Box::new(
                    ApiError::new(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "too_many_packages",
                        "Only one exact url may be analyzed per request.",
                    )
                    .v1(),
                ));
            }
        };
        // Kept apart on purpose: the normalized key is what everything
        // downstream is stored and looked up by, the caller's spelling is what
        // the answer is spelled with. See `V1Decision::asked_about`.
        let purl = match q.purl.as_slice() {
            [] => None,
            [asked] => match normalize_pkg_purl(asked) {
                Ok(purl) => Some((asked.clone(), purl)),
                Err(message) => {
                    return Err(Box::new(with_subject(
                        ApiError::bad_request("invalid_purl", message).v1(),
                        Subject::purl(asked, None),
                    )));
                }
            },
            _ => {
                return Err(reject(
                    "too_many_packages",
                    "Only one package may be analyzed per request.",
                ));
            }
        };
        let release = purl
            .as_ref()
            .map(|(_, key)| release::Release::new(state.corpus.clone(), key.clone(), q.fresh));
        Ok(Self {
            request_id,
            started,
            q,
            budget,
            follow,
            purl,
            url,
            origin,
            release,
        })
    }

    fn elapsed_ms(&self) -> u64 {
        scan::duration_ms(self.started.elapsed())
    }
}

/// POST /v1/analyze — analyze an artifact and answer with a decision.
///
/// The whole point of this route over `/analyze-purl` is that it survives being
/// slow. A proxy between us and the caller gives up on a silent connection —
/// measured at 125 seconds in front of this fleet — and tears it down, which
/// costs the caller an analysis that in fact completed: the worker finishes,
/// files its verdict, and answers the next asker in milliseconds, but the reply
/// to *this* request had nowhere to go.
///
/// So the answer starts before it is known. Nothing is sent for the first
/// [`V1_ANALYZE_GRACE`], because most analyses finish inside it and deserve an
/// ordinary response with an ordinary status code. Past that the response
/// begins — headers, then a progress frame after [`V1_PROGRESS_FIRST`] and
/// every [`V1_PROGRESS_EVERY`] — and the connection stops being idle, so
/// nothing between here and the caller has cause to cut it. The decision
/// follows whenever the analysis lands.
///
/// A locator can name an artifact, and the artifact itself is another way in:
/// a caller holding bytes nobody has published has nothing to locate them by.
/// Which one is meant is decided by what arrived, not by a header the caller
/// has to remember: bytes are an artifact, and no bytes means the package
/// named in the query.
pub(super) async fn v1_analyze(
    State(state): State<Arc<AppState>>,
    Extension(request_id): Extension<RequestId>,
    raw: axum::extract::RawQuery,
    headers: HeaderMap,
    body: axum::body::Body,
) -> Response {
    let request_id = request_id.get();
    let q = V1LookupQuery::parse(raw.0.as_deref()).with_fresh_header(&headers);
    let req = match V1Analyze::parse(&state, request_id, q, Origin::from_headers(&headers)) {
        Ok(req) => req,
        Err(rejected) => return *rejected,
    };

    // Memory is checked before the body is read: an artifact of up to
    // `--max-size-mb` is read only by a server with room for it. Full admission
    // waits until it has to analyze, so a verdict already held for these bytes
    // is answered even by a server whose startup failed. A refresh may be
    // answered from what is already held, so it is admitted once it has to
    // analyze.
    if !req.q.refresh
        && !body.is_end_stream()
        && let Err(refusal) = state.check_memory().await
    {
        return refusal.v1();
    }
    let (bytes, sha) = match read_body(body, state.config.max_body_size).await {
        Ok(read) => read,
        Err(refusal) => {
            tracing::warn!(
                id = request_id,
                status = refusal.status.as_u16(),
                "request body refused"
            );
            return refusal.v1();
        }
    };
    if !bytes.is_empty() {
        if req.q.refresh {
            return ApiError::bad_request(
                "sha256_with_body",
                "Use either ?sha256=&refresh=1 or an uploaded artifact, not both.",
            )
            .v1();
        }
        let filename = headers.get("x-filename").and_then(|v| v.to_str().ok());
        return analyze_bytes(&state, &req, filename, bytes, sha).await;
    }
    if req.q.refresh {
        return refresh(&state, &req).await;
    }
    if let Some(url) = req.url.clone() {
        if !valid_http_url(&url) {
            return ApiError::bad_request(
                "invalid_url",
                "url must be an absolute http or https URL.",
            )
            .v1();
        }
        return analyze_url(&state, &req, url).await;
    }
    if req.purl.is_some() {
        return analyze_purl(&state, &req).await;
    }
    ApiError::bad_request(
        "missing_package",
        "Name an artifact with ?purl= or ?url=, or send it as the body.",
    )
    .v1()
}

/// Read a request body of at most `limit` bytes, hashing it as it arrives so
/// the digest costs no second pass over the bytes, and none of it at once.
async fn read_body(
    body: axum::body::Body,
    limit: usize,
) -> Result<(bytes::Bytes, String), ApiError> {
    let too_large = || {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "artifact_too_large",
            format!("The artifact exceeds the {limit} byte limit."),
        )
    };
    // A declared Content-Length past the limit is refused before a byte is
    // buffered; the running check below still bounds a body that lies or
    // declares nothing.
    let declared = body.size_hint().lower();
    if declared > limit as u64 {
        return Err(too_large());
    }
    let mut buffered = super::body::Buffered::new(usize::try_from(declared).unwrap_or(0));
    let mut stream = body.into_data_stream();
    let mut digest = Sha256::new();
    let mut len = 0_usize;
    loop {
        let next = std::future::poll_fn(|cx| {
            futures_core::Stream::poll_next(std::pin::Pin::new(&mut stream), cx)
        });
        let Ok(next) = tokio::time::timeout(super::BODY_IDLE_TIMEOUT, next).await else {
            return Err(super::body_idle_timeout());
        };
        let Some(chunk) = next else {
            break;
        };
        let chunk = chunk.map_err(|e| {
            tracing::warn!(error = %e, "request body could not be read");
            ApiError::bad_request("unreadable_body", "The request body could not be read.")
        })?;
        len = len.saturating_add(chunk.len());
        if len > limit {
            return Err(too_large());
        }
        digest.update(&chunk);
        buffered.push(&chunk).map_err(unbuffered)?;
    }
    let bytes = buffered.finish().map_err(unbuffered)?;
    Ok((bytes, crate::worker::hex(&digest.finalize())))
}

fn unbuffered(error: std::io::Error) -> ApiError {
    tracing::error!(%error, "request body could not be spooled to disk");
    ApiError::new(
        StatusCode::INSUFFICIENT_STORAGE,
        "body_not_buffered",
        "The request body could not be buffered.",
    )
}

/// Analyze the bytes a caller sent, rather than a package they named.
///
/// The digest is the identity, so two callers uploading the same artifact share
/// one analysis exactly as two callers naming one PURL do. A `?purl=` sent with
/// the bytes is a claim nobody checked, so the answer never repeats it: not in
/// `purl`, not in `X-Scan-Purl`. Bytes are named by their digest alone, or a
/// caching caller would file an analysis of arbitrary bytes under a reputable
/// package's name.
async fn analyze_bytes(
    state: &Arc<AppState>,
    req: &V1Analyze,
    filename: Option<&str>,
    bytes: bytes::Bytes,
    sha: String,
) -> Response {
    let request_id = req.request_id;
    // The name only decides how cleave types the bytes, so a caller that sends
    // none still gets an analysis — of an artifact typed by content rather than
    // by extension.
    let filename = filename
        .map(sanitize_upload_filename)
        // `""` and `.` are no name at all: they would type the bytes by
        // nothing and label the report with a blank.
        .filter(|name| !name.is_empty() && name != ".")
        .unwrap_or_else(|| format!("upload-{request_id}"));

    // Already answered? The digest is in hand before any temp file exists, so
    // this costs one index probe against the very artifact the caller sent;
    // without it, re-uploading something this worker has already analyzed
    // pays for the whole analysis again.
    //
    // Resolved by digest and by digest ALONE. The PURL must not reach the
    // resolver here, and this is not a style preference — passing it was a
    // false negative with a CVE's shape. Hopper answers a `?sha256=…&purl=…`
    // query on either key, so an upload of arbitrary bytes carrying `?purl=` of
    // a package the corpus knows came back with *that package's* verdict:
    // 25 bytes of text sent as `?purl=pkg:npm/chalk@5.3.0` would be answered
    // `allow` under chalk's digest without the bytes ever being looked at. Anything can be laundered through a
    // reputable coordinate that way, which is precisely the attack this route
    // exists to catch. What is asked about is the digest, which is the only
    // thing an upload actually names; the caller's PURL is grafted back on
    // afterwards as provenance, which is all it ever was.
    //
    // Only an answer short-circuits. `unanalyzed` means nobody has analyzed
    // these bytes, which is why the caller sent them, and `unavailable` means
    // we could not find out — turning either into an answer would report on
    // work never done.
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(Some(&sha), None, None)
    {
        let (decided, source) =
            decide(state.corpus.as_deref(), &key, req.budget, req.q.fresh).await;
        if decided.is_answerable()
            && let Some(mut resp) = held_answer(state, req, &decided, source).await
        {
            tracing::info!(
                id = request_id,
                sha256 = %sha,
                size_bytes = bytes.len(),
                ms = req.elapsed_ms(),
                kind = if decided.is_verdict() { "verdict" } else { "derived" },
                "--> POST /v1/analyze (bytes; answered from what we already knew; no slot spent)"
            );
            // A local verdict is not enough to satisfy a persisted upload: the
            // original analysis may have lost its request-scoped bytes before
            // the asynchronous uploader read them. Re-offer them, so a cached
            // answer can repair a missing hopper row without another analysis.
            repair(state, req, &filename, &sha, bytes);
            resp.extensions_mut().insert(Subject::sha256(&sha));
            return resp;
        }
        tracing::info!(
            id = request_id,
            sha256 = %sha,
            "no verdict held for these bytes; analyzing"
        );
    }

    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }

    let attachment = state.flights.join(FlightKey::sha_follow(
        sha.clone(),
        req.follow.policy.selection_bits(),
        state.config.fetch.selection_bits(),
    ));
    if attachment.leads() {
        tracing::info!(
            id = request_id,
            sha256 = %sha,
            size_bytes = bytes.len(),
            filename = %filename,
            url = req.url.as_deref(),
            origin = req.origin.as_ref().map(Origin::as_str),
            "--> POST /v1/analyze (bytes)"
        );
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Bytes {
                filename,
                bytes,
                source_url: req.url.clone(),
            },
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, sha256 = %sha, "--> POST /v1/analyze (bytes; joined a run already in flight)");
    }
    answer(req, attachment, Named::Upload { sha256: sha }).await
}

/// Re-offer bytes already analyzed to hopper, off the reactor and at most
/// [`super::MAX_REPAIRS`] at once: each holds the whole upload until it is
/// staged, and a repeat past the bound is skipped — the next repeat of the
/// same artifact repairs it instead.
fn repair(state: &AppState, req: &V1Analyze, filename: &str, sha: &str, bytes: bytes::Bytes) {
    let Some(uploader) = state.uploader.clone() else {
        return;
    };
    let (request_id, origin, source_url) = (req.request_id, req.origin.clone(), req.url.clone());
    let Ok(permit) = Arc::clone(&state.repairs).try_acquire_owned() else {
        tracing::debug!(id = request_id, sha256 = %sha, "repair skipped: enough already in flight");
        return;
    };
    let (filename, sha) = (filename.to_owned(), sha.to_owned());
    state.tasks.spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let Some(artifact) =
                analyze::upload_artifact(&filename, &sha, bytes.len(), source_url.as_deref())
            else {
                return;
            };
            match uploader.submit_artifact_bytes_durable(artifact, &bytes, origin.as_ref()) {
                Ok(()) => {}
                // A repair is opportunistic: with staging full, it waits for
                // the next request.
                Err(scan::upload::StageError::Full) => {
                    tracing::debug!(id = request_id, sha256 = %sha, "repair skipped: staging is full");
                }
                Err(error) => tracing::error!(
                    id = request_id,
                    sha256 = %sha,
                    origin = origin.as_ref().map(Origin::as_str),
                    %error,
                    "upload: could not stage cached artifact for hopper"
                ),
            }
        })
        .await;
    });
}

/// `?sha256=…&refresh=1`: reconcile a digest with hopper, analyzing it here
/// when hopper's verdict is missing or from other traits.
async fn refresh(state: &Arc<AppState>, req: &V1Analyze) -> Response {
    let request_id = req.request_id;
    // Trimmed as `parse` validated it: the digest becomes a hopper URL path and
    // is compared against the fetched bytes' digest, so it must be exactly the
    // 64 hex characters that were checked.
    let Some(sha) = req
        .q
        .sha256
        .first()
        .map(|sha| sha.trim().to_ascii_lowercase())
    else {
        return ApiError::bad_request("missing_sha256", "refresh=1 requires ?sha256=.").v1();
    };
    // The local index is already namespaced by the currently loaded traits
    // version. It is the cheapest and most reliable answer, and a refresh must
    // not turn a valid Scan-local result into a Hopper dependency merely to
    // prove what Scan already knows.
    if !req.q.full {
        let key = sha.clone();
        if let Some(verdict) = index_query(move |index| index.sha(&key)).await.flatten() {
            let mut resp = answered(
                V1Decision::stored_with_policy(&verdict, None, req.budget),
                Source::Index,
                req.elapsed_ms(),
            );
            resp.extensions_mut().insert(Subject::sha256(&sha));
            tracing::info!(id = request_id, sha256 = %sha, "refresh answered from Scan's current local index");
            return resp;
        }
    }

    let Some(corpus) = state.corpus.as_ref() else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "hopper_unavailable",
            "refresh requires a configured Hopper corpus.",
        )
        .v1();
    };

    let (reached, source) = corpus
        .known_with_source(Some(&sha), None, /* fresh = */ true)
        .await;
    if let Reached::Record(record) = reached {
        // Reads the installed traits on first use, so off the reactor.
        let local = tokio::task::spawn_blocking(scan::corpus_precheck::local_traits)
            .await
            .ok()
            .flatten();
        if same_analyzer(&record, local.as_deref()) {
            let decided = V1Decision::corpus(
                &record,
                Some(&sha),
                None,
                req.budget.resolve(record.default_fpr),
            );
            if let Some(mut resp) = held_answer(state, req, &decided, Source::from(source)).await {
                if let Some(name) = req.follow.policy.follow_name()
                    && let Ok(value) = HeaderValue::from_str(&name)
                {
                    resp.headers_mut().insert("X-Scan-Follow", value);
                }
                resp.extensions_mut().insert(Subject::sha256(&sha));
                tracing::info!(id = request_id, sha256 = %sha, traits_version = ?record.traits_version, "refresh answered from Hopper at the current traits version");
                return resp;
            }
        }
    }

    let sample = match corpus.sample(&sha, state.config.max_body_size).await {
        Ok(sample) => sample,
        Err(message) => {
            // The detail names internal addresses; it stays in the log.
            tracing::warn!(id = request_id, sha256 = %sha, error = %message, "refresh could not fetch sample bytes from Hopper");
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "sample_unavailable",
                "Hopper could not serve the sample.",
            )
            .v1();
        }
    };
    if sample.sha256 != sha {
        tracing::error!(id = request_id, sha256 = %sha, fetched_sha256 = %sample.sha256, "Hopper returned bytes with the wrong digest");
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            "sample_digest_mismatch",
            "Hopper returned bytes that do not match the requested SHA-256.",
        )
        .v1();
    }
    if let Err(refusal) = state.admit_request(request_id).await {
        return refusal.v1();
    }
    let filename = format!("refresh-{}", sha.chars().take(12).collect::<String>());
    tracing::info!(id = request_id, sha256 = %sha, size_bytes = sample.bytes.len(), "Hopper verdict missing or stale; analyzing fetched bytes");
    analyze_bytes(state, req, Some(&filename), sample.bytes, sample.sha256).await
}

/// Analyze an exact URL, fetched verbatim, unless what we already know answers
/// it: the bytes this URL last served, while that alias is fresh.
async fn analyze_url(state: &Arc<AppState>, req: &V1Analyze, url: String) -> Response {
    let request_id = req.request_id;
    // The same preflight `analyze_purl` makes, through the same `decide` the
    // lookup uses: without it every repeat paid a download and an analysis
    // for an answer the index already held.
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(None, None, Some(&url))
    {
        let (decided, source) =
            decide(state.corpus.as_deref(), &key, req.budget, req.q.fresh).await;
        let decided = decided.with_url(Some(&url));
        if decided.is_answerable()
            && let Some(mut resp) = held_answer(state, req, &decided, source).await
        {
            tracing::info!(
                id = request_id,
                url = %url,
                ms = req.elapsed_ms(),
                "--> POST /v1/analyze (answered from what we already knew; no slot spent)"
            );
            resp.extensions_mut().insert(Subject::url(&url, None));
            return resp;
        }
        tracing::info!(id = request_id, url = %url, "no verdict held; analyzing");
    }
    if let Err(refusal) = state.admit_request(request_id).await {
        return refusal.v1();
    }
    let attachment = state.flights.join(FlightKey::url_follow(
        url.clone(),
        req.follow.policy.selection_bits(),
        state.config.fetch.selection_bits(),
    ));
    if attachment.leads() {
        tracing::info!(id = request_id, url = %url, origin = req.origin.as_ref().map(Origin::as_str), "--> POST /v1/analyze");
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Url(url.clone()),
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, url = %url, "--> POST /v1/analyze (joined a run already in flight)");
    }
    let named = Named::Url(url);
    answer(req, attachment, named).await
}

/// Analyze a package named by PURL, unless what we already know answers it.
async fn analyze_purl(state: &Arc<AppState>, req: &V1Analyze) -> Response {
    let request_id = req.request_id;
    let Some((asked, purl)) = req.purl.clone() else {
        return ApiError::bad_request("missing_package", "Name an artifact with ?purl=.").v1();
    };

    // Already answered?
    //
    // This is the expensive door into the question `/v1/lookup` answers
    // cheaply, and until it asked, every caller paid a full download-and-
    // classify for an artifact this worker already held a verdict for.
    // Measured against production, three consecutive analyses of
    // pkg:cargo/tokio@1.40.0 ran 291s, 161s and 116s while `/v1/lookup`
    // answered the same question from the index in a single hop.
    //
    // Resolved exactly the way the lookup resolves it — same normalization,
    // same index-then-corpus order, same budget — because two routes answering
    // one question differently is worse than either answer alone. Only an
    // answer short-circuits: `unanalyzed` is the whole reason the caller is
    // here, and `unavailable` means we could not find out — turning that into
    // a refusal to work would make a corpus outage look like an answer.
    if !req.q.reanalyze
        && !req.q.refresh
        && let Ok(key) = Key::parse(None, Some(&asked), None)
    {
        let (decided, source) =
            decide(state.corpus.as_deref(), &key, req.budget, req.q.fresh).await;
        let decided = decided.asked_about(Some(&asked));
        let kind = if decided.is_verdict() {
            "verdict"
        } else {
            "derived"
        };
        if !decided.is_answerable() {
            tracing::info!(id = request_id, purl = %purl, "no verdict held; analyzing");
        } else {
            match release::held(req.release.as_ref(), decided, req.budget, &asked).await {
                Ok(answer) => match held_answer(state, req, &answer, source).await {
                    Some(mut resp) => {
                        tracing::info!(
                            id = request_id,
                            purl = %purl,
                            ms = req.elapsed_ms(),
                            kind,
                            "--> POST /v1/analyze (answered from what we already knew; no slot spent)"
                        );
                        resp.extensions_mut().insert(Subject::purl(&purl, None));
                        return resp;
                    }
                    None => {
                        tracing::info!(id = request_id, purl = %purl, "no full result held; analyzing");
                    }
                },
                Err(unsettled) => {
                    tracing::info!(id = request_id, purl = %purl, unsettled, "files of the release are unanalyzed; analyzing")
                }
            }
        }
    }

    // Admitted only once it has to analyze: there is no body to protect, and
    // an answer already held costs nothing to serve, even from a server whose
    // startup failed.
    if let Err(refusal) = state.admit_request(request_id).await {
        return refused(req, &refusal);
    }

    let attachment = state.flights.join(FlightKey::purl_follow(
        purl.clone(),
        req.follow.policy.selection_bits(),
        state.config.fetch.selection_bits(),
    ));
    if attachment.leads() {
        tracing::info!(id = request_id, purl = %purl, origin = req.origin.as_ref().map(Origin::as_str), "--> POST /v1/analyze");
        analyze::lead(
            state,
            request_id,
            attachment.flight(),
            Job::Purl(purl.clone()),
            req.follow,
            req.origin.clone(),
        );
    } else {
        tracing::info!(id = request_id, purl = %purl, "--> POST /v1/analyze (joined a run already in flight)");
    }
    // Named, not analyzed from bytes, so there is always a coordinate: the
    // normalized one keys everything, and `asked` is what the caller typed.
    let named = Named::Purl { key: purl, asked };
    answer(req, attachment, named).await
}

/// A request refused admission, named with the follow policy it would have
/// run under — as every other analyze answer is, refusals included.
fn refused(req: &V1Analyze, refusal: &ApiError) -> Response {
    let mut resp = refusal.v1();
    if let Some(name) = req.follow.policy.follow_name()
        && let Ok(value) = HeaderValue::from_str(&name)
    {
        resp.headers_mut().insert("X-Scan-Follow", value);
    }
    resp
}

/// A held verdict as the request wants it: the decision, or with `full=1` the
/// full result hopper holds for the bytes it names, `None` when there is none
/// and only an analysis can produce one.
async fn held_answer(
    state: &AppState,
    req: &V1Analyze,
    decided: &impl serde::Serialize,
    source: Source,
) -> Option<Response> {
    if !req.q.full {
        return Some(answered(decided, source, req.elapsed_ms()));
    }
    let mut resp = held_full(
        state.corpus.as_deref(),
        decided,
        req.q.fresh || req.q.refresh,
    )
    .await?;
    resp.headers_mut()
        .insert("X-Total-Ms", req.elapsed_ms().into());
    Some(resp)
}

/// The full result hopper holds for the bytes `decided` is about.
pub(super) async fn held_full(
    corpus: Option<&super::corpus::Corpus>,
    decided: &impl serde::Serialize,
    fresh: bool,
) -> Option<Response> {
    // Read off the wire form: a release's answer is its worst file's, which
    // only the serialized answer settles.
    let decided = serde_json::to_value(decided).ok()?;
    let sha = decided.get("sha256")?.as_str()?;
    let (body, source) = corpus?.full_result(sha, fresh).await?;
    let mut resp = body.into_response();
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static(scan::upload::RESULT_CONTENT_TYPE),
    );
    headers.insert("X-Scan-Source", Source::from(source).into());
    Some(resp)
}

/// A decision answered without an analysis.
fn answered(decided: impl serde::Serialize, source: Source, elapsed_ms: u64) -> Response {
    let mut resp = Json(decided).into_response();
    resp.headers_mut().insert("X-Total-Ms", elapsed_ms.into());
    resp.headers_mut().insert("X-Scan-Source", source.into());
    resp
}

/// The package a request is about, in the three spellings that are not
/// interchangeable.
///
/// Collapsing them into one string is what produced the bug this exists to
/// prevent: `key` is what the index and the corpus are keyed by, `asked` is
/// what the caller typed and what the answer is spelled with, and `subject`
/// labels logs and progress — the digest, when an upload named no coordinate
/// at all.
pub(super) enum Named {
    /// A package: `key` is the normalized coordinate, `asked` the caller's.
    Purl { key: String, asked: String },
    /// An exact URL, keyed and answered as given.
    Url(String),
    /// Uploaded bytes, labeled by their digest, which is never a locator. A
    /// coordinate sent with them is not echoed (see `analyze_bytes`).
    Upload { sha256: String },
}

impl Named {
    /// What the index and the corpus are keyed by.
    fn key(&self) -> Option<&str> {
        match self {
            Self::Purl { key, .. } => Some(key),
            Self::Url(url) => Some(url),
            Self::Upload { .. } => None,
        }
    }

    /// What logs and progress are labeled with.
    fn subject(&self) -> &str {
        match self {
            Self::Purl { key, .. } => key,
            Self::Url(url) => url,
            Self::Upload { sha256 } => sha256,
        }
    }

    /// The field a frame names the artifact in.
    fn locator_field(&self) -> &'static str {
        match self {
            Self::Purl { .. } => "purl",
            Self::Url(_) => "url",
            Self::Upload { .. } => "sha256",
        }
    }

    /// The artifact as a frame names it: the caller's spelling, or the digest
    /// for an upload with no coordinate.
    fn locator(&self) -> &str {
        match self {
            Self::Purl { asked, .. } => asked,
            Self::Url(url) => url,
            Self::Upload { sha256 } => sha256,
        }
    }

    /// The access-line subject: an upload with no coordinate is named by its
    /// digest, never logged as a `purl`.
    fn access_subject(&self) -> Subject {
        match self {
            Self::Purl { key, .. } => Subject::purl(key, None),
            Self::Url(url) => Subject::url(url, None),
            Self::Upload { sha256 } => Subject::sha256(sha256),
        }
    }

    /// A finished analysis, as a decision about this artifact.
    ///
    /// An upload has no locator, and the digest is not one: passing it here
    /// would put a sha256 in the `purl` field, where `/v1/lookup` reports null
    /// for the same artifact. The verdict is stored under the normalized key;
    /// only the answer going back out is spelled the caller's way.
    fn decision(&self, result: &scan::engine::ScanResult, budget: FprSelection) -> V1Decision {
        match self {
            Self::Purl { key, asked } => {
                let verdict = scan::lookup::Verdict::from_scan(result, Some(key));
                V1Decision::stored_with_policy(&verdict, Some(key), budget).asked_about(Some(asked))
            }
            Self::Url(url) => {
                let verdict = scan::lookup::Verdict::from_scan(result, None);
                V1Decision::stored_with_policy(&verdict, None, budget).with_url(Some(url))
            }
            Self::Upload { .. } => {
                let verdict = scan::lookup::Verdict::from_scan(result, None);
                V1Decision::stored_with_policy(&verdict, None, budget).asked_about(None)
            }
        }
    }

    /// No decision about this artifact, spelled as a decision would be.
    fn unavailable(&self) -> V1Decision {
        match self {
            Self::Purl { key, asked } => {
                V1Decision::unavailable(None, Some(key)).asked_about(Some(asked))
            }
            Self::Url(url) => V1Decision::unavailable(None, None).with_url(Some(url)),
            Self::Upload { .. } => V1Decision::unavailable(None, None).asked_about(None),
        }
    }
}

/// The per-request framing an answer renders with: the budget the decision
/// cites, the clock its `elapsed_ms` fields count from, the follow policy
/// named on its headers.
struct V1Framing {
    request_id: u64,
    budget: FprSelection,
    started: Instant,
    follow: Option<String>,
    /// Whether the answer is the full result rather than the decision.
    full: bool,
    /// For a package, the release its answer lists the files of.
    release: Option<release::Release>,
}

/// Answer within the grace window if the analysis lands inside it, otherwise
/// as a stream.
async fn answer(req: &V1Analyze, attachment: Attachment, named: Named) -> Response {
    let framing = V1Framing {
        request_id: req.request_id,
        budget: req.budget,
        started: req.started,
        follow: req.follow.policy.follow_name(),
        full: req.q.full,
        release: req.release.clone(),
    };
    // Inside the grace window the ordinary response still applies, which is
    // what keeps `429 At capacity` a real 429 the router can act on rather than
    // a decision buried in a 200 body.
    let waited = tokio::time::timeout(V1_ANALYZE_GRACE, attachment.flight().wait()).await;
    match waited {
        Ok(outcome) => {
            let answer = match outcome.as_ref() {
                Outcome::Report(result) if !framing.full => {
                    let decided = named.decision(result, framing.budget);
                    Some(
                        release::finish(framing.release.as_ref(), &named, decided, framing.budget)
                            .await,
                    )
                }
                _ => None,
            };
            outcome_response(&outcome, answer, &named, &framing, !attachment.leads())
        }
        Err(_) => {
            tracing::info!(id = req.request_id, subject = %named.subject(), "answering as a stream");
            streamed(attachment, named, framing)
        }
    }
}

/// The full result: the version 8 body hopper is sent, without the worker
/// name. A body that cannot be written is logged and answered as a failure.
fn full_result(
    result: &scan::engine::ScanResult,
    named: &Named,
    request_id: u64,
) -> Result<Vec<u8>, ApiError> {
    result.full_body(scan::engine::Members::Kept).ok_or_else(|| {
        tracing::error!(id = request_id, subject = %named.subject(), "full result could not be written");
        ApiError::internal()
    })
}

/// A finished analysis, as a decision (`answer`, when it is already
/// finished), or as the full result when that was asked for.
fn outcome_response(
    outcome: &Outcome,
    answer: Option<release::WithFiles>,
    named: &Named,
    framing: &V1Framing,
    shared: bool,
) -> Response {
    let mut resp = match outcome {
        Outcome::Report(result) => {
            let mut resp = if framing.full {
                full_result(result, named, framing.request_id).map_or_else(
                    |refusal| refusal.v1(),
                    |body| {
                        (
                            [(
                                axum::http::header::CONTENT_TYPE,
                                HeaderValue::from_static(scan::upload::RESULT_CONTENT_TYPE),
                            )],
                            body,
                        )
                            .into_response()
                    },
                )
            } else {
                let answer =
                    answer.unwrap_or_else(|| named.decision(result, framing.budget).into());
                Json(answer).into_response()
            };
            resp.headers_mut().insert(
                "X-Total-Ms",
                scan::duration_ms(framing.started.elapsed()).into(),
            );
            // Whether this answer cost an analysis. The route is the same
            // either way, but a run served from the analysis cache did no work
            // and one that reached the pipeline did — and a caller measuring
            // what its fleet spends cannot tell those apart from the route.
            resp.headers_mut().insert(
                "X-Scan-Source",
                if result.analysis_cached {
                    Source::Cached
                } else {
                    Source::Analysis
                }
                .into(),
            );
            resp
        }
        // A refusal keeps its status: the caller's router uses it to send the
        // work somewhere that can take it, which a decision in a 200 body
        // cannot be made to do.
        Outcome::Failed(refusal) => refusal.v1(),
    };
    // Which question this answer answers. The caller resolved a policy before
    // asking, but only this server knows what it applied on top of its own
    // configuration, and the answer has to be filed under what was applied
    // rather than what was requested. On refusals too: a caller correlating a
    // retry should not have to infer which policy was in play.
    if let Some(name) = framing.follow.as_deref()
        && let Ok(value) = HeaderValue::from_str(name)
    {
        resp.headers_mut().insert("X-Scan-Follow", value);
    }
    // The normalized coordinate, so a caching caller can file one entry per
    // artifact rather than one per spelling.
    //
    // The body is spelled with `asked` on purpose: an answer should come back
    // in the words the question was put in. But a cache keyed on those words
    // holds `v4.4.0+incompatible` and `v4.4.0%2Bincompatible` as two packages
    // and buys the same analysis twice. Only this server knows they are one
    // coordinate, because only this server ran them through the normalizer,
    // so it is this server that has to say so.
    if let Some(key) = named.key()
        && let Ok(value) = HeaderValue::from_str(key)
    {
        resp.headers_mut().insert("X-Scan-Purl", value);
    }
    if shared {
        resp.extensions_mut().insert(super::access::Shared);
    }
    resp.extensions_mut().insert(named.access_subject());
    resp
}

/// The `reason` a streamed failure carries, when the status says the artifact
/// itself could not be obtained rather than that this fleet fell over.
///
/// 422 is what [`ApiError::from_analysis`] renders for
/// [`scan::fetch::Unretrievable`]; 413 is an artifact past the size limit.
/// Both are facts about the package that will not change if the caller retries
/// against a healthier worker, and both are what poppy files under download
/// failures rather than its error rate. Every other status — 500, 504, 429, a
/// worker starting up — is about us, and stays an unqualified outage.
fn unretrievable_reason(status: StatusCode) -> Option<&'static str> {
    match status {
        StatusCode::UNPROCESSABLE_ENTITY => Some("unretrievable"),
        StatusCode::PAYLOAD_TOO_LARGE => Some("too_large"),
        _ => None,
    }
}

/// A progress frame for a run still going. The phase is read off the flight,
/// so a follower reports the run it rides however that run is named.
fn progress_frame(attachment: &Attachment, named: &Named, started: Instant) -> serde_json::Value {
    let mut frame = serde_json::json!({
        "state": "analyzing",
        "elapsed_ms": scan::duration_ms(started.elapsed()),
        "phase": attachment.flight().phase(),
    });
    frame[named.locator_field()] = serde_json::Value::String(named.locator().to_owned());
    frame
}

/// The same answer, delivered as a stream that reports progress until the
/// analysis lands.
///
/// Newline-delimited JSON: zero or more progress frames, then the decision —
/// or, with `full=1`, the full result's lines, starting with its `"v":8`
/// header. A caller reads lines until one carries `decision` (or `v`), and
/// that is the answer;
/// an analysis that finishes before the first frame is due emits nothing but
/// the decision, so a fast call still looks like a single JSON object and still
/// parses as one.
///
/// Progress is real rather than a keepalive. The phase a run is in is already
/// tracked for the watchdog, so saying it costs nothing and turns a silent
/// connection into one a caller can watch — which is also what stops anything
/// between here and them from concluding the connection is idle and cutting it.
///
/// Committing to `200` here is the trade: the status goes out before the
/// outcome is known, so a failure past the grace window arrives as a decision
/// of `unavailable` rather than a 5xx. That is the v1 contract either way — a
/// caller reads `decision`, not the status line — and the alternative on this
/// path is not a truthful 504 but a severed connection and no answer at all.
/// The access line marks the response `streamed`, and the stream logs its own
/// outcome under the same id.
fn streamed(attachment: Attachment, named: Named, framing: V1Framing) -> Response {
    let V1Framing {
        request_id,
        budget,
        started,
        follow,
        full,
        release,
    } = framing;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    let canonical = named.key().map(str::to_owned);
    let access_subject = named.access_subject();
    tokio::spawn(async move {
        let flight = Arc::clone(attachment.flight());
        let mut waiting = std::pin::pin!(flight.wait());
        let mut next = V1_PROGRESS_FIRST;
        let outcome = loop {
            tokio::select! {
                outcome = &mut waiting => break outcome,
                () = tokio::time::sleep(next) => {
                    next = V1_PROGRESS_EVERY;
                    // A caller that has gone away shows up here as a closed
                    // channel, which ends the stream. The analysis keeps going:
                    // it is not this connection's to lose.
                    if !v1_send(&tx, &progress_frame(&attachment, &named, started)).await {
                        tracing::info!(id = request_id, subject = %named.subject(), "stream closed by the caller; the analysis continues");
                        return;
                    }
                }
            }
        };
        // Held to here: an attachment dropped early would tell the flight
        // nobody is waiting on this analysis while somebody is.
        drop(attachment);
        let elapsed = scan::duration_ms(started.elapsed());
        let decided = match outcome.as_ref() {
            Outcome::Report(result) => {
                tracing::info!(id = request_id, subject = %named.subject(), elapsed_ms = elapsed, "streamed analysis answered");
                if full {
                    // The body's lines end the stream, its header first: a
                    // reader takes a line carrying `"v":8` as the start of the
                    // answer and everything after it as the rest of it.
                    match full_result(result, &named, request_id) {
                        Ok(body) => {
                            let _ = tx.send(Ok(bytes::Bytes::from(body))).await;
                            return;
                        }
                        Err(_) => named.unavailable().into(),
                    }
                } else {
                    let decided = named.decision(result, budget);
                    release::finish(release.as_ref(), &named, decided, budget).await
                }
            }
            Outcome::Failed(refusal) if refusal.status == StatusCode::TOO_MANY_REQUESTS => {
                // Refused after the stream began (a big whale found every slot
                // taken). Not a decision: the stream ends without one, which a
                // router reads as "hand this to a worker with room". A decision
                // here would be final and wrong — the package was never looked
                // at.
                tracing::warn!(id = request_id, subject = %named.subject(), elapsed_ms = elapsed, "streamed analysis refused; ending without a decision");
                let mut frame = serde_json::json!({
                    "state": "refused",
                    "elapsed_ms": elapsed,
                });
                if let (Some(frame), serde_json::Value::Object(body)) =
                    (frame.as_object_mut(), refusal.v1_body())
                {
                    frame.extend(body);
                }
                frame[named.locator_field()] =
                    serde_json::Value::String(named.locator().to_owned());
                v1_send(&tx, &frame).await;
                return;
            }
            Outcome::Failed(refusal) => {
                tracing::warn!(id = request_id, subject = %named.subject(), status = refusal.status.as_u16(), elapsed_ms = elapsed, "streamed analysis failed");
                // An artifact nobody can download is not an outage, and the
                // difference is already drawn on the unstreamed path, where an
                // unretrievable package is a 422. Collapsing every failure into
                // a bare `unavailable` put that back for every streamed caller,
                // which is all of them: poppy asks with `Accept:
                // application/x-ndjson`, so it never saw the 422 and scored a
                // dead package as a beamline outage. On 2026-09-17 one deleted
                // GitHub repo — whose twelve versions proxy.golang.org still
                // lists from cache and can no longer serve — paged the fleet
                // that way.
                //
                // The decision stays `unavailable`: we still did not answer,
                // and a caller must not read an assessment into it. What
                // changes is that `reason` says whose failure it was, which
                // beamline already relays verbatim.
                let reason = unretrievable_reason(refusal.status);
                named.unavailable().because(reason).into()
            }
        };
        v1_send(&tx, &decided).await;
    });

    let mut resp = Response::new(axum::body::Body::from_stream(ChannelStream(rx)));
    let headers = resp.headers_mut();
    // NDJSON, because the body is a sequence rather than one document. A caller
    // that only wants the answer reads the last line.
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    // Nothing may buffer this: a proxy that holds the bytes back to measure the
    // body defeats the only thing progress frames are for.
    headers.insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    headers.insert("X-Accel-Buffering", HeaderValue::from_static("no"));
    headers.insert("X-Scan-Source", Source::Analysis.into());
    // See `outcome_response`. These headers go out before the first progress
    // frame, so a caller knows how to file the decision before it arrives.
    if let Some(name) = follow
        && let Ok(value) = HeaderValue::from_str(&name)
    {
        headers.insert("X-Scan-Follow", value);
    }
    if let Some(key) = canonical.as_deref()
        && let Ok(value) = HeaderValue::from_str(key)
    {
        headers.insert("X-Scan-Purl", value);
    }
    resp.extensions_mut().insert(access_subject);
    resp.extensions_mut().insert(super::access::Streamed);
    resp
}

/// Write one NDJSON line. Reports whether the caller is still there.
async fn v1_send<T: serde::Serialize>(
    tx: &tokio::sync::mpsc::Sender<Result<bytes::Bytes, std::io::Error>>,
    frame: &T,
) -> bool {
    // Not skipped: a caller missing a frame, the decision above all, would
    // wait on an answer that never comes. The stream ends in an error, so
    // the caller sees a cut-short answer rather than a quiet one.
    let mut line = match serde_json::to_vec(frame) {
        Ok(line) => line,
        Err(error) => {
            tracing::error!(%error, "v1 stream frame did not serialize; ending the stream");
            let _ = tx
                .send(Err(std::io::Error::other("frame did not serialize")))
                .await;
            return false;
        }
    };
    line.push(b'\n');
    tx.send(Ok(bytes::Bytes::from(line))).await.is_ok()
}

/// An mpsc receiver as a body stream. Hand-written so the crate takes the
/// `Stream` trait alone rather than all of futures-util for one adapter.
struct ChannelStream(tokio::sync::mpsc::Receiver<Result<bytes::Bytes, std::io::Error>>);

impl futures_core::Stream for ChannelStream {
    type Item = Result<bytes::Bytes, std::io::Error>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.0.poll_recv(cx)
    }
}

/// GET /v1/lookup — what we know, at the caller's threshold. Never analyzes.
///
/// Answers a single object when one package is named and an array when `purl`
/// repeats, so the shape follows the shape of the question rather than the data:
/// a caller that always asks about one always gets one, and a caller that always
/// asks about many always gets many. Neither ever has to branch on what came
/// back.
pub(super) async fn v1_lookup(
    State(state): State<Arc<AppState>>,
    raw: axum::extract::RawQuery,
    headers: HeaderMap,
) -> Response {
    let started = Instant::now();
    let q = V1LookupQuery::parse(raw.0.as_deref()).with_fresh_header(&headers);
    let response = v1_lookup_inner(&state, &q)
        .await
        .unwrap_or_else(|refusal| refusal.v1());
    state
        .jobs
        .lookups
        .record(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    response
}

async fn v1_lookup_inner(state: &Arc<AppState>, q: &V1LookupQuery) -> Result<Response, ApiError> {
    let budget = q.budget()?;
    let ask = Ask::parse(&q.sha256, &q.purl, &q.url)?;
    if q.full && matches!(ask, Ask::Many(_)) {
        return Err(ApiError::bad_request(
            "full_takes_one_artifact",
            "full=1 returns one artifact's full result; name one per request.",
        ));
    }
    Ok(release::lookup(ask, state.corpus.as_ref(), budget, q.fresh, q.full).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scan::model::Level;
    use scan::server::locate::held;

    /// A decision as a caller reads it.
    fn wire(decided: &V1Decision) -> serde_json::Value {
        serde_json::to_value(decided).expect("serializes")
    }

    #[test]
    fn refresh_reuses_only_a_classified_verdict_at_the_local_traits_version() {
        let record =
            |json: &str| -> scan::hopper::Record { serde_json::from_str(json).expect("record") };
        let judged = record(r#"{"fires_at":-1,"traits_version":"abc12"}"#);
        assert!(same_analyzer(&judged, Some("abc12")));
        assert!(!same_analyzer(&judged, Some("old00")));
        assert!(!same_analyzer(&judged, None));
        assert!(!same_analyzer(&judged, Some("")));
        assert!(!same_analyzer(&record(r#"{"fires_at":-1}"#), Some("abc12")));
        assert!(!same_analyzer(&record(r#"{"fires_at":-1}"#), None));
        assert!(!same_analyzer(
            &record(r#"{"fires_at":-1,"traits_version":""}"#),
            Some("")
        ));
        // Held at our version but never classified: nothing to reuse.
        let unclassified = record(r#"{"fires_at":null,"traits_version":"abc12"}"#);
        assert!(!same_analyzer(&unclassified, Some("abc12")));
    }

    /// A URL's lookup answers from the bytes it last served, through the same
    /// `decide` the analyze preflight uses: a registry tarball (an immutable
    /// PURL) and an ordinary URL alike, while fresh. Unseen URLs stay
    /// `unanalyzed`.
    #[tokio::test]
    async fn a_url_lookup_answers_from_the_bytes_it_last_served() -> anyhow::Result<()> {
        use scan::lookup::Verdict;

        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        let index = scan::lookup::global().expect("verdict index enabled");
        let sha = "e7".repeat(32);
        index.put(&Verdict {
            sha256: sha.clone(),
            lvl: Level::At(0),
            fpr_policy: None,
            assigned_class: None,
            traits: None,
            traits_at: None,
            eng: "local".into(),
            at: "2026-10-29T00:00:00Z".into(),
            purl: None,
            why: None,
            label: None,
            hits: Vec::new(),
            drift: None,
        });
        for url in [
            "https://registry.npmjs.org/url-alias-test/-/url-alias-test-1.0.0.tgz",
            "https://example.com/url-alias-test.tgz",
        ] {
            index.alias_url(url, &sha);
            let key = Key::parse(None, None, Some(url)).expect("valid url");
            let (decided, source) = decide(
                state.corpus.as_deref(),
                &key,
                FprSelection::Exact(25),
                false,
            )
            .await;
            assert!(decided.is_answerable(), "{url}: answered from the index");
            assert_eq!(wire(&decided)["sha256"], sha.as_str(), "{url}");
            assert_eq!(source, Source::Index, "{url}");
        }
        let unseen = Key::parse(None, None, Some("https://example.com/never-analyzed.tgz"))
            .expect("valid url");
        let (decided, _) = decide(
            state.corpus.as_deref(),
            &unseen,
            FprSelection::Exact(25),
            false,
        )
        .await;
        assert!(!decided.is_answerable(), "an unseen URL is not answered");
        Ok(())
    }

    /// `fresh` stands down every layer that can lag, and a corpus replica
    /// lags as surely as a filter: hopper is asked for its primary's answer.
    #[tokio::test]
    async fn a_fresh_lookup_asks_the_corpus_for_its_primary() -> anyhow::Result<()> {
        use std::sync::Mutex;

        let queries = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&queries);
        let corpus = axum::Router::new().route(
            "/v1/lookup",
            axum::routing::get(move |raw: axum::extract::RawQuery| {
                seen.lock()
                    .expect("query log")
                    .push(raw.0.unwrap_or_default());
                async { StatusCode::NOT_FOUND }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, corpus).await });
        let (_router, state) = super::super::assemble(super::super::ServerConfig {
            hopper: Some(format!("http://{address}")),
            ..super::super::ServerConfig::default()
        })?;
        let key = Key::parse(Some(&"f3".repeat(32)), None, None).expect("valid sha");
        decide(
            state.corpus.as_deref(),
            &key,
            FprSelection::Exact(25),
            false,
        )
        .await;
        decide(state.corpus.as_deref(), &key, FprSelection::Exact(25), true).await;
        task.abort();
        let queries = queries.lock().expect("query log").clone();
        assert_eq!(queries.len(), 2, "{queries:?}");
        assert!(!queries[0].contains("fresh=1"), "{queries:?}");
        assert!(queries[1].contains("fresh=1"), "{queries:?}");
        Ok(())
    }

    /// With no corpus and no filter claim, nothing answered: the row must not
    /// bill the filters for an `unanalyzed` they never gave.
    #[tokio::test]
    async fn an_unanswered_row_credits_no_layer() -> anyhow::Result<()> {
        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        let key = Key::parse(Some(&"f4".repeat(32)), None, None).expect("valid sha");
        let (decided, source) = decide(
            state.corpus.as_deref(),
            &key,
            FprSelection::Exact(25),
            false,
        )
        .await;
        assert_eq!(wire(&decided)["decision"], "unanalyzed");
        assert_eq!(source, Source::None);
        Ok(())
    }

    #[tokio::test]
    async fn versioned_purl_uses_corpus_even_with_a_clean_local_alias() -> anyhow::Result<()> {
        use super::super::ServerConfig;
        use scan::lookup::Verdict;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let purl = "pkg:pypi/critical-release-choice@1.0.0";
        let clean_sha = "c1".repeat(32);
        let critical_sha = "d2".repeat(32);
        let index = scan::lookup::global().expect("verdict index enabled");
        index.replace(&Verdict {
            sha256: clean_sha.clone(),
            lvl: Level::Clean,
            fpr_policy: None,
            assigned_class: None,
            traits: None,
            traits_at: None,
            eng: "local".into(),
            at: "2026-01-02T00:00:00Z".into(),
            purl: Some(purl.into()),
            why: None,
            label: None,
            hits: Vec::new(),
            drift: None,
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let payload = serde_json::json!({
            "sha256": critical_sha, "purl": purl, "fires_at": 0,
            "engine_version": "corpus", "analyzed_at": "2026-01-01T00:00:00Z", "findings": []
        });
        let corpus = axum::Router::new().route(
            "/v1/lookup",
            axum::routing::get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let payload = payload.clone();
                async move { axum::Json(payload) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let task = tokio::spawn(async move { axum::serve(listener, corpus).await });
        let (_router, state) = super::super::assemble(ServerConfig {
            hopper: Some(format!("http://{address}")),
            ..ServerConfig::default()
        })?;
        let key = Key::parse(None, Some(purl), None).expect("valid purl");
        assert!(
            held(index, &key, true).is_none(),
            "one payload cannot stand for its release"
        );
        assert!(
            held(index, &key, false).is_some(),
            "standalone workers retain local lookups"
        );
        let (single, _) = decide(
            state.corpus.as_deref(),
            &key,
            FprSelection::Exact(25),
            false,
        )
        .await;
        assert_eq!(wire(&single)["fires_at"], 0);
        assert_eq!(wire(&single)["sha256"], critical_sha.as_str());
        let (scan::server::locate::Answer::Many(batch), _) = Ask::Many(vec![key.clone(), key])
            .answer(state.corpus.as_ref(), FprSelection::Exact(25), false)
            .await
        else {
            panic!("two keys answer with a list");
        };
        for decision in batch {
            assert_eq!(wire(&decision)["fires_at"], 0);
            assert_eq!(wire(&decision)["sha256"], critical_sha.as_str());
        }
        let before = calls.load(Ordering::SeqCst);
        assert!(
            before >= 3,
            "single and batch lookups must reach the corpus"
        );
        let exact = Key::parse(Some(&clean_sha), Some(purl), None).expect("valid keys");
        let (decision, _) = decide(
            state.corpus.as_deref(),
            &exact,
            FprSelection::Exact(25),
            false,
        )
        .await;
        assert_eq!(wire(&decision)["fires_at"], -1);
        assert_eq!(wire(&decision)["sha256"], clean_sha.as_str());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            before,
            "digest hits stay artifact-specific"
        );
        task.abort();
        Ok(())
    }

    /// `fresh` is opt-in on the same affirmative-only terms as `reanalyze`, and is
    /// a separate question from it: `reanalyze` spends a slot, `fresh` chooses
    /// which layer may answer. A caller can want either without the other.
    #[test]
    fn only_an_affirmative_fresh_bypasses_the_filters() {
        let q = |raw| V1LookupQuery::parse(Some(raw));
        assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=1").fresh);
        assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=true").fresh);
        assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=yes").fresh);
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&fresh=0").fresh);
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&fresh=").fresh);
        assert!(!q("purl=pkg:npm/left-pad@1.3.0").fresh);

        // Independent of `reanalyze`, in both directions.
        let both = q("purl=pkg:npm/left-pad@1.3.0&fresh=1&force=0");
        assert!(both.fresh && !both.reanalyze);
        let other = q("purl=pkg:npm/left-pad@1.3.0&fresh=0&force=1");
        assert!(!other.fresh && other.reanalyze);
    }

    /// The header spelling is an alias, not an override: either opts in, and a
    /// proxy that adds the header cannot be defeated by a stale `fresh=0`
    /// further down the chain.
    #[test]
    fn the_fresh_header_is_an_alias_that_only_opts_in() {
        let headers = |value: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = value {
                h.insert(
                    "x-hopper-fresh",
                    HeaderValue::from_str(v).expect("header value"),
                );
            }
            h
        };
        let q = |raw, header| {
            V1LookupQuery::parse(Some(raw))
                .with_fresh_header(&headers(header))
                .fresh
        };
        let base = "purl=pkg:npm/left-pad@1.3.0";
        assert!(q(base, Some("1")), "the header alone opts in");
        assert!(q(base, Some("true")));
        assert!(!q(base, Some("0")), "a negative header is not an opt-in");
        assert!(!q(base, None));
        // Neither spelling can opt back out of the other.
        assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=1", Some("0")));
        assert!(q("purl=pkg:npm/left-pad@1.3.0&fresh=0", Some("1")));
    }

    /// Forcing a fresh run is opt-in, and only an affirmative spelling opts in.
    /// The expensive reading of an ambiguous value is the one that burns an
    /// analysis slot, so anything else leaves the cheap path in place.
    #[test]
    fn only_an_affirmative_force_spends_a_slot() {
        let q = |raw| V1LookupQuery::parse(Some(raw)).reanalyze;
        assert!(q("purl=pkg:npm/left-pad@1.3.0&reanalyze=1"));
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&reanalyze=0"));
        // The older name still works.
        assert!(q("purl=pkg:npm/left-pad@1.3.0&force=1"));
        assert!(q("purl=pkg:npm/left-pad@1.3.0&force=true"));
        assert!(q("purl=pkg:npm/left-pad@1.3.0&force=yes"));
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&force=0"));
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&force=false"));
        assert!(!q("purl=pkg:npm/left-pad@1.3.0&force="));
        assert!(!q("purl=pkg:npm/left-pad@1.3.0"));
    }

    #[test]
    fn refresh_has_one_unambiguous_wire_spelling() {
        let q = |raw: &str| -> bool { V1LookupQuery::parse(Some(raw)).refresh };
        assert!(q(
            "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&refresh=1"
        ));
        for value in ["", "0", "true", "yes", "2"] {
            let raw = format!(
                "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&refresh={value}"
            );
            assert!(!q(&raw));
        }
    }

    #[test]
    fn full_has_one_unambiguous_wire_spelling() {
        let q = |raw: &str| -> bool { V1LookupQuery::parse(Some(raw)).full };
        assert!(q("purl=pkg:npm/left-pad@1.3.0&full=1"));
        for value in ["", "0", "true", "yes", "2"] {
            let raw = format!("purl=pkg:npm/left-pad@1.3.0&full={value}");
            assert!(!q(&raw));
        }
    }

    /// Several digests are several artifacts: each is kept, in the order
    /// asked, rather than the last one quietly answering for all of them.
    #[test]
    fn repeated_sha256_is_kept_in_order() {
        let (a, b) = ("1".repeat(64), "2".repeat(64));
        let query = V1LookupQuery::parse(Some(&format!("sha256={a}&sha256={b}")));
        assert_eq!(query.sha256, [a, b]);
    }

    #[test]
    fn follow_policy_repeats_union_and_only_narrows_the_server_default() {
        use scan::fetch::FetchPolicy;

        let configured: FetchPolicy = "all".parse().unwrap();
        let query = V1LookupQuery::parse(Some(
            "purl=pkg:npm/app@1.0.0&follow=references&follow=ci-actions",
        ));
        assert_eq!(query.follow, ["references", "ci-actions"]);
        let effective = v1_follow_policy(&query, configured).expect("valid selection");
        assert!(effective.urls && effective.packages && effective.deps && effective.ci);

        // A server configured not to follow references must not be talked into
        // it, and must say so rather than answer a shallower question.
        let dependencies_only: FetchPolicy = "dependencies".parse().unwrap();
        let widen = V1LookupQuery::parse(Some("follow=references,dependencies"));
        let refused = v1_follow_policy(&widen, dependencies_only).expect_err("widening refused");
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert_eq!(refused.code, "follow_not_allowed");
        let within = V1LookupQuery::parse(Some("follow=dependencies"));
        let effective = v1_follow_policy(&within, dependencies_only).expect("same policy");
        assert!(effective.deps && !effective.urls && !effective.packages && !effective.ci);

        let legacy = V1LookupQuery::parse(Some("follow=deps"));
        assert!(v1_follow_policy(&legacy, configured).is_err());
    }

    /// A streamed upload's progress names the phase of the run it rides. The
    /// upload's in-flight entry is named by its filename while its subject
    /// is the digest, so the old by-name search reported `phase: null` for
    /// every streamed upload.
    #[test]
    fn a_streamed_uploads_progress_carries_its_phase() {
        let flights = Arc::new(super::super::flight::Flights::default());
        let sha = "c".repeat(64);
        let leader = flights.join(FlightKey::Sha(sha.clone()));
        let follower = flights.join(FlightKey::Sha(sha.clone()));
        let phase = scan::analysis::RequestPhase::with_label("req#3 upload-3");
        leader.flight().set_phase(phase.clone());
        phase.set("cleave:analyze");

        let named = Named::Upload {
            sha256: sha.clone(),
        };
        let frame = progress_frame(&follower, &named, Instant::now());
        assert_eq!(frame["state"], "analyzing");
        assert_eq!(frame["phase"], "cleave:analyze");
        assert_eq!(frame["sha256"], sha, "an upload is named by its digest");
    }

    /// Analyze takes one package. A second `purl` is refused rather than
    /// silently dropped in favor of the first.
    #[tokio::test]
    async fn a_second_purl_is_refused() -> anyhow::Result<()> {
        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        let q = V1LookupQuery::parse(Some("purl=npm%2Fa%401.0.0&purl=npm%2Fb%401.0.0"));
        let Err(refusal) = V1Analyze::parse(&state, 1, q, None) else {
            anyhow::bail!("two purls were accepted");
        };
        assert_eq!(refusal.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    /// A lookup names its artifact one way. Each pairing used to be answered by
    /// one key and labelled with the other: a benign digest served under a
    /// hostile package's name (pentest F-1), a digest's verdict filed under a URL
    /// nobody fetched it from (F-2), and one digest's verdict given to every
    /// package in a batch (F-3).
    #[tokio::test]
    async fn a_lookup_naming_two_kinds_of_locator_conflicts() -> anyhow::Result<()> {
        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        let sha = "f1".repeat(32);
        for query in [
            format!("sha256={sha}&purl=npm%2Fhostile%401.0.0"),
            format!("sha256={sha}&url=https%3A%2F%2Fexample.com%2Fa.tgz"),
            format!("sha256={sha}&purl=npm%2Fa%401.0.0&purl=npm%2Fb%401.0.0"),
            format!(
                "sha256={sha}&sha256={}&purl=npm%2Fa%401.0.0",
                "f2".repeat(32)
            ),
            "purl=npm%2Fa%401.0.0&url=https%3A%2F%2Fexample.com%2Fa.tgz".to_owned(),
        ] {
            let Err(refusal) = v1_lookup_inner(&state, &V1LookupQuery::parse(Some(&query))).await
            else {
                anyhow::bail!("answered {query}");
            };
            assert_eq!(refusal.status, StatusCode::CONFLICT, "{query}");
            assert_eq!(refusal.code, "multiple_locators", "{query}");
        }
        // One kind, once or several times, is still a question.
        for query in [
            format!("sha256={sha}"),
            format!("sha256={sha}&sha256={}", "f2".repeat(32)),
            "purl=npm%2Fa%401.0.0&purl=npm%2Fb%401.0.0".to_owned(),
            "url=https%3A%2F%2Fexample.com%2Fa.tgz".to_owned(),
        ] {
            let answered = v1_lookup_inner(&state, &V1LookupQuery::parse(Some(&query))).await;
            assert!(answered.is_ok(), "{query} was refused");
        }
        Ok(())
    }

    /// Analyze takes one locator too.
    #[tokio::test]
    async fn an_analyze_naming_two_kinds_of_locator_conflicts() -> anyhow::Result<()> {
        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        let q = V1LookupQuery::parse(Some(&format!(
            "sha256={}&purl=npm%2Fa%401.0.0&refresh=1",
            "f3".repeat(32)
        )));
        let Err(refusal) = V1Analyze::parse(&state, 1, q, None) else {
            anyhow::bail!("a digest and a purl were accepted");
        };
        assert_eq!(refusal.status(), StatusCode::CONFLICT);
        Ok(())
    }

    /// Analyze accepts http, https, ftp, scp, sftp, and tcp provenance URLs with
    /// uploaded bytes, rejects credentials, and still requires http/https for
    /// body-less URL fetches.
    #[tokio::test]
    async fn upload_source_urls_are_accepted_and_bodyless_non_http_refused() -> anyhow::Result<()> {
        let (_router, state) = super::super::assemble(super::super::ServerConfig::default())?;
        for raw in [
            "http://113.94.58.151:7431/i",
            "https://example.com/drop.elf",
            "ftp://198.51.100.2/pub/bot",
            "scp://192.42.116.18/bin/dhpcd",
            "sftp://192.42.116.18/var/tmp/dota3.tar.gz",
            "tcp://185.221.64.112:4545",
        ] {
            let qs = format!(
                "url={}",
                form_urlencoded::byte_serialize(raw.as_bytes()).collect::<String>()
            );
            let parsed = V1Analyze::parse(&state, 1, V1LookupQuery::parse(Some(&qs)), None);
            assert!(parsed.is_ok(), "provenance url {raw} was refused");
        }
        // Credentials in provenance URLs are still rejected.
        let creds = V1LookupQuery::parse(Some(
            "url=scp%3A%2F%2Froot%3Apw%40192.42.116.18%2Fbin%2Fdhpcd",
        ));
        let Err(refusal) = V1Analyze::parse(&state, 1, creds, None) else {
            anyhow::bail!("url with credentials was accepted");
        };
        assert_eq!(refusal.status(), StatusCode::BAD_REQUEST);

        // Without an upload body, non-http(s) URLs are refused with invalid_url.
        let resp = v1_analyze(
            State(Arc::clone(&state)),
            Extension(RequestId(1)),
            axum::extract::RawQuery(Some("url=scp%3A%2F%2F192.42.116.18%2Fbin%2Fdhpcd".into())),
            HeaderMap::new(),
            axum::body::Body::empty(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        Ok(())
    }

    #[test]
    fn v1_policy_parses_level_fpr_and_rejects_conflicts() {
        assert_eq!(
            V1LookupQuery::parse(Some("purl=pkg:npm/a@1.0.0"))
                .budget()
                .unwrap(),
            FprSelection::Preset(5)
        );
        assert_eq!(
            V1LookupQuery::parse(Some("purl=pkg:npm/a@1.0.0&level=4"))
                .budget()
                .unwrap(),
            FprSelection::Preset(4)
        );
        assert_eq!(
            V1LookupQuery::parse(Some("purl=pkg:npm/a@1.0.0&fpr=3000"))
                .budget()
                .unwrap(),
            FprSelection::Exact(3000)
        );
        assert_eq!(
            V1LookupQuery::parse(Some("purl=pkg:npm/a@1.0.0&false_positive_budget=25"))
                .budget()
                .unwrap(),
            FprSelection::Legacy(25)
        );
        for bad in [
            "level=10",
            "level=4&fpr=1500",
            "fpr=100&fpr=200",
            "fpr=32768",
            "level=",
        ] {
            assert!(
                V1LookupQuery::parse(Some(bad)).budget().is_err(),
                "{bad} should be rejected"
            );
        }
    }

    /// A hopper that holds `sha`'s verdict, and its full result when `full` is
    /// given; `asked` logs each path and query it is sent.
    fn hopper_holding(
        sha: &str,
        full: Option<String>,
        asked: Arc<std::sync::Mutex<Vec<String>>>,
    ) -> anyhow::Result<String> {
        let verdict = serde_json::json!({
            "sha256": sha, "fires_at": 0, "engine_version": "corpus",
            "analyzed_at": "2026-12-24T00:00:00Z", "findings": []
        });
        let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
            asked.lock().expect("log").push(uri.to_string());
            let answer = match (uri.path().ends_with("/result"), &full) {
                (true, Some(body)) => body.clone().into_response(),
                (true, None) => StatusCode::NOT_FOUND.into_response(),
                _ => Json(verdict.clone()).into_response(),
            };
            async move { answer }
        });
        // On a runtime of its own: the server's uploader is dropped after the
        // test's runtime stops, and waits for hopper to answer what it last sent.
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let base = format!("http://{}", listener.local_addr()?);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        std::thread::spawn(move || {
            runtime.block_on(async move {
                axum::serve(tokio::net::TcpListener::from_std(listener)?, app).await
            })
        });
        Ok(base)
    }

    /// A request as the router answers it: status, content type and body.
    async fn answer_to(
        router: &axum::Router,
        method: &str,
        uri: &str,
        body: &'static str,
    ) -> anyhow::Result<(StatusCode, String, String)> {
        use tower::ServiceExt as _;
        // The accept loop's part: the ACL refuses a request without its peer.
        let peer = std::net::SocketAddr::from(([127, 0, 0, 1], 40_000));
        let request = axum::http::Request::builder()
            .method(method)
            .uri(uri)
            .extension(axum::extract::ConnectInfo(peer))
            .header("authorization", "Bearer 0123456789abcdef0123")
            .body(axum::body::Body::from(body))?;
        let resp = router.clone().oneshot(request).await?;
        let status = resp.status();
        let kind = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024).await?;
        Ok((status, kind, String::from_utf8(bytes.to_vec())?))
    }

    /// `full=1` says how to answer, not to analyze: a held verdict is answered
    /// with the full result hopper holds, on either route.
    #[tokio::test]
    async fn a_held_full_result_is_served_without_an_analysis() -> anyhow::Result<()> {
        use super::super::ServerConfig;

        let sample = "a held full result";
        let sha = crate::worker::hex(&<sha2::Sha256 as sha2::Digest>::digest(sample));
        let full = format!(
            "{{\"v\":8,\"scan\":{{\"engine\":\"3.3.0\",\"ruleset\":\"r1\",\"at\":\"2026-12-24T00:00:00Z\"}},\"files\":1}}\n\
         {{\"sha256\":\"{sha}\",\"size\":18,\"type\":\"text\"}}\n"
        );
        let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hopper = hopper_holding(&sha, Some(full.clone()), Arc::clone(&asked))?;
        let (router, _state) = super::super::assemble(ServerConfig {
            hopper: Some(hopper),
            ..ServerConfig::default()
        })?;

        for (method, uri, body) in [
            ("GET", format!("/v1/lookup?sha256={sha}&full=1"), ""),
            ("POST", "/v1/analyze?full=1".to_owned(), sample),
        ] {
            let (status, kind, served) = answer_to(&router, method, &uri, body).await?;
            assert_eq!(status, StatusCode::OK, "{uri}: {served}");
            assert_eq!(kind, "application/x-ndjson", "{uri}");
            assert_eq!(served, full, "{uri}");
        }

        // A caller who asks for current truth gets the primary's.
        answer_to(
            &router,
            "GET",
            &format!("/v1/lookup?sha256={sha}&full=1&fresh=1"),
            "",
        )
        .await?;
        let asked = asked.lock().expect("log").clone();
        assert_eq!(
            asked.last().map(String::as_str),
            Some(format!("/v1/files/{sha}/result?fresh=1").as_str()),
            "{asked:?}"
        );

        let (status, _, body) = answer_to(
            &router,
            "GET",
            &format!("/v1/lookup?sha256={sha}&sha256={}&full=1", "ab".repeat(32)),
            "",
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("full_takes_one_artifact"), "{body}");
        Ok(())
    }

    /// A lookup never analyzes, so without a full result it answers with the
    /// decision — and never with a result that is about other bytes.
    #[tokio::test]
    async fn a_full_lookup_falls_back_to_the_decision() -> anyhow::Result<()> {
        use super::super::ServerConfig;

        let sha = "e8".repeat(32);
        let other = format!(
            "{{\"v\":8,\"files\":1}}\n{{\"sha256\":\"{}\"}}\n",
            "e9".repeat(32)
        );
        for full in [None, Some(other)] {
            let hopper = hopper_holding(&sha, full, Arc::default())?;
            let (router, _state) = super::super::assemble(ServerConfig {
                hopper: Some(hopper),
                ..ServerConfig::default()
            })?;
            let uri = format!("/v1/lookup?sha256={sha}&full=1");
            let (status, kind, body) = answer_to(&router, "GET", &uri, "").await?;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(kind, "application/json");
            let decided: serde_json::Value = serde_json::from_str(&body)?;
            assert_eq!(decided["sha256"], sha.as_str());
            assert_eq!(decided["fires_at"], 0);
        }
        Ok(())
    }
}
