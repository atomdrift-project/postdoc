//! One analysis on behalf of a request: claiming capacity, running it on a
//! blocking thread, and filing what it found.
//!
//! Every analysis goes through [`lead`] — uploaded bytes, a PURL and an exact
//! URL alike — so admission, the in-flight entry, the timeout, the
//! completion log and the `/_/stats` figures are one code path, not three
//! copies that drift.

use std::collections::HashSet;
use std::fmt::Display;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::runtime::Handle;

use super::corpus::Corpus;
use super::drift::{self, PendingDrift};
use super::error::ApiError;
use super::flight::{Flight, FlightKey, Outcome};
use super::{AnalysisOutcome, AnalysisPermit, AppState, InFlightRequest, RequestGuard};
use postdoc::scanners::{Input, Scanners};
use scan::analysis::{Analysis, ModelResources, RequestPhase, Timeline};
use scan::engine::{HopperRoute, ScanResult};
use scan::model::{Classification, FprSelection, Level};
use scan::server::locate::{Answer, Ask, Key, Reached};
use scan::server::release::names_release;
use scan::upload::{Origin, Uploader};

/// Request-scoped traversal and storage behavior.
#[derive(Clone, Copy)]
pub(super) struct RequestFollow {
    /// Which references discovered in the artifact are followed.
    pub(super) policy: scan::fetch::FetchPolicy,
    /// Replace a stored verdict rather than keep the first (`refresh=1`).
    pub(super) refresh: bool,
}

/// What a flight's leader analyzes.
pub(super) enum Job {
    /// Bytes a caller uploaded (`/v1/analyze`), analyzed where they are.
    /// `filename` is the sanitized name cleave types them by, and `source_url`
    /// is an optional observed provenance URL recorded in hopper's `fetch.url`.
    Bytes {
        filename: String,
        bytes: bytes::Bytes,
        source_url: Option<String>,
    },
    /// A package, fetched with its registry record.
    Purl(String),
    /// An exact URL, fetched verbatim.
    Url(String),
}

impl Job {
    /// The payload size when it is known before the fetch.
    fn size_hint(&self) -> Option<u64> {
        match self {
            Self::Bytes { bytes, .. } => Some(bytes.len() as u64),
            Self::Purl(_) | Self::Url(_) => None,
        }
    }

    /// How the watchdog and the phase tracker name the run.
    fn name(&self) -> &str {
        match self {
            Self::Bytes { filename, .. } => filename,
            Self::Purl(name) | Self::Url(name) => name,
        }
    }
}

/// Take the bundle snapshot and the capacity an analysis needs, or refuse.
///
/// Refusing past full, rather than queueing. A queue here would hide the one
/// fact the router most needs: a rejection is information, delivered in
/// milliseconds, and beamline answers it by promoting the next arm onto a
/// worker that has room. A queued request looks identical to a slow one from
/// outside, so the router keeps choosing a saturated worker while an idle one
/// waits — and the queued analysis still runs after somebody else has already
/// answered, which is the duplicate work single-flight exists to prevent.
pub(super) fn admit(
    state: &AppState,
    request_id: u64,
    subject: &dyn Display,
    size_hint: Option<u64>,
) -> Result<(Arc<ModelResources>, AnalysisPermit), ApiError> {
    let resources = state.resources().inspect_err(|_| {
        tracing::debug!(id = request_id, "rejected: resources not yet loaded");
    })?;
    let permit = acquire(state, size_hint).inspect_err(|_| {
        tracing::warn!(id = request_id, key = %subject, "rejecting: at capacity");
    })?;
    Ok((resources, permit))
}

/// One analysis permit under whichever admission scheme is active. With slot
/// lanes on, a full lane is a fast 429 with a Retry-After hint rather than a
/// queue; without them this is the flat try-acquire it always was.
/// `size_hint` `None` (an unfetched PURL or URL) classes as a whale, the safe
/// direction.
fn acquire(state: &AppState, size_hint: Option<u64>) -> Result<AnalysisPermit, ApiError> {
    let slot = match &state.lanes {
        None => Arc::clone(&state.slots)
            .try_acquire_owned()
            .map_err(|_no_permit| {
                let max = state.config.workers;
                ApiError::at_capacity(
                    format!("At capacity ({max}/{max} active analyses)"),
                    None,
                    None,
                )
            })?,
        Some(lanes) => {
            let small = size_hint.is_some_and(|size| size <= lanes.small_max_bytes);
            // A small analysis is seconds, so its hint is "come right back"; a
            // whale's is long enough for a router to prefer an idle server.
            let (lane, label, retry_after_secs) = if small {
                (&lanes.small, "small", 5)
            } else {
                (&lanes.whale, "whale", 30)
            };
            Arc::clone(lane).try_acquire_owned().map_err(|_no_permit| {
                ApiError::at_capacity(
                    format!("{label} lane at capacity"),
                    Some(label),
                    Some(retry_after_secs),
                )
            })?
        }
    };
    // A slot without a core is a queue, and the router was promised a
    // refusal rather than a wait.
    let cpu = Arc::clone(&state.cpu)
        .try_acquire_owned()
        .map_err(|_no_permit| {
            ApiError::at_capacity("At capacity (every core busy)", None, Some(30))
        })?;
    Ok(AnalysisPermit::new(slot, cpu))
}

/// Start the analysis behind a flight this request leads, and publish its
/// outcome to every request attached to it.
///
/// The analysis is server-owned work, not part of the request: the leader
/// hanging up does not abandon its followers, and shutdown drains it.
///
/// `origin` is who the leader asked on behalf of; every artifact the analysis
/// files in hopper names it. A follower's origin is not recorded: the bytes
/// are filed once, for whoever asked first.
pub(super) fn lead(
    state: &Arc<AppState>,
    request_id: u64,
    flight: &Arc<Flight>,
    job: Job,
    follow: RequestFollow,
    origin: Option<Origin>,
) {
    let publisher = state.flights.publisher(flight);
    let (resources, permit) = match admit(state, request_id, flight.key(), job.size_hint()) {
        Ok(admitted) => admitted,
        Err(refusal) => return publisher.publish(Outcome::Failed(refusal)),
    };
    let leader = Leader {
        state: Arc::clone(state),
        request_id,
        flight: Arc::clone(flight),
        follow,
        origin,
    };
    state.tasks.spawn(async move {
        let outcome = leader.run(job, resources, permit).await;
        publisher.publish(outcome);
    });
}

/// The analysis a flight's leader runs.
struct Leader {
    state: Arc<AppState>,
    request_id: u64,
    flight: Arc<Flight>,
    follow: RequestFollow,
    origin: Option<Origin>,
}

impl Leader {
    async fn run(
        self,
        job: Job,
        resources: Arc<ModelResources>,
        permit: AnalysisPermit,
    ) -> Outcome {
        let phase = RequestPhase::with_label(format!("req#{} {}", self.request_id, job.name()));
        self.flight.set_phase(phase.clone());
        let entry = InFlightRequest::new(
            job.name(),
            self.flight.key().sha256(),
            self.flight.cancellation(),
            phase.clone(),
        );
        let cancellation = Arc::clone(&entry.cancellation);
        let started = Instant::now();

        let slow_rule_ms = self.state.config.slow_rule_ms;
        let policy = self.follow.policy;
        let uploader = self.state.uploader.clone();
        let origin = self.origin.clone();
        let state_bg = Arc::clone(&self.state);
        let scanners = Arc::clone(&self.state.config.scanners);
        // Captured here, on the runtime, for corpus lookups and concurrent
        // drift preparation from the blocking thread.
        let runtime = Handle::current();
        let tracker = phase.clone();
        let refresh = self.follow.refresh;
        let pending_drift: Arc<Mutex<Vec<PendingDrift>>> = Arc::new(Mutex::new(Vec::new()));
        let pending_out = Arc::clone(&pending_drift);
        let work = move || {
            // A factory, not one value: a PURL analyzes every file of its
            // release, each under the same request context.
            let analysis = || Analysis {
                cancellation: Some(&cancellation),
                phase: Some(&tracker),
                follow: policy,
                // Every analysis can be asked for its full result (the body
                // hopper is sent), whether or not there is a hopper, because
                // requests asking for different shapes share one analysis.
                upload: true,
                // Every job renews its verdict on hopper, when there is one,
                // and its fetched dependencies with it. A dependency hopper
                // already holds a current verdict for is adopted by the
                // corpus precheck, not graded or uploaded again.
                deps_for_upload: uploader.is_some(),
                ..Analysis::new("", &resources, slow_rule_ms)
            };
            let hopper = uploader
                .as_deref()
                .map(|uploader| (uploader, origin.as_ref()));
            match job {
                Job::Bytes {
                    filename,
                    bytes,
                    source_url,
                } => classify_upload(
                    &filename,
                    bytes,
                    source_url.as_deref(),
                    analysis(),
                    hopper,
                    &scanners,
                ),
                Job::Purl(purl) => classify_purl(
                    &purl,
                    &analysis,
                    refresh,
                    hopper,
                    &state_bg,
                    &resources,
                    &runtime,
                    &scanners,
                    &pending_out,
                ),
                Job::Url(url) => classify_url(&url, analysis(), hopper, &scanners),
            }
        };
        let freeze = super::idle::freezes_worker(self.origin.as_ref().map(Origin::as_str));
        if !freeze {
            tracing::info!(
                id = self.request_id,
                origin = self.origin.as_ref().map(Origin::as_str),
                "background caller: the idle worker keeps running beside this analysis",
            );
        }
        let outcome = RequestGuard::new(&self.state, self.request_id, entry, permit, freeze)
            .run(work)
            .await;

        let elapsed_ms = scan::duration_ms(started.elapsed());
        let phases = phase.timeline();
        self.state.phase_durations.record(&phases);
        match record(
            &self.state,
            self.request_id,
            self.flight.key(),
            elapsed_ms,
            &phases,
            outcome,
        ) {
            Ok(result) => {
                let deferred = std::mem::take(
                    &mut *pending_drift.lock().unwrap_or_else(PoisonError::into_inner),
                );
                self.file(result, deferred).await
            }
            Err(refusal) => Outcome::Failed(refusal),
        }
    }

    /// Index the verdict and renew it on hopper before followers are answered,
    /// so a lookup that follows the answer finds it. Off the reactor: the index
    /// is files, and a full upload queue blocks. Any detached drift work is
    /// spawned strictly after `renew`, so Hopper renewals stay ordered per SHA.
    async fn file(&self, mut result: Box<ScanResult>, deferred: Vec<PendingDrift>) -> Outcome {
        let state = Arc::clone(&self.state);
        let purl = self.flight.key().purl().map(str::to_owned);
        let url = self.flight.key().url().map(str::to_owned);
        let refresh = self.follow.refresh;
        let origin = self.origin.clone();
        // Uploaded bytes are typed by the name their caller chose, so a
        // re-analysis (`force`, `full`, `refresh`) under a harmless name could
        // grade known malware lower. Answer the caller, but file nothing over
        // a graver verdict already held.
        let held = if self.flight.key().is_upload() {
            held_level(state.corpus.as_deref(), &result.sha256).await
        } else {
            None
        };
        let lowers = held.is_some_and(|held| graver(held, result.level));
        if lowers {
            tracing::warn!(
                id = self.request_id,
                sha256 = %result.sha256,
                held = ?held,
                analyzed = ?result.level,
                "re-analysis of uploaded bytes graded them lower than the verdict held; not filed"
            );
        }
        let filed = tokio::task::spawn_blocking(move || {
            if !lowers {
                index_verdict(&result, purl.as_deref(), url.as_deref(), refresh);
                if let Some(uploader) = &state.uploader {
                    renew(uploader, &mut result, purl, origin.as_ref());
                }
            }
            result
        })
        .await;
        match filed {
            Ok(result) => {
                if !lowers {
                    for pending in deferred {
                        drift::spawn_background(&self.state, pending);
                    }
                }
                Outcome::Report(result)
            }
            Err(e) => {
                tracing::error!(id = self.request_id, error = %e, "filing the verdict panicked");
                Outcome::Failed(ApiError::internal())
            }
        }
    }
}

/// The level held for `sha256`: the local index's, else the corpus's.
async fn held_level(corpus: Option<&Corpus>, sha256: &str) -> Option<scan::model::Level> {
    let local = scan::lookup::global().and_then(|index| index.sha(sha256));
    if let Some(verdict) = local {
        return Some(verdict.lvl);
    }
    let (reached, _) = corpus?.known_with_source(Some(sha256), None, false).await;
    match reached {
        Reached::Record(record) => Some(record.fires_at),
        Reached::Nothing | Reached::Unreachable => None,
    }
}

/// Whether `held` is the graver of two levels: it fires where `analyzed` does
/// not, or at a tighter budget.
fn graver(held: scan::model::Level, analyzed: scan::model::Level) -> bool {
    use scan::model::Level;
    match (held, analyzed) {
        (Level::At(held), Level::At(analyzed)) => held < analyzed,
        (Level::At(_), Level::Clean | Level::Manual) => true,
        _ => false,
    }
}

/// Log a finished analysis and count it in the routing figures; turn a failure
/// into its answer. Every analyze route reports here, so none of them can
/// drift out of `/_/stats`. `phases` is [`RequestPhase::timeline`].
fn record(
    state: &AppState,
    request_id: u64,
    key: &FlightKey,
    elapsed_ms: u64,
    phases: &Timeline,
    outcome: AnalysisOutcome,
) -> Result<Box<ScanResult>, ApiError> {
    match outcome {
        AnalysisOutcome::Ok(Ok(result)) => {
            tracing::info!(
                id = request_id,
                key = %key,
                elapsed_ms,
                phases = %phases,
                classification = %result.classification,
                probability = result.probability,
                analysis = analysis_source(&result),
                llm = llm_source(result.interpretation.as_ref()),
                // Where this verdict goes next. `queued` hands it to the
                // uploader thread, whose own line reports whether it landed;
                // `disabled` means the server was started without --hopper and
                // the answer lives only in this process's index.
                hopper = if state.uploader.is_some() {
                    "queued"
                } else {
                    "disabled"
                },
                "<-- 200 OK",
            );
            state.jobs.finished(&result, elapsed_ms, key.purl());
            Ok(result)
        }
        AnalysisOutcome::Ok(Err(e)) => {
            let refusal = ApiError::from_analysis(&e);
            // The whole chain: `Display` on an anyhow error prints only the
            // outermost context, which never says why.
            tracing::warn!(id = request_id, key = %key, elapsed_ms, status = refusal.status.as_u16(), error = %format!("{e:#}"), "<-- analysis failed");
            Err(refusal)
        }
        AnalysisOutcome::JoinError(e) => {
            tracing::warn!(id = request_id, key = %key, elapsed_ms, error = %e, "<-- 500 task join error (panic?)");
            Err(ApiError::internal())
        }
        AnalysisOutcome::Timeout(secs) => {
            tracing::warn!(id = request_id, key = %key, elapsed_ms, timeout_secs = secs, "<-- 504 analysis timeout");
            Err(ApiError::timeout(secs))
        }
        AnalysisOutcome::Aborted(reason) => {
            tracing::error!(id = request_id, key = %key, elapsed_ms, phases = %phases, reason = %reason, "<-- 503 analysis aborted");
            Err(ApiError::aborted(reason))
        }
    }
}

/// Where this result's analysis came from, for the completion log line.
///
/// `cached` means cleave replayed the whole report from its on-disk cache
/// (SQLite, keyed by content digest, options, and traits revision) rather than
/// running the pipeline. It survives restarts, so a fast response is not
/// evidence of a warm process. A request that instead rode *another request's*
/// in-flight run reports `shared=true` on its access line — that path never
/// reaches here, because only the leader logs the completion.
fn analysis_source(result: &ScanResult) -> &'static str {
    if result.analysis_cached {
        "cached"
    } else {
        "fresh"
    }
}

/// Where this result's LLM verdict came from, for the completion log line.
///
/// `--interpret` dominates a request's wall time when it actually queries the
/// endpoint and costs nothing when the verdict is replayed from the prompt
/// cache — a minute versus a tenth of a second on the same sample. Naming the
/// source turns that difference from a timing anomaly into a fact on the line.
/// `None` when no pass ran, which omits the field.
fn llm_source(interpretation: Option<&scan::interpret::Interpretation>) -> Option<&'static str> {
    use scan::interpret::Interpretation;
    Some(match interpretation? {
        Interpretation::Failed(_) => "failed",
        Interpretation::Graded(graded) if graded.cached => "cached",
        Interpretation::Graded(_) => "queried",
    })
}

/// Record what an analysis found, so a later lookup of the same artifact is
/// answerable without re-running it. Blocking: the index is files.
/// Best-effort — a lookup that misses is a normal answer.
///
/// A URL is aliased to the digest it served, so `/v1/lookup?url=` and a repeat
/// `/v1/analyze?url=` answer from it instead of fetching and analyzing again.
pub(super) fn index_verdict(
    result: &ScanResult,
    purl: Option<&str>,
    url: Option<&str>,
    refresh: bool,
) {
    let Some(index) = scan::lookup::global() else {
        return;
    };
    let verdict = scan::lookup::Verdict::from_scan(result, purl);
    if refresh {
        index.replace(&verdict);
    } else {
        index.put(&verdict);
    }
    // After the verdict, so the alias never points at a record not yet there.
    if let Some(url) = url {
        index.alias_url(url, &result.sha256);
    }
}

/// Renew a verdict on hopper, so it outlives this process and this request: a
/// caller that hangs up — or a proxy that gives up on a long run — finds the
/// answer on its next lookup. Blocking: the upload queue is bounded.
///
/// Fetched dependencies go first, so each one's row exists before its own
/// verdict lands, then the result — under its own sha256, and only when it
/// judged those bytes: a registry-metadata fallback posts no verdict (see
/// [`HopperRoute`]). Each dependency's upload names `origin`.
fn renew(
    uploader: &Uploader,
    result: &mut ScanResult,
    purl: Option<String>,
    origin: Option<&Origin>,
) {
    let deps = std::mem::take(&mut result.dependency_results);
    if !deps.is_empty() {
        uploader.submit_dependencies(deps, &result.version, &result.analyzed_at, origin);
    }
    // A verdict is only ever posted under the bytes it judged.
    if result.hopper_route == HopperRoute::Normal {
        uploader.submit(result.sha256.clone(), purl, result);
    }
}

/// Analyze uploaded bytes in memory, then offer them to hopper.
///
/// In memory, as the PURL and URL routes and the pull worker's downloads are:
/// cleave adopts the buffer without a copy, and a payload past the whale
/// threshold gets its own lane like any other. Staging to disk first cost a
/// full write and read of the upload on the critical path, and a second copy
/// for hopper.
///
/// Offered after analysis, not on receipt, so hopper never carries a claimable
/// bytes-with-no-verdict row for longer than it takes the uploader to drain
/// its queue; and durably — written once to the uploader's own staging — so
/// its queue never holds the upload in memory. A failure to stage the offer is
/// logged: the verdict stands.
///
/// `hopper` is the uploader and who the request is on behalf of, when there
/// is a hopper to offer to.
fn classify_upload(
    filename: &str,
    bytes: bytes::Bytes,
    source_url: Option<&str>,
    template: Analysis<'_>,
    hopper: Option<(&Uploader, Option<&Origin>)>,
    scanners: &Scanners,
) -> anyhow::Result<ScanResult> {
    // Held past the analysis only when hopper or a scanner needs the bytes;
    // otherwise they go as soon as cleave is done with them.
    let kept = (hopper.is_some() || !scanners.is_empty()).then(|| bytes.clone());
    let phase = template.phase;
    let cancel = template.cancellation.map(AsRef::as_ref);
    let result = if let Some(kept_bytes) = &kept {
        scanners.run_with(
            Input::Bytes {
                bytes: kept_bytes,
                name: filename,
            },
            None,
            cancel,
            || {
                scan::analysis::classify_bytes(
                    bytes,
                    Analysis {
                        label: filename,
                        ..template
                    },
                )
            },
        )?
    } else {
        scan::analysis::classify_bytes(
            bytes,
            Analysis {
                label: filename,
                ..template
            },
        )?
    };
    if let (Some((uploader, origin)), Some(bytes)) = (hopper, kept)
        && let Some(artifact) = upload_artifact(filename, &result.sha256, bytes.len(), source_url)
        && let Err(error) = timed(phase, "hopper:offer", || {
            uploader.submit_artifact_bytes_durable(artifact, &bytes, origin)
        })
    {
        tracing::error!(
            sha256 = %result.sha256,
            file = %filename,
            origin = origin.map(Origin::as_str),
            %error,
            "upload: could not stage artifact for hopper; the verdict stands",
        );
    }
    Ok(result)
}

/// Run `work` and count its wall time as `part` of the phase entered last —
/// `classify:report`, for the scanners and hopper offers that follow it.
fn timed<T>(phase: Option<&RequestPhase>, part: &'static str, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let out = work();
    if let Some(p) = phase {
        p.add_part(part, started.elapsed());
    }
    out
}

/// The hopper offer for `size` uploaded bytes named `filename`, before the
/// bytes are attached. There is never a file behind the name — the caller
/// hands the bytes to [`Uploader::submit_artifact_bytes_durable`] — and an
/// optional `source_url` records where the bytes were observed in hopper's
/// `fetch.url`.
pub(super) fn upload_artifact(
    filename: &str,
    sha256: &str,
    size: usize,
    source_url: Option<&str>,
) -> Option<scan::upload::UploadArtifact> {
    scan::engine::collect_upload_artifacts_with_source_url(
        Path::new(filename),
        sha256,
        size as u64,
        scan::engine::upload_collector(),
        None,
        None,
        source_url,
    )
    .into_iter()
    .next()
}

/// Fetch the PURL's artifact (and its registry record), then classify — and,
/// when the PURL names a whole release, every other file the release ships.
/// The worst of them is returned; each of the others is filed (index and
/// hopper) under its own digest as soon as it is outranked. A file that
/// already has an answer is not judged again (see [`answered_digests`]).
/// Scan looks up provenance itself — beamline does not supply it.
///
/// `template` builds each file's analysis. `corpus` comes with the runtime it
/// is read on: this runs on a blocking thread, and the answered files and the
/// registry fallback are looked up by blocking on it.
#[allow(clippy::too_many_arguments)]
fn classify_purl<'a>(
    purl: &str,
    template: &dyn Fn() -> Analysis<'a>,
    refresh: bool,
    hopper: Option<(&Uploader, Option<&Origin>)>,
    state: &Arc<AppState>,
    resources: &Arc<ModelResources>,
    runtime: &Handle,
    scanners: &Scanners,
    pending_drift: &Arc<Mutex<Vec<PendingDrift>>>,
) -> anyhow::Result<ScanResult> {
    use fletch::RefLocator;

    let corpus = state.corpus.as_ref();
    let first = template();
    let (phase, cancellation, follow) = (first.phase, first.cancellation, first.follow);
    let origin = hopper.and_then(|(_, origin)| origin.cloned());
    let revision = cleave::cache::traits_revision_fingerprint();
    let mark = |name: &str| {
        if let Some(p) = phase {
            p.set(name);
        }
    };
    // Start predecessor lookup/fetch immediately when the PURL does not depend
    // on the fetched filename (everything except unqualified PyPI releases).
    let mut preparation = (!drift::needs_filename(purl))
        .then(|| {
            drift::start(
                state,
                runtime,
                Arc::clone(resources),
                purl,
                None,
                follow,
                revision,
            )
        })
        .flatten();
    // Before cleave sees the initial bytes. Kept distinct from `fetch+graft`,
    // the later dependency-fetch phase inside the report pipeline.
    mark("purl:fetch");
    // The registry lookup and the payload download overlap. Neither needs the
    // other's answer — the record is consulted only once both are back (the
    // removed-version short-circuit, the fallback document, provenance) — yet
    // they ran back to back, and each is one or more registry round-trips: a
    // packument, then a tarball; `.info`, then a module zip. Overlapping them
    // costs one extra request in the one case the record would have skipped
    // the download — a removed version, whose download fails anyway.
    let locator = RefLocator::Purl(purl.to_string());
    let (registry_lookup, fetched) = std::thread::scope(|scope| {
        let payload = purl.to_string();
        let download = std::thread::Builder::new()
            .name("purl-fetch".to_string())
            .spawn_scoped(scope, move || {
                scan::fetch::fetch_one(RefLocator::Purl(payload), false)
            });
        let registry = scan::fetch::registry_with_sources(&locator);
        let fetched = match download {
            Ok(handle) => handle
                .join()
                .unwrap_or_else(|_| Err(anyhow::anyhow!("payload fetch thread panicked"))),
            // Could not spawn a thread: fetch inline.
            Err(_) => scan::fetch::fetch_one(RefLocator::Purl(purl.to_string()), false),
        };
        (registry, fetched)
    });
    let (registry, registry_sources) = registry_lookup;
    let registry_provenance = registry.clone().map(|record| {
        scan::provenance::RegistryProvenance::from_record_sources(record, &registry_sources)
    });

    // A removed version, or a download that failed where the registry still
    // has a record: analyze the registry's document instead.
    let fallback = match &fetched {
        Ok(_) => registry
            .as_ref()
            .filter(|reg| reg.version_removed == Some(true))
            .and_then(scan::fetch::registry_document),
        Err(error) => {
            tracing::warn!(purl, error = %format!("{error:#}"), "payload not fetched; analyzing the registry's record instead");
            registry.as_ref().and_then(scan::fetch::registry_document)
        }
    };
    if let Some((name, bytes)) = fallback {
        drop(preparation);
        mark("purl:registry-document");
        let hopper_route = offer_registry_fallback(
            corpus.map(|corpus| (corpus.as_ref(), runtime)),
            hopper,
            purl,
            &name,
            registry_provenance.as_ref(),
        );
        let mut result = scan::analysis::classify_bytes(
            bytes::Bytes::from(bytes),
            Analysis {
                label: &name,
                root_registry: registry_provenance.as_ref(),
                ..first
            },
        )?;
        result.hopper_route = hopper_route;
        return Ok(result);
    }

    mark("purl:payload");
    let (bytes, name, rec) = fetched?;
    // For unqualified PyPI releases, start predecessor prep as soon as the
    // fetched wheel/sdist filename is known so it overlaps cleave + graft.
    if preparation.is_none() {
        preparation = drift::start(
            state,
            runtime,
            Arc::clone(resources),
            purl,
            Some(&name),
            follow,
            revision,
        );
    }
    let artifact = Artifact {
        bytes,
        name: &name,
        rec: &rec,
        registry: registry_provenance.as_ref(),
    };
    let (mut worst, deferred) = classify_artifact_with_drift(
        artifact,
        first,
        hopper,
        scanners,
        preparation.map(|prep| DriftContext {
            state,
            runtime,
            preparation: prep,
            resources,
            purl,
            revision,
            origin: origin.clone(),
        }),
    )?;
    if let Some(pending) = deferred {
        pending_drift
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(pending);
    }

    // A PURL that selects one file of its release (a `file_name`, a
    // `checksum`, a subpath) asks about that file alone.
    if !names_release(purl) {
        return Ok(worst);
    }
    let candidates = match scan::fetch::release_artifacts(purl) {
        Ok(matrix) => matrix.candidates,
        Err(error) => {
            tracing::warn!(purl, error = %format!("{error:#}"), "release lists no other files; judged by the one fetched");
            return Ok(worst);
        }
    };
    // The file the fetch above chose, by the name its release lists it under:
    // filed under that name if another file turns out worse.
    let mut worst_purl = candidates
        .iter()
        .find(|candidate| candidate.preferred)
        .and_then(|candidate| candidate.artifact_purl.clone());
    let mut seen = HashSet::from([worst.sha256.clone()]);
    // A file already answered — judged here or by another worker, or vouched
    // for by the bloom filters — keeps that answer: the release's file list
    // reads it from where it is. A refresh judges every file again.
    let answered = if refresh {
        HashSet::new()
    } else {
        answered_digests(&candidates, corpus, runtime)
    };
    let held = answered.len();
    seen.extend(answered);
    let (mut judged, mut skipped) = (1_usize, 0_usize);
    // The other files, in the release's order: not the one judged above, nor
    // one whose listed digest is a file already judged. A file whose listed
    // digest disagrees with one the PURL declares is not the PURL's to judge.
    let wanted: Vec<String> = candidates
        .into_iter()
        .filter(|candidate| {
            !candidate.preferred
                && !candidate.checksum_mismatch
                && !candidate
                    .checksums
                    .get("sha256")
                    .is_some_and(|sha| seen.contains(&sha.to_ascii_lowercase()))
        })
        .filter_map(|candidate| {
            if candidate.artifact_purl.is_none() {
                tracing::warn!(purl, file = %candidate.file_name, "release file has no PURL to fetch it by; not judged");
                skipped += 1;
            }
            candidate.artifact_purl
        })
        .collect();
    let cancelled = || cancellation.is_some_and(|flag| flag.load(Ordering::Relaxed));
    mark("purl:release-files");
    std::thread::scope(|scope| -> anyhow::Result<()> {
        // The next file downloads while this one is analyzed: the network
        // time hides behind the analysis, which judges one file at a time
        // under the request's one slot. Only the file being analyzed and the
        // one downloading are in memory; a release can be gigabytes of wheels.
        let download = |file_purl: String| {
            let locator = RefLocator::Purl(file_purl.clone());
            let handle = std::thread::Builder::new()
                .name("purl-prefetch".to_string())
                .spawn_scoped(scope, move || scan::fetch::fetch_one(locator, false));
            (file_purl, handle)
        };
        let mut wanted = wanted.into_iter();
        let mut next = wanted.next().map(download);
        while let Some((file_purl, handle)) = next.take() {
            let fetched = match handle {
                Ok(handle) => handle
                    .join()
                    .unwrap_or_else(|_| Err(anyhow::anyhow!("release file download panicked"))),
                // Could not spawn a thread: fetch inline.
                Err(_) => scan::fetch::fetch_one(RefLocator::Purl(file_purl.clone()), false),
            };
            if cancelled() {
                anyhow::bail!("analysis cancelled");
            }
            next = wanted.next().map(download);
            // Siblings fail open, one at a time: a file that cannot be
            // fetched or analyzed is logged and the release is answered by
            // the files that could. Before every file was judged, none of
            // these were.
            let judged_file = fetched.and_then(|(bytes, name, rec)| {
                let sibling_prep = drift::start(
                    state,
                    runtime,
                    Arc::clone(resources),
                    &file_purl,
                    Some(&name),
                    follow,
                    revision,
                );
                let artifact = Artifact {
                    bytes,
                    name: &name,
                    rec: &rec,
                    registry: registry_provenance.as_ref(),
                };
                classify_artifact_with_drift(
                    artifact,
                    template(),
                    hopper,
                    scanners,
                    sibling_prep.map(|prep| DriftContext {
                        state,
                        runtime,
                        preparation: prep,
                        resources,
                        purl: &file_purl,
                        revision,
                        origin: origin.clone(),
                    }),
                )
            });
            let (result, sibling_deferred) = match judged_file {
                Ok(pair) => pair,
                Err(error) if cancelled() => return Err(error),
                Err(error) => {
                    tracing::warn!(purl, file = %file_purl, error = %format!("{error:#}"), "release file not judged; answering without it");
                    skipped += 1;
                    continue;
                }
            };
            if let Some(pending) = sibling_deferred {
                pending_drift
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(pending);
            }
            if !seen.insert(result.sha256.clone()) {
                continue;
            }
            judged += 1;
            tracing::info!(
                purl,
                file = %file_purl,
                sha256 = %result.sha256,
                level = %result.level,
                classification = ?result.classification,
                "release file judged"
            );
            let graded = |r: &ScanResult| (r.level, r.classification);
            let (outranked, outranked_purl) = if outranks(graded(&result), graded(&worst)) {
                (
                    std::mem::replace(&mut worst, result),
                    worst_purl.replace(file_purl),
                )
            } else {
                (result, Some(file_purl))
            };
            file_outranked(outranked, outranked_purl.as_deref(), refresh, hopper);
        }
        Ok(())
    })?;
    tracing::info!(
        purl,
        judged,
        held,
        skipped,
        worst = worst_purl.as_deref().unwrap_or(purl),
        sha256 = %worst.sha256,
        level = %worst.level,
        "release judged by its worst file"
    );
    Ok(worst)
}

/// The listed sha256 digests of the release's other files that already have
/// an answer, decided exactly as the release's file list decides it: this
/// host's index, then the filters and hopper. Those files are listed as they
/// stand rather than fetched and judged again. When nothing can be asked,
/// none: every file is judged.
fn answered_digests(
    candidates: &[fletch::fetch::ArtifactCandidate],
    corpus: Option<&Arc<Corpus>>,
    runtime: &Handle,
) -> HashSet<String> {
    let (digests, keys): (Vec<String>, Vec<Key>) = candidates
        .iter()
        .filter(|candidate| !candidate.preferred)
        .filter_map(|candidate| {
            let sha = candidate.checksums.get("sha256")?.to_ascii_lowercase();
            let key = Key::parse(Some(&sha), None, None).ok()?;
            Some((sha, key))
        })
        .unzip();
    if keys.is_empty() {
        return HashSet::new();
    }
    // Whether a file is answered does not depend on the budget it is graded
    // at; the bundle's own preset stands in for any.
    let (answer, _) =
        runtime.block_on(Ask::Many(keys).answer(corpus, FprSelection::Preset(5), false));
    let rows = match answer {
        Answer::Many(rows) => rows,
        Answer::One(row) => vec![*row],
    };
    digests
        .into_iter()
        .zip(rows)
        .filter(|(_, row)| row.is_answerable())
        .map(|(sha, _)| sha)
        .collect()
}

/// Whether a file graded `a` (its level and class) is worse than one graded
/// `b`: a tighter level, else on an equal footing a graver class. A tie keeps
/// `b`, the file found first.
fn outranks(a: (Level, Classification), b: (Level, Classification)) -> bool {
    graver(a.0, b.0) || (!graver(b.0, a.0) && a.1 > b.1)
}

/// File a release file that another file of its release outranked: its
/// verdict in the index and on hopper, under its own digest and its own
/// file's PURL. That PURL selects the file, so the index never lets it
/// answer for the release, which is the worst file's to answer.
fn file_outranked(
    mut result: ScanResult,
    purl: Option<&str>,
    refresh: bool,
    hopper: Option<(&Uploader, Option<&Origin>)>,
) {
    index_verdict(&result, purl, None, refresh);
    if let Some((uploader, origin)) = hopper {
        renew(uploader, &mut result, purl.map(str::to_owned), origin);
    }
}

/// One fetched file of a release, with the registry record of the release.
struct Artifact<'r> {
    bytes: Vec<u8>,
    name: &'r str,
    rec: &'r fletch::fetch::FetchRecord,
    registry: Option<&'r scan::provenance::RegistryProvenance>,
}

struct DriftContext<'a> {
    state: &'a Arc<AppState>,
    runtime: &'a Handle,
    preparation: drift::Preparation,
    resources: &'a Arc<ModelResources>,
    purl: &'a str,
    revision: i64,
    origin: Option<Origin>,
}

/// Classify one fetched file, run the scanners over it, merge or defer its
/// release-drift comparison, then offer it to hopper.
fn classify_artifact_with_drift(
    artifact: Artifact<'_>,
    template: Analysis<'_>,
    hopper: Option<(&Uploader, Option<&Origin>)>,
    scanners: &Scanners,
    drift_ctx: Option<DriftContext<'_>>,
) -> anyhow::Result<(ScanResult, Option<PendingDrift>)> {
    let Artifact {
        bytes,
        name,
        rec,
        registry,
    } = artifact;
    let phase = template.phase;
    let follow = template.follow;
    let cancel_arc = template.cancellation;
    let cancel = cancel_arc.map(AsRef::as_ref);
    let bytes = bytes::Bytes::from(bytes);
    let mut diff_input = None;
    let want_drift = drift_ctx.is_some();
    // Not on the registry fallback: that is the registry's document, not the
    // artifact, and its verdict is redirected or suppressed.
    let mut result = scanners.run_with(
        Input::Bytes {
            bytes: &bytes,
            name,
        },
        None,
        cancel,
        || {
            scan::analysis::classify_bytes(
                bytes.clone(),
                Analysis {
                    label: name,
                    root_registry: registry,
                    retain_diff: want_drift.then_some(&mut diff_input),
                    ..template
                },
            )
        },
    )?;

    let deferred = drift_ctx.zip(diff_input).and_then(|(ctx, diff_input)| {
        drift::observe_or_defer(
            ctx.state,
            ctx.runtime,
            ctx.preparation,
            ctx.resources,
            follow,
            bytes.clone(),
            name,
            ctx.purl,
            (diff_input, ctx.revision),
            &mut result,
            cancel_arc,
            phase,
            ctx.origin,
        )
    });

    // Offer the artifact — bytes, registry record, and fetch provenance —
    // before its verdict, exactly as the CLI (`scan purl --hopper`) and the
    // pull worker do. Deliberately after analysis, not on fetch: hopper's
    // upload-tier claim query drains bytes-with-no-verdict rows first and
    // ahead of everything else, so offering them before this process has its
    // own verdict in hand would race the sample onto the worker fleet's claim
    // queue for a redundant analysis. Hopper drops a result for a SHA it
    // never ingested, so the verdict alone lands nowhere either — queuing
    // artifacts then result keeps the row unclaimable for only the width of
    // the queue, not the width of an analysis.
    if let Some((uploader, origin)) = hopper {
        timed(phase, "hopper:offer", || {
            uploader.submit_artifacts(
                scan::engine::collect_upload_artifacts(
                    Path::new(name),
                    &result.sha256,
                    result.size_bytes,
                    scan::engine::upload_collector(),
                    registry,
                    Some(rec),
                ),
                origin,
            );
        });
    }
    Ok((result, deferred))
}

/// Fetch an exact URL verbatim and classify it. The result carries the SHA-256
/// beamline uses to alias the URL to the canonical artifact.
fn classify_url(
    url: &str,
    template: Analysis<'_>,
    hopper: Option<(&Uploader, Option<&Origin>)>,
    scanners: &Scanners,
) -> anyhow::Result<ScanResult> {
    use fletch::RefLocator;

    let phase = template.phase;
    let cancel = template.cancellation.map(AsRef::as_ref);
    if let Some(p) = phase {
        p.set("url:payload");
    }
    // Propagated as-is: `anyhow!` on an `anyhow::Error` rebuilds it from its
    // `Display`, which drops the chain and with it the `Unretrievable` a URL
    // fetch failure has to be recognized by.
    let (bytes, name, rec) = scan::fetch::fetch_one(RefLocator::Url(url.to_owned()), false)?;
    let bytes = bytes::Bytes::from(bytes);
    let result = scanners.run_with(
        Input::Bytes {
            bytes: &bytes,
            name: &name,
        },
        None,
        cancel,
        || {
            scan::analysis::classify_bytes(
                bytes.clone(),
                Analysis {
                    label: &name,
                    ..template
                },
            )
        },
    )?;
    // See `classify_purl` on why this waits for the verdict.
    if let Some((uploader, origin)) = hopper {
        timed(phase, "hopper:offer", || {
            uploader.submit_artifacts(
                scan::engine::collect_upload_artifacts(
                    Path::new(&name),
                    &result.sha256,
                    result.size_bytes,
                    scan::engine::upload_collector(),
                    None,
                    Some(&rec),
                ),
                origin,
            );
        });
    }
    Ok(result)
}

/// Offer a registry-metadata fallback's provenance to hopper without ever
/// posting the fallback's own content as a new sample: that content is the
/// registry's JSON record, not a real artifact, and it hashes differently
/// every time it's built (`with_age()`-derived fields are relative to the
/// call), so treating it as content-addressed mints hopper a fresh,
/// never-deduplicating row on every single fetch.
///
/// Looks up whether hopper already holds *real* content for this purl (a
/// prior successful fetch, by this process or another producer). If so,
/// backfills this fresh registry metadata onto that existing sha as
/// provenance-only — no bytes move, and no verdict: the fallback's verdict
/// judged the registry's JSON, not that content. If hopper has never seen
/// this coordinate under any sha, there is nothing to attach to.
///
/// Runs on a blocking thread, and reads the corpus by blocking on the runtime
/// handle it was given.
fn offer_registry_fallback(
    corpus: Option<(&Corpus, &Handle)>,
    hopper: Option<(&Uploader, Option<&Origin>)>,
    purl: &str,
    name: &str,
    registry_provenance: Option<&scan::provenance::RegistryProvenance>,
) -> HopperRoute {
    let Some((corpus, runtime)) = corpus else {
        return HopperRoute::Suppress;
    };
    let (reached, _source) =
        runtime.block_on(corpus.known_with_source(None, Some(purl), /* fresh = */ false));
    let Reached::Record(record) = reached else {
        return HopperRoute::Suppress;
    };
    let (uploader, origin) = hopper.unzip();
    scan::engine::registry_backfill(
        uploader,
        record.sha256,
        name,
        purl,
        registry_provenance,
        origin.flatten(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worst file of a release is the one with the tightest level; only
    /// files the levels cannot tell apart are told apart by class.
    #[test]
    fn a_release_file_outranks_by_level_then_class() {
        use Classification::{Benign, Hostile, Suspicious};
        assert!(outranks((Level::At(3), Hostile), (Level::At(30), Hostile)));
        assert!(!outranks((Level::At(30), Hostile), (Level::At(3), Hostile)));
        assert!(outranks((Level::At(900), Benign), (Level::Clean, Benign)));
        assert!(
            outranks((Level::Manual, Suspicious), (Level::Manual, Benign)),
            "without levels, the graver class"
        );
        assert!(
            !outranks((Level::Clean, Hostile), (Level::At(3), Benign)),
            "a level that fires outranks a class beside one that does not"
        );
        assert!(
            !outranks((Level::At(3), Hostile), (Level::At(3), Hostile)),
            "a tie keeps the file found first"
        );
    }

    /// A PURL that selects one file asks about that file alone; only a bare
    /// release has other files to judge.
    #[test]
    fn only_a_bare_release_names_the_release() {
        assert!(names_release("pkg:pypi/requests@2.32.3"));
        assert!(names_release("pkg:npm/left-pad@1.3.0"));
        assert!(!names_release(
            "pkg:pypi/requests@2.32.3?file_name=requests-2.32.3.tar.gz"
        ));
        assert!(!names_release(&format!(
            "pkg:npm/left-pad@1.3.0?checksum=sha256:{}",
            "a".repeat(64)
        )));
    }

    /// Serve one canned HTTP response to the next connection, standing in for
    /// hopper's `/v1/lookup`.
    fn one_response(response: String) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock corpus");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept lookup");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            stream
                .write_all(response.as_bytes())
                .expect("write response");
        });
        (format!("http://{addr}"), server)
    }

    async fn fallback_route(base: &str, purl: &'static str) -> HopperRoute {
        let corpus = Corpus::new(Some(base), None).expect("corpus configured");
        let runtime = Handle::current();
        tokio::task::spawn_blocking(move || {
            offer_registry_fallback(
                Some((&corpus, &runtime)),
                None,
                purl,
                "fallback.registry.json",
                None,
            )
        })
        .await
        .expect("task")
    }

    /// A registry-metadata fallback must never mint hopper a placeholder row:
    /// with nothing known about the purl (a 404 from `/v1/lookup`), the result
    /// is `Suppress` — nothing gets posted for it. See
    /// [`offer_registry_fallback`]'s doc comment for why (the fallback's own
    /// content hashes differently on every fetch).
    #[tokio::test]
    async fn unknown_purl_suppresses_the_registry_fallback() {
        let (base, server) = one_response(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
        );
        let route = fallback_route(&base, "pkg:npm/never-seen@0.0.0").await;
        server.join().expect("server thread");
        assert!(
            matches!(route, HopperRoute::Suppress),
            "an unknown coordinate must suppress the post, not mint a row: {route:?}"
        );
    }

    /// A registry-metadata fallback for a purl hopper already holds real
    /// content for backfills onto that sha instead of minting a new one.
    #[tokio::test]
    async fn known_purl_backfills_the_registry_fallback() {
        let body = format!(r#"{{"sha256":"{}"}}"#, "b".repeat(64));
        let (base, server) = one_response(format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len(),
        ));
        let route = fallback_route(&base, "pkg:npm/known-package@1.0.0").await;
        server.join().expect("server thread");
        match route {
            HopperRoute::Backfilled(sha) => assert_eq!(sha, "b".repeat(64)),
            other => panic!("expected a backfill onto the known sha, got {other:?}"),
        }
    }

    /// A level held graver is one that fires where the new one does not, or
    /// at a tighter budget.
    #[test]
    fn a_held_level_is_graver_when_it_fires_tighter() {
        use scan::model::Level;
        assert!(graver(Level::At(3), Level::Clean));
        assert!(graver(Level::At(3), Level::At(500)));
        assert!(graver(Level::At(3), Level::Manual));
        assert!(!graver(Level::At(3), Level::At(3)));
        assert!(!graver(Level::At(500), Level::At(3)));
        assert!(!graver(Level::Clean, Level::At(3)));
    }

    /// No corpus to ask is nothing to attach to.
    #[test]
    fn no_corpus_suppresses_the_registry_fallback() {
        assert!(matches!(
            offer_registry_fallback(None, None, "pkg:npm/x@1", "x.json", None),
            HopperRoute::Suppress
        ));
    }

    /// The `llm=` field separates a minute-long endpoint query from a replay of
    /// the prompt cache, which are otherwise distinguishable only by timing.
    #[test]
    fn llm_source_names_where_the_verdict_came_from() {
        use scan::interpret::{Failed, Graded, Interpretation, LlmGrade, MlVerdict};

        let graded = |cached| {
            Interpretation::Graded(Graded {
                grade: LlmGrade::Benign,
                outcome: scan::Classification::Benign,
                blended: 0.1,
                interpretation: String::new(),
                model: "m".to_string(),
                analyzer_directed: false,
                before: MlVerdict {
                    class: scan::Classification::Benign,
                    prob: 0.1,
                    lvl: scan::model::Level::Manual,
                },
                corroborated: false,
                suspicious_finding: false,
                readable: true,
                may_soften: true,
                cached,
            })
        };
        let failed = Interpretation::Failed(Failed {
            class: scan::Classification::Benign,
            prob: 0.1,
            model: "m".to_string(),
            analyzer_directed: false,
            error: "timeout".to_string(),
        });
        assert_eq!(llm_source(None), None, "no pass ran");
        assert_eq!(llm_source(Some(&graded(false))), Some("queried"));
        assert_eq!(llm_source(Some(&graded(true))), Some("cached"));
        assert_eq!(llm_source(Some(&failed)), Some("failed"));
    }

    /// The collector must read the same whichever path ingested the sample, so
    /// hopper's provenance does not fork by ingest route.
    #[test]
    fn collector_matches_the_cli_form() {
        let got = scan::engine::upload_collector();
        assert!(got.starts_with("scan+"), "collector = {got}");
        assert_eq!(
            got,
            scan::engine::upload_collector(),
            "collector is not stable"
        );
    }

    /// An upload is offered under the caller's name and its own digest, with
    /// no file behind it: nothing reads the name from disk, and the bytes go
    /// with the offer.
    #[test]
    fn an_upload_is_offered_under_its_name() {
        let sha = "ab".repeat(32);
        let artifact = upload_artifact("left-pad-1.3.0.tgz", &sha, 5, None).expect("artifact");
        assert_eq!(artifact.filename, "left-pad-1.3.0.tgz");
        assert_eq!(artifact.sha256, sha);
        assert_eq!(artifact.size, 5);
        assert!(!artifact.backfill, "a bare upload claims no provenance");

        let with_url = upload_artifact("dhpcd", &sha, 5, Some("scp://192.42.116.18/bin/dhpcd"))
            .expect("artifact with source_url");
        assert!(with_url.backfill, "a provenance URL is worth backfilling");
        let sidecar: serde_json::Value =
            serde_json::from_slice(&with_url.sidecar).expect("sidecar json");
        assert_eq!(sidecar["fetch"]["url"], "scp://192.42.116.18/bin/dhpcd");
    }

    /// Who asked is staged with the bytes and sent with their upload, so
    /// hopper records the artifact as `upload:poppy` rather than under the
    /// uploader's own name — even though the upload leaves long after the
    /// request that named poppy has been answered.
    #[test]
    fn an_uploads_origin_reaches_hopper() {
        use std::io::{Read, Write};

        /// One whole request: the headers, then the body by its length.
        fn read_request(stream: &mut std::net::TcpStream) -> String {
            let mut request = Vec::new();
            let mut buf = [0u8; 8192];
            let body_start = loop {
                let n = stream.read(&mut buf).expect("read");
                assert!(n > 0, "connection closed before the headers ended");
                request.extend_from_slice(&buf[..n]);
                if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
            };
            let head = String::from_utf8_lossy(&request[..body_start]).to_ascii_lowercase();
            let length: usize = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .map_or(0, |v| v.trim().parse().expect("content-length"));
            while request.len() < body_start + length {
                let n = stream.read(&mut buf).expect("read body");
                assert!(n > 0, "connection closed mid-body");
                request.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&request).into_owned()
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock hopper");
        let base = format!("http://{}", listener.local_addr().expect("addr"));
        let hopper = std::thread::spawn(move || {
            let mut requests = Vec::new();
            for reply in [r#"{"known":[]}"#, "{}"] {
                let (mut stream, _) = listener.accept().expect("accept");
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                    .expect("read timeout");
                requests.push(read_request(&mut stream));
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .expect("reply");
            }
            requests
        });

        let uploader = Uploader::new(&base, "postdoc-test".into());
        let sha = "ab".repeat(32);
        let artifact = upload_artifact("left-pad-1.3.0.tgz", &sha, 5, None).expect("artifact");
        let origin = Origin::from_request(None, Some("poppy/1 (+https://example.test)"));
        uploader
            .submit_artifact_bytes_durable(artifact, b"hello", origin.as_ref())
            .expect("staged");
        drop(uploader); // Waits for the queue to drain.

        let requests = hopper.join().expect("mock hopper");
        assert!(
            requests[0].starts_with("POST /v1/intake/held "),
            "{}",
            requests[0]
        );
        let upload = &requests[1];
        assert!(upload.starts_with("POST /v1/intake/upload "), "{upload}");
        assert!(
            upload
                .to_ascii_lowercase()
                .contains("\r\natomdrift-origin: poppy\r\n"),
            "{upload}"
        );
        assert!(
            upload.contains("user-agent: atomdrift-scan/"),
            "the uploader still names itself: {upload}"
        );
        assert!(
            upload.contains("hello"),
            "the staged bytes were sent: {upload}"
        );
    }

    /// A fetched root's bytes live in fletch's blob cache, keyed by locator —
    /// not on disk. Building the artifact from the fetch record is what makes
    /// the upload possible at all.
    ///
    /// It also pins a dependency on the caller: the PURL slot hopper projects
    /// into its queryable `purl_base` column is filled only when the locator
    /// carries the `pkg:` prefix. Beamline forwards the canonical form, so this
    /// holds today; if that ever changes, the artifact still uploads but
    /// `/v1/lookup?purl=` stops finding it, which is exactly the silent gap
    /// this whole path exists to close.
    #[test]
    fn fetched_root_offers_cached_bytes_and_its_purl() {
        let record = |locator: &str| {
            serde_json::from_value::<fletch::fetch::FetchRecord>(serde_json::json!({
                "locator": locator,
                "resolved_url": "https://crates.io/api/v1/crates/libc/0.2.101/download",
                "outcome": "ok",
            }))
            .expect("FetchRecord")
        };
        let build = |rec: &fletch::fetch::FetchRecord| {
            scan::engine::collect_upload_artifacts(
                Path::new("libc-0.2.101.crate"),
                &"a".repeat(64),
                1234,
                "scan+test",
                None,
                Some(rec),
            )
        };

        let arts = build(&record("pkg:cargo/libc@0.2.101"));
        assert_eq!(arts.len(), 1);
        let art = &arts[0];
        assert_eq!(art.size, 1234);
        assert!(
            matches!(art.bytes, scan::upload::ArtifactBytes::Cached { .. }),
            "a fetched root must take its bytes from the blob cache, not a path",
        );
        assert!(
            art.backfill,
            "a PURL-identified artifact is worth backfilling onto an existing sample",
        );
        let sidecar: serde_json::Value =
            serde_json::from_slice(&art.sidecar).expect("sidecar json");
        assert_eq!(
            sidecar["package"]["purl"], "pkg:cargo/libc@0.2.101",
            "the PURL must reach the sidecar slot hopper reads into purl_base",
        );
    }
}
