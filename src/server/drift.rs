//! Release-drift comparison for `postdoc serve`, with a fast-return path.
//!
//! Predecessor resolution and fetch start concurrently with the primary PURL
//! analysis, and baseline cleave runs in parallel whenever the server has spare
//! CPU and memory headroom. When primary classification finishes, `serve` waits
//! up to [`HOLD_WAIT`] (250 ms) for the baseline:
//! - If baseline fetch and parallel cleave are already done, the comparison and
//!   drift jurors are merged inline before the HTTP response goes out.
//! - Otherwise the primary response returns immediately and a bounded,
//!   memory-checked background task finishes the drift comparison and submits
//!   an amended result to Hopper (strictly after the initial renewal, via
//!   `Uploader`'s per-SHA FIFO lane).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use fletch::purl::Purl;
use scan::analysis::{Analysis, ModelResources, analyze_file, classify_analyzed_file};
use scan::drift::{Change, Side};
use scan::engine::ScanResult;
use scan::fetch::FetchPolicy;
use scan::upload::{Origin, UploadArtifact, Uploader};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

use crate::drift::{
    BASELINE_PREFIX, BaselineArtifact, HOLD_WAIT, Previous, acquire_fetch_permit, check_cancelled,
    eligible_purl, fetch_baseline_tempfile, is_no_release, predecessor_with_retry, write_tempfile,
};

use super::AppState;

/// Server-wide drift concurrency gates and outcome counters.
pub(super) struct ServerDrift {
    /// Bounds concurrent upstream predecessor lookups/downloads across requests.
    fetch_gate: Arc<Semaphore>,
    /// Bounds detached background drift tasks so they never accumulate
    /// unbounded memory/disk state.
    bg_gate: Arc<Semaphore>,
    /// Bounds concurrent baseline cleave analyses (both parallel-inline and
    /// background). Kept strictly separate from `AppState.cpu` so drift work
    /// can never cause a foreground HTTP request to be refused with 429.
    cleave_gate: Arc<Semaphore>,
    inline_total: AtomicU64,
    background_total: AtomicU64,
    amended_total: AtomicU64,
    shed_total: AtomicU64,
    unavailable_total: AtomicU64,
}

impl ServerDrift {
    pub(super) fn new(workers: usize) -> Self {
        Self {
            fetch_gate: Arc::new(Semaphore::new(workers.clamp(4, 16))),
            bg_gate: Arc::new(Semaphore::new((workers / 4).clamp(2, 8))),
            cleave_gate: Arc::new(Semaphore::new((workers / 4).clamp(1, 4))),
            inline_total: AtomicU64::new(0),
            background_total: AtomicU64::new(0),
            amended_total: AtomicU64::new(0),
            shed_total: AtomicU64::new(0),
            unavailable_total: AtomicU64::new(0),
        }
    }

    /// Snapshot of drift outcome counters for OTLP metrics export.
    pub(super) fn snapshot(&self) -> [(&'static str, u64); 5] {
        [
            ("inline", self.inline_total.load(Ordering::Relaxed)),
            ("background", self.background_total.load(Ordering::Relaxed)),
            ("amended", self.amended_total.load(Ordering::Relaxed)),
            ("shed", self.shed_total.load(Ordering::Relaxed)),
            (
                "unavailable",
                self.unavailable_total.load(Ordering::Relaxed),
            ),
        ]
    }
}

/// Whether predecessor resolution needs the fetched filename before starting
/// (PyPI multi-file releases match wheel-to-wheel and sdist-to-sdist).
pub(super) fn needs_filename(purl: &str) -> bool {
    Purl::parse(purl)
        .ok()
        .is_some_and(|p| p.typ() == "pypi" && p.qualifier("file_name").is_none())
}

struct Baseline {
    file: tempfile::TempPath,
    name: String,
    locator: String,
    sha256: String,
    size: u64,
    url: String,
    source: &'static str,
    stamp: Option<BaselineArtifact>,
    current_purl: String,
    resolve_ms: u64,
    fetch_ms: u64,
    /// Populated when spare CPU and memory headroom allowed cleaving the
    /// baseline simultaneously with the primary request.
    analyzed: Option<(cleave::AnalysisReport, u64)>,
}

/// In-flight predecessor lookup, download, and optional parallel cleave.
pub(super) struct Preparation {
    handle: tokio::task::JoinHandle<Result<Option<Baseline>>>,
    cancel: Arc<AtomicBool>,
}

impl Drop for Preparation {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.handle.abort();
    }
}

/// Detached drift work queued after the foreground HTTP response is filed.
pub(super) struct PendingDrift(PendingDriftKind);

enum PendingDriftKind {
    Compare {
        source: PendingBaseline,
        diff_input: cleave::diff::DiffInput,
        revision: i64,
        primary_bytes: bytes::Bytes,
        primary_name: String,
        purl: String,
        result: Box<ScanResult>,
        resources: Arc<ModelResources>,
        follow: FetchPolicy,
        origin: Option<Origin>,
    },
    RefreshBaseline {
        baseline: Box<Baseline>,
        report: Box<cleave::AnalysisReport>,
        resources: Arc<ModelResources>,
        follow: FetchPolicy,
        origin: Option<Origin>,
    },
}

enum PendingBaseline {
    InFlight(Preparation),
    Ready(Box<Baseline>),
}

/// Start predecessor resolution and fetch concurrently with primary analysis.
/// Called from a blocking analysis thread; spawns work onto `runtime`.
pub(super) fn start(
    state: &Arc<AppState>,
    runtime: &Handle,
    resources: Arc<ModelResources>,
    purl_str: &str,
    label: Option<&str>,
    follow: FetchPolicy,
    revision: i64,
) -> Option<Preparation> {
    let purl = Purl::parse(purl_str).ok()?;
    if !eligible_purl(&purl) {
        return None;
    }
    let state = Arc::clone(state);
    let cancel = Arc::new(AtomicBool::new(false));
    let task_cancel = Arc::clone(&cancel);
    let label = label.unwrap_or("").to_owned();
    let handle = runtime.spawn(async move {
        prepare_baseline(
            &state,
            resources,
            purl,
            label,
            follow,
            revision,
            task_cancel,
        )
        .await
    });
    Some(Preparation { handle, cancel })
}

async fn prepare_baseline(
    state: &Arc<AppState>,
    resources: Arc<ModelResources>,
    purl: Purl,
    label: String,
    follow: FetchPolicy,
    revision: i64,
    cancel: Arc<AtomicBool>,
) -> Result<Option<Baseline>> {
    let current_purl = purl.to_string();
    let max_bytes = state.config.max_body_size as u64;
    let prep_started = Instant::now();
    let fetch_permit = acquire_fetch_permit(&state.drift.fetch_gate, &cancel).await?;

    let resolved = match predecessor_with_retry(&purl, &label, &cancel).await {
        Ok(resolved) => resolved,
        Err(upstream_err) => {
            if let Some(corpus) = &state.corpus {
                let fallback_name = purl.qualifier("file_name").or_else(|| {
                    (purl.typ() == "pypi" && !label.is_empty()).then_some(label.as_str())
                });
                if let Ok(Some(found)) =
                    corpus.drift_predecessor(&current_purl, fallback_name).await
                    && found.held
                    && !found.sha256.is_empty()
                {
                    check_cancelled(&cancel)?;
                    let resolve_ms = scan::duration_ms(prep_started.elapsed());
                    let name = if !found.file_name.is_empty() {
                        found.file_name.clone()
                    } else if !label.is_empty() {
                        label.clone()
                    } else {
                        "baseline".to_owned()
                    };
                    let locator = if !found.purl.is_empty() {
                        found.purl.clone()
                    } else {
                        current_purl.clone()
                    };
                    let fetch_started = Instant::now();
                    if let Ok((file, size)) =
                        corpus.sample_to_file(&found.sha256, &name, max_bytes).await
                    {
                        drop(fetch_permit);
                        let fetch_ms = scan::duration_ms(fetch_started.elapsed());
                        tracing::debug!(
                            purl = %current_purl,
                            baseline_sha256 = %found.sha256,
                            "resolved drift predecessor from Hopper after upstream failure"
                        );
                        let mut baseline = Baseline {
                            file,
                            name,
                            locator,
                            sha256: found.sha256.clone(),
                            size,
                            url: String::new(),
                            source: "hopper",
                            stamp: Some(found),
                            current_purl,
                            resolve_ms,
                            fetch_ms,
                            analyzed: None,
                        };
                        baseline.analyzed = maybe_analyze_parallel(
                            state, &resources, &baseline, follow, revision, &cancel,
                        )
                        .await;
                        return Ok(Some(baseline));
                    }
                }
            }
            if is_no_release(&upstream_err) {
                return Ok(None);
            }
            return Err(upstream_err);
        }
    };

    let resolve_ms = scan::duration_ms(prep_started.elapsed());
    let Some(Previous {
        locator,
        candidate,
        fallback_file_name,
        hopper_only,
    }) = resolved
    else {
        tracing::info!(
            purl = %current_purl,
            resolve_ms,
            "drift skipped: no distinct predecessor"
        );
        return Ok(None);
    };
    check_cancelled(&cancel)?;

    let mut stamp = None;
    if let Some(corpus) = &state.corpus {
        if let Some(candidate) = &candidate {
            let checksum = candidate
                .checksums
                .get("sha256")
                .map(String::as_str)
                .filter(|text| burton::parse_sha256_hex(text).is_some());
            let result = match checksum {
                Some(sha256) => corpus.drift_artifact_by_digest(sha256).await,
                None => {
                    corpus
                        .drift_artifact(&[("purl", &locator), ("file_name", &candidate.file_name)])
                        .await
                }
            };
            match result {
                Ok(found) => stamp = Some(found),
                Err(error) => tracing::debug!(%locator, %error, "baseline stamp unavailable"),
            }
        } else {
            let mut query = vec![("purl", locator.as_str())];
            if let Some(name) = fallback_file_name.as_deref() {
                query.push(("file_name", name));
            }
            match corpus.drift_artifact(&query).await {
                Ok(found) => stamp = Some(found),
                Err(error) => tracing::debug!(%locator, %error, "baseline stamp unavailable"),
            }
        }
    }

    if let (Some(corpus), Some(found)) = (&state.corpus, stamp.as_ref())
        && found.held
        && !found.sha256.is_empty()
    {
        check_cancelled(&cancel)?;
        let name = candidate
            .as_ref()
            .map(|c| c.file_name.as_str())
            .filter(|name| !name.is_empty())
            .or_else(|| (!found.file_name.is_empty()).then_some(found.file_name.as_str()))
            .or(fallback_file_name.as_deref())
            .filter(|name| !name.is_empty())
            .or_else(|| (!label.is_empty()).then_some(label.as_str()))
            .unwrap_or("baseline")
            .to_owned();
        let fetch_started = Instant::now();
        match corpus.sample_to_file(&found.sha256, &name, max_bytes).await {
            Ok((file, size)) => {
                drop(fetch_permit);
                let fetch_ms = scan::duration_ms(fetch_started.elapsed());
                let mut baseline = Baseline {
                    file,
                    name,
                    locator,
                    sha256: found.sha256.clone(),
                    size,
                    url: candidate.map(|c| c.url).unwrap_or_default(),
                    source: "hopper",
                    stamp,
                    current_purl,
                    resolve_ms,
                    fetch_ms,
                    analyzed: None,
                };
                baseline.analyzed =
                    maybe_analyze_parallel(state, &resources, &baseline, follow, revision, &cancel)
                        .await;
                return Ok(Some(baseline));
            }
            Err(error) => tracing::debug!(%locator, %error, "baseline unavailable from Hopper"),
        }
    }

    if hopper_only {
        anyhow::bail!("upstream release metadata unavailable and predecessor not held in Hopper");
    }

    check_cancelled(&cancel)?;
    let fetch_started = Instant::now();
    let fetched = fetch_baseline_tempfile(locator.clone(), max_bytes, &cancel).await?;
    drop(fetch_permit);
    let fetch_ms = scan::duration_ms(fetch_started.elapsed());
    check_cancelled(&cancel)?;

    let mut baseline_stamp = stamp.filter(|found| found.sha256 == fetched.sha256);
    if baseline_stamp.is_none()
        && let Some(corpus) = &state.corpus
    {
        match corpus.drift_artifact_by_digest(&fetched.sha256).await {
            Ok(found) => baseline_stamp = Some(found),
            Err(error) => {
                tracing::debug!(sha256 = %fetched.sha256, %error, "baseline stamp unavailable");
            }
        }
    }

    let mut baseline = Baseline {
        file: fetched.file,
        name: fetched.name,
        locator,
        sha256: fetched.sha256,
        size: fetched.size,
        url: fetched.url,
        source: "upstream",
        stamp: baseline_stamp,
        current_purl,
        resolve_ms,
        fetch_ms,
        analyzed: None,
    };
    baseline.analyzed =
        maybe_analyze_parallel(state, &resources, &baseline, follow, revision, &cancel).await;
    Ok(Some(baseline))
}

/// Baselines above this size (matching `SCAN_BIG_JOB_MB`'s 8 MiB default)
/// skip parallel cleave alongside the foreground request: running two big
/// whales simultaneously doubles foreground latency and peak RSS. Instead, the
/// primary whale gets the full pool, fast-returns, and the already-fetched
/// baseline cleaves in the background.
const PARALLEL_CLEAVE_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Cleave the baseline simultaneously with the primary request only when the
/// baseline is not a big whale and the server has spare CPU and memory headroom.
async fn maybe_analyze_parallel(
    state: &Arc<AppState>,
    resources: &Arc<ModelResources>,
    baseline: &Baseline,
    follow: FetchPolicy,
    revision: i64,
    cancel: &Arc<AtomicBool>,
) -> Option<(cleave::AnalysisReport, u64)> {
    if baseline.size > PARALLEL_CLEAVE_MAX_BYTES
        || check_cancelled(cancel).is_err()
        || cleave::cache::traits_revision_fingerprint() != revision
        || state.overload_mark().is_some()
        || *state.shutdown.borrow()
        // Only run speculative parallel baseline cleave when the server is
        // lightly loaded; under bursts, foreground requests need every core.
        || state.active_tasks() > 1
        || state.cpu.available_permits() < state.config.workers.div_ceil(2)
    {
        return None;
    }
    let permit = Arc::clone(&state.drift.cleave_gate)
        .try_acquire_owned()
        .ok()?;
    let path = baseline.file.to_path_buf();
    let name = baseline.name.clone();
    let expected_sha256 = baseline.sha256.clone();
    let resources = Arc::clone(resources);
    let cancel = Arc::clone(cancel);
    let slow_rule_ms = state.config.slow_rule_ms;
    let started = Instant::now();
    let report = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let analysis = Analysis {
            cancellation: Some(&cancel),
            upload: true,
            background: true,
            follow,
            ..Analysis::new(&name, &resources, slow_rule_ms)
        };
        analyze_file(&path, &analysis)
    })
    .await;
    let analyze_ms = scan::duration_ms(started.elapsed());
    match report {
        Ok(Ok(old)) if old.target.sha256 == expected_sha256 => {
            tracing::debug!(sha256 = %expected_sha256, analyze_ms, "analyzed drift baseline simultaneously");
            Some((old, analyze_ms))
        }
        Ok(Ok(_)) => {
            tracing::warn!(sha256 = %expected_sha256, "parallel baseline analysis digest changed");
            None
        }
        Ok(Err(error)) => {
            tracing::debug!(sha256 = %expected_sha256, %error, "parallel baseline analysis unavailable; deferring");
            None
        }
        Err(error) => {
            tracing::warn!(sha256 = %expected_sha256, %error, "parallel baseline task join failed; deferring");
            None
        }
    }
}

/// Wait up to [`HOLD_WAIT`] (250 ms) for predecessor preparation. Merge drift
/// inline if baseline cleave is already done; otherwise return `Some(PendingDrift)`
/// so the HTTP response returns immediately and drift finishes in the background.
#[allow(clippy::too_many_arguments)]
pub(super) fn observe_or_defer(
    state: &Arc<AppState>,
    runtime: &Handle,
    mut preparation: Preparation,
    resources: &Arc<ModelResources>,
    follow: FetchPolicy,
    primary_bytes: bytes::Bytes,
    primary_name: &str,
    purl: &str,
    current: (cleave::diff::DiffInput, i64),
    result: &mut ScanResult,
    request_cancel: Option<&Arc<AtomicBool>>,
    phase: Option<&scan::analysis::RequestPhase>,
    origin: Option<Origin>,
) -> Option<PendingDrift> {
    let (diff_input, revision) = current;
    result.upload.as_ref()?;
    if request_cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return None;
    }
    let wait_started = Instant::now();
    if let Some(p) = phase {
        p.set("drift:wait");
    }
    let waited = runtime.block_on(async {
        tokio::select! {
            biased;
            ready = &mut preparation.handle => Some(ready),
            () = tokio::time::sleep(HOLD_WAIT) => None,
        }
    });
    let waited_ms = scan::duration_ms(wait_started.elapsed());

    match waited {
        None => {
            // Still fetching or cleaving the predecessor: return the primary
            // result immediately and finish drift in the background.
            tracing::info!(
                purl,
                sha256 = %result.sha256,
                waited_ms,
                reason = "prep_in_flight",
                "drift deferred to background; returning primary result"
            );
            state.drift.background_total.fetch_add(1, Ordering::Relaxed);
            Some(PendingDrift(PendingDriftKind::Compare {
                source: PendingBaseline::InFlight(preparation),
                diff_input,
                revision,
                primary_bytes,
                primary_name: primary_name.to_owned(),
                purl: purl.to_owned(),
                result: Box::new(clone_for_amendment(result)),
                resources: Arc::clone(resources),
                follow,
                origin,
            }))
        }
        Some(Err(join_err)) => {
            tracing::warn!(purl, sha256 = %result.sha256, error = %join_err, "drift preparation task failed");
            state
                .drift
                .unavailable_total
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        Some(Ok(Err(error))) => {
            tracing::info!(purl, sha256 = %result.sha256, error = %format_args!("{error:#}"), "drift comparison unavailable");
            state
                .drift
                .unavailable_total
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        Some(Ok(Ok(None))) => {
            state
                .drift
                .unavailable_total
                .fetch_add(1, Ordering::Relaxed);
            None
        }
        Some(Ok(Ok(Some(mut baseline)))) => {
            if baseline.sha256 == result.sha256 {
                return None;
            }
            let Some((old, analyze_ms)) = baseline.analyzed.take() else {
                // Baseline downloaded, but cleave hasn't run yet: fast-return
                // and run baseline cleave + compare in the background.
                tracing::info!(
                    purl,
                    sha256 = %result.sha256,
                    baseline = %baseline.locator,
                    waited_ms,
                    reason = "baseline_not_analyzed",
                    "drift deferred to background; returning primary result"
                );
                state.drift.background_total.fetch_add(1, Ordering::Relaxed);
                return Some(PendingDrift(PendingDriftKind::Compare {
                    source: PendingBaseline::Ready(Box::new(baseline)),
                    diff_input,
                    revision,
                    primary_bytes,
                    primary_name: primary_name.to_owned(),
                    purl: purl.to_owned(),
                    result: Box::new(clone_for_amendment(result)),
                    resources: Arc::clone(resources),
                    follow,
                    origin,
                }));
            };

            // Both baseline fetch and parallel cleave finished in time: merge inline.
            match compare_and_record(
                &baseline,
                &old,
                analyze_ms,
                true,
                "inline",
                &primary_bytes,
                primary_name,
                diff_input,
                revision,
                resources,
                state.config.slow_rule_ms,
                follow,
                request_cancel,
                phase,
                result,
            ) {
                Ok(needs_refresh) => {
                    state.drift.inline_total.fetch_add(1, Ordering::Relaxed);
                    if needs_refresh && state.uploader.is_some() {
                        Some(PendingDrift(PendingDriftKind::RefreshBaseline {
                            baseline: Box::new(baseline),
                            report: Box::new(old),
                            resources: Arc::clone(resources),
                            follow,
                            origin,
                        }))
                    } else {
                        None
                    }
                }
                Err(error) => {
                    tracing::info!(
                        purl,
                        sha256 = %result.sha256,
                        error = %format_args!("{error:#}"),
                        "drift comparison unavailable"
                    );
                    state
                        .drift
                        .unavailable_total
                        .fetch_add(1, Ordering::Relaxed);
                    None
                }
            }
        }
    }
}

/// Clone `result` for a background drift amendment without retaining its
/// `dependency_results` (those are uploaded once by the primary renewal).
fn clone_for_amendment(result: &ScanResult) -> ScanResult {
    let mut cloned = result.clone();
    cloned.dependency_results.clear();
    cloned
}

/// Spawn detached drift work onto `state.tasks` **after** the primary result
/// has been queued on `state.uploader` (preserving per-SHA FIFO ordering).
pub(super) fn spawn_background(state: &Arc<AppState>, pending: PendingDrift) {
    if *state.shutdown.borrow() || state.overload_mark().is_some() {
        state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
        tracing::info!("drift background task shed: server stopping or overloaded");
        return;
    }
    let Ok(permit) = Arc::clone(&state.drift.bg_gate).try_acquire_owned() else {
        state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
        tracing::info!("drift background queue full; shedding comparison");
        return;
    };
    let bg_state = Arc::clone(state);
    state.tasks.spawn(async move {
        let state = bg_state;
        let _permit = permit;
        let cancel = Arc::new(AtomicBool::new(false));
        let mut shutdown = state.shutdown.subscribe();
        let watcher_cancel = Arc::clone(&cancel);
        let watcher = tokio::spawn(async move {
            if shutdown.changed().await.is_ok() {
                watcher_cancel.store(true, Ordering::Release);
            }
        });
        match pending.0 {
            PendingDriftKind::Compare {
                source,
                diff_input,
                revision,
                primary_bytes,
                primary_name,
                purl,
                result,
                resources,
                follow,
                origin,
            } => {
                run_background_compare(
                    &state,
                    source,
                    diff_input,
                    revision,
                    primary_bytes,
                    primary_name,
                    purl,
                    *result,
                    resources,
                    follow,
                    origin,
                    &cancel,
                )
                .await;
            }
            PendingDriftKind::RefreshBaseline {
                baseline,
                report,
                resources,
                follow,
                origin,
            } => {
                if let Some(uploader) = &state.uploader {
                    let slow_rule_ms = state.config.slow_rule_ms;
                    let uploader = Arc::clone(uploader);
                    let cancel = Arc::clone(&cancel);
                    let _ = tokio::task::spawn_blocking(move || {
                        refresh_baseline(
                            &uploader,
                            &baseline,
                            *report,
                            &resources,
                            slow_rule_ms,
                            follow,
                            origin.as_ref(),
                            &cancel,
                        );
                    })
                    .await;
                }
            }
        }
        watcher.abort();
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_background_compare(
    state: &Arc<AppState>,
    source: PendingBaseline,
    diff_input: cleave::diff::DiffInput,
    revision: i64,
    primary_bytes: bytes::Bytes,
    primary_name: String,
    purl: String,
    mut result: ScanResult,
    resources: Arc<ModelResources>,
    follow: FetchPolicy,
    origin: Option<Origin>,
    cancel: &Arc<AtomicBool>,
) {
    let mut baseline = match source {
        PendingBaseline::Ready(baseline) => *baseline,
        PendingBaseline::InFlight(mut prep) => {
            // Propagate shutdown into the in-flight preparation task.
            let prep_cancel = Arc::clone(&prep.cancel);
            let mut shutdown = state.shutdown.subscribe();
            let result_prep = tokio::select! {
                res = &mut prep.handle => res,
                _ = shutdown.changed() => {
                    prep_cancel.store(true, Ordering::Release);
                    state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
                    return;
                }
            };
            match result_prep {
                Ok(Ok(Some(baseline))) => baseline,
                Ok(Ok(None)) => {
                    state
                        .drift
                        .unavailable_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Ok(Err(error)) => {
                    tracing::info!(
                        purl,
                        sha256 = %result.sha256,
                        error = %format_args!("{error:#}"),
                        "background drift preparation unavailable"
                    );
                    state
                        .drift
                        .unavailable_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(error) => {
                    tracing::warn!(purl, sha256 = %result.sha256, %error, "background drift preparation failed");
                    state
                        .drift
                        .unavailable_total
                        .fetch_add(1, Ordering::Relaxed);
                    return;
                }
            }
        }
    };
    if baseline.sha256 == result.sha256 || cancel.load(Ordering::Acquire) {
        return;
    }

    let (old, analyze_ms, parallel_cleave) = if let Some((old, ms)) = baseline.analyzed.take() {
        (old, ms, true)
    } else {
        // Yield while any foreground request is active so background baseline
        // cleaves never steal cores from interactive request latency.
        while state.active_tasks() > 0 {
            if cancel.load(Ordering::Acquire) {
                state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if state.check_memory().await.is_err() {
            state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
            tracing::info!(purl, sha256 = %result.sha256, "background drift shed: memory pressure");
            return;
        }
        let cleave_permit = tokio::select! {
            permit = Arc::clone(&state.drift.cleave_gate).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => return,
            },
            () = crate::drift::cancelled(cancel) => {
                state.drift.shed_total.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let path = baseline.file.to_path_buf();
        let name = baseline.name.clone();
        let expected_sha256 = baseline.sha256.clone();
        let resources_bg = Arc::clone(&resources);
        let cancel_bg = Arc::clone(cancel);
        let slow_rule_ms = state.config.slow_rule_ms;
        let started = Instant::now();
        let analyzed = tokio::task::spawn_blocking(move || {
            let _permit = cleave_permit;
            let analysis = Analysis {
                cancellation: Some(&cancel_bg),
                upload: true,
                background: true,
                follow,
                ..Analysis::new(&name, &resources_bg, slow_rule_ms)
            };
            analyze_file(&path, &analysis)
        })
        .await;
        let ms = scan::duration_ms(started.elapsed());
        match analyzed {
            Ok(Ok(old)) if old.target.sha256 == expected_sha256 => (old, ms, false),
            Ok(Ok(_)) => {
                tracing::warn!(sha256 = %expected_sha256, "background baseline analysis digest changed");
                state
                    .drift
                    .unavailable_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            Ok(Err(error)) => {
                tracing::info!(purl, sha256 = %result.sha256, error = %format_args!("{error:#}"), "background baseline analysis unavailable");
                state
                    .drift
                    .unavailable_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            Err(error) => {
                tracing::warn!(purl, sha256 = %result.sha256, %error, "background baseline analysis panicked");
                state
                    .drift
                    .unavailable_total
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    };

    let slow_rule_ms = state.config.slow_rule_ms;
    let uploader = state.uploader.clone();
    let cancel_cmp = Arc::clone(cancel);
    let outcome = tokio::task::spawn_blocking(move || {
        let needs_refresh = compare_and_record(
            &baseline,
            &old,
            analyze_ms,
            parallel_cleave,
            "background",
            &primary_bytes,
            &primary_name,
            diff_input,
            revision,
            &resources,
            slow_rule_ms,
            follow,
            Some(&cancel_cmp),
            None,
            &mut result,
        )?;
        if let Some(uploader) = &uploader {
            uploader.submit(result.sha256.clone(), Some(purl.clone()), &result);
            if needs_refresh {
                refresh_baseline(
                    uploader,
                    &baseline,
                    old,
                    &resources,
                    slow_rule_ms,
                    follow,
                    origin.as_ref(),
                    &cancel_cmp,
                );
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await;

    match outcome {
        Ok(Ok(())) => {
            state.drift.amended_total.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Err(error)) => {
            tracing::info!(error = %format_args!("{error:#}"), "background drift comparison unavailable");
            state
                .drift
                .unavailable_total
                .fetch_add(1, Ordering::Relaxed);
        }
        Err(error) => {
            tracing::warn!(%error, "background drift comparison task panicked");
            state
                .drift
                .unavailable_total
                .fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_and_record(
    baseline: &Baseline,
    old: &cleave::AnalysisReport,
    analyze_ms: u64,
    parallel_cleave: bool,
    mode: &'static str,
    primary_bytes: &bytes::Bytes,
    primary_name: &str,
    diff_input: cleave::diff::DiffInput,
    revision: i64,
    resources: &ModelResources,
    slow_rule_ms: u64,
    follow: FetchPolicy,
    cancel: Option<&Arc<AtomicBool>>,
    phase: Option<&scan::analysis::RequestPhase>,
    result: &mut ScanResult,
) -> Result<bool> {
    if let Some(c) = cancel {
        check_cancelled(c)?;
    }
    anyhow::ensure!(
        cleave::cache::traits_revision_fingerprint() == revision,
        "traits changed during the release comparison"
    );
    anyhow::ensure!(
        diff_input.sha256() == result.sha256,
        "current analysis digest changed"
    );
    let Some(doc) = result.upload.as_mut() else {
        return Ok(false);
    };
    let primary_file = write_tempfile(
        primary_name,
        primary_bytes.len() as u64,
        &mut &primary_bytes[..],
    )?;

    let compare_started = Instant::now();
    if let Some(p) = phase {
        p.set("drift:compare");
    }
    let analysis = Analysis {
        cancellation: cancel,
        upload: true,
        background: true,
        follow,
        ..Analysis::new(primary_name, resources, slow_rule_ms)
    };
    let options = analysis.options();
    let change = Change::from_reports(
        Side {
            name: &baseline.locator,
            path: baseline.file.as_ref(),
        },
        Side {
            name: &baseline.current_purl,
            path: primary_file.as_ref(),
        },
        &options,
        old,
        diff_input,
    )?;
    let compare_ms = scan::duration_ms(compare_started.elapsed());

    if let Some(c) = cancel {
        check_cancelled(c)?;
    }
    let opinion_started = Instant::now();
    if let Some(p) = phase {
        p.set("drift:opinion");
    }
    scan::drift::record_measured(&change, &baseline.sha256, result.size_bytes, analysis, doc)?;
    let opinion_ms = scan::duration_ms(opinion_started.elapsed());

    let total_ms = baseline
        .resolve_ms
        .saturating_add(baseline.fetch_ms)
        .saturating_add(analyze_ms)
        .saturating_add(compare_ms)
        .saturating_add(opinion_ms);
    tracing::info!(
        purl = %baseline.current_purl,
        sha256 = %result.sha256,
        baseline = %baseline.locator,
        baseline_sha256 = %baseline.sha256,
        baseline_bytes = baseline.size,
        mode,
        source = baseline.source,
        parallel_cleave,
        resolve_ms = baseline.resolve_ms,
        fetch_ms = baseline.fetch_ms,
        analyze_ms,
        compare_ms,
        opinion_ms,
        total_ms,
        "drift comparison complete"
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs();
    let needs_refresh = baseline
        .stamp
        .as_ref()
        .is_some_and(|stamp| stamp.needs_refresh(doc.ruleset(), now));
    Ok(needs_refresh)
}

#[allow(clippy::too_many_arguments)]
fn refresh_baseline(
    uploader: &Uploader,
    baseline: &Baseline,
    old: cleave::AnalysisReport,
    resources: &ModelResources,
    slow_rule_ms: u64,
    follow: FetchPolicy,
    origin: Option<&Origin>,
    cancel: &Arc<AtomicBool>,
) {
    if check_cancelled(cancel).is_err() {
        return;
    }
    let analysis = Analysis {
        cancellation: Some(cancel),
        upload: true,
        background: true,
        follow,
        cpu_lease: Some(Box::new(|| {})),
        ..Analysis::new(&baseline.name, resources, slow_rule_ms)
    };
    let refresh = match classify_analyzed_file(baseline.file.as_ref(), old, analysis) {
        Ok(refresh) if refresh.sha256 == baseline.sha256 => refresh,
        Ok(_) => {
            tracing::warn!(sha256 = %baseline.sha256, "baseline verdict digest changed");
            return;
        }
        Err(error) => {
            tracing::info!(sha256 = %baseline.sha256, %error, "baseline classification unavailable");
            return;
        }
    };
    let held = baseline.stamp.as_ref().is_some_and(|stamp| stamp.held);
    if !held {
        let collector = format!(
            "scan+{BASELINE_PREFIX}{}",
            scan::upload::default_worker_name()
        );
        let sidecar = scan::provenance::Upload {
            filename: &baseline.name,
            sha256: &baseline.sha256,
            size_bytes: baseline.size,
            at: &refresh.analyzed_at,
            collector: &collector,
            purl: Some(&baseline.locator),
            url: &baseline.url,
        }
        .sidecar(None, &[]);
        if let Ok(sidecar) = sidecar {
            let artifact = UploadArtifact {
                sha256: baseline.sha256.clone(),
                size: baseline.size,
                filename: baseline.name.clone(),
                bytes: scan::upload::ArtifactBytes::File(baseline.file.to_path_buf()),
                sidecar,
                backfill: true,
                origin: origin.cloned(),
            };
            if let Err(error) = uploader.submit_artifacts_durable(vec![artifact], origin) {
                tracing::debug!(sha256 = %baseline.sha256, %error, "could not stage baseline artifact for hopper");
            }
        }
    }
    uploader.submit(
        refresh.sha256.clone(),
        Some(baseline.locator.clone()),
        &refresh,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_filename_only_for_unqualified_pypi_purls() {
        assert!(needs_filename("pkg:pypi/django-cfg@2.4.301"));
        assert!(!needs_filename(
            "pkg:pypi/django-cfg@2.4.301?file_name=django_cfg-2.4.301-py3-none-any.whl"
        ));
        assert!(!needs_filename("pkg:cargo/koris-client@0.1.0"));
        assert!(!needs_filename("pkg:npm/framotion@0.12.0"));
        assert!(!needs_filename(
            "pkg:golang/github.com/reoring/go4t@v0.14.0"
        ));
    }

    #[test]
    fn server_drift_counters_start_at_zero() {
        let drift = ServerDrift::new(12);
        assert_eq!(
            drift.snapshot(),
            [
                ("inline", 0),
                ("background", 0),
                ("amended", 0),
                ("shed", 0),
                ("unavailable", 0),
            ]
        );
    }
}
