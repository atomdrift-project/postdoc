//! Record a package's drift alongside the worker's ordinary result.

use std::io::{self, Read as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use fletch::RefLocator;
use fletch::fetch::{ArtifactCandidate, ArtifactMatrix, ResolveError};
use fletch::purl::Purl;
use scan::analysis::{Analysis, ModelResources, analyze_file, classify_analyzed_file};
use scan::drift::{Change, Side};
use scan::engine::{DepResult, ScanResult};
use scan::fetch::FetchPolicy;

use super::{
    CpuHold, Hopper, Input, Post, SpoolFile, SpoolReservation, SpoolState, Verdict, WorkerShared,
    read_capped,
};

const BASELINE_MAX_AGE: u64 = 48 * 60 * 60;

// Hold the primary job's CPU lease across a short grace window if baseline
// preparation is about to finish, avoiding a permit release and re-acquire.
// Longer waits (slow upstream downloads or an in-flight parallel baseline
// analysis) release the hold so other jobs can use the CPU lane.
const HOLD_WAIT: Duration = Duration::from_millis(250);

// Bounded retries for transient upstream registry or download failures.
const REGISTRY_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(300), Duration::from_millis(900)];

// Scan prefixes the worker name with "scan+" in the upload sidecar.
// Preserve that convention so Hopper also recognizes a fetched dependency.
const BASELINE_PREFIX: &str = "drift-baseline+";

fn comparison_target(provenance: &[u8], sha256: &str, forced_rescan: bool) -> Option<Purl> {
    #[derive(serde::Deserialize)]
    struct Sidecar {
        fetch: Fetch,
    }
    #[derive(serde::Deserialize)]
    struct Fetch {
        collector: String,
    }

    let purl = scan::provenance::artifact_purl(provenance, sha256)?;
    if purl.version().is_none() || purl.qualifier("download_url").is_some() {
        return None;
    }
    // A user-requested rescan makes these bytes the target in their own right.
    if forced_rescan {
        return Some(purl);
    }
    // A first scan triggered by our own discovery is the end of the pair.
    // Ordinary fetched packages can still be comparison targets.
    let baseline = serde_json::from_slice::<Sidecar>(provenance).is_ok_and(|s| {
        s.fetch
            .collector
            .strip_prefix("scan+")
            .is_some_and(|name| name.starts_with(BASELINE_PREFIX))
    });
    (!baseline).then_some(purl)
}

#[derive(Default, serde::Deserialize)]
struct BaselineArtifact {
    sha256: String,
    #[serde(default)]
    purl: String,
    #[serde(default)]
    file_name: String,
    size: u64,
    traits_version: Option<String>,
    analyzed_at: Option<String>,
    held: bool,
    has_result: bool,
}

impl BaselineArtifact {
    fn needs_refresh(&self, ruleset: &str, now: u64) -> bool {
        !self.reusable(ruleset, now)
    }

    fn reusable(&self, ruleset: &str, now: u64) -> bool {
        self.has_result
            && (self.traits_version.as_deref() == Some(ruleset)
                || self
                    .analyzed_at
                    .as_deref()
                    .and_then(scan::corpus_precheck::parse_rfc3339_epoch)
                    .is_some_and(|at| {
                        now.checked_sub(at)
                            .is_some_and(|age| age <= BASELINE_MAX_AGE)
                    }))
    }
}

struct Baseline {
    artifact: Staged,
    name: String,
    locator: String,
    sha256: String,
    url: String,
    stamp: Option<BaselineArtifact>,
    current_purl: String,
    /// Populated when spare worker capacity allowed analyzing the baseline
    /// simultaneously with the primary scan.
    analyzed: Option<(cleave::AnalysisReport, std::time::Instant)>,
}

pub(super) struct Preparation(tokio::task::JoinHandle<Result<Option<Baseline>>>);

impl Drop for Preparation {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Fetch and check the predecessor while the ordinary scan runs, and analyze
/// it simultaneously when the worker has spare CPU and memory capacity.
#[allow(clippy::too_many_arguments)]
pub(super) fn start(
    shared: &Arc<WorkerShared>,
    resources: Arc<ModelResources>,
    provenance: Option<&[u8]>,
    sha256: &str,
    label: &str,
    forced_rescan: bool,
    follow: FetchPolicy,
    revision: i64,
    cancel: &Arc<AtomicBool>,
) -> Option<Preparation> {
    let purl = comparison_target(provenance?, sha256, forced_rescan)?;
    // A forced rescan may read its predecessor, but never schedules or
    // refreshes it. Only the requested target can get a new comparison.
    let refresh = !forced_rescan;
    let shared = Arc::clone(shared);
    let cancel = Arc::clone(cancel);
    let label = label.to_owned();
    let sha256 = sha256.to_owned();
    Some(Preparation(tokio::spawn(async move {
        let current_purl = purl.to_string();
        let fetch_permit = acquire_fetch_permit(&shared.drift_fetch, &cancel).await?;
        let resolved = match predecessor_with_retry(&purl, &label, &cancel).await {
            Ok(resolved) => resolved,
            Err(upstream_err) => {
                // Upstream registry timed out, is unreachable, or no longer
                // lists the package (e.g. a taken-down malicious package): ask
                // Hopper for the latest prior release it already holds over
                // the LAN.
                let fallback_name = purl
                    .qualifier("file_name")
                    .or_else(|| (purl.typ() == "pypi").then_some(label.as_str()));
                if let Ok(Some(found)) = shared
                    .hopper
                    .drift_predecessor(&current_purl, fallback_name)
                    .await
                    && found.held
                    && !found.sha256.is_empty()
                    && found.sha256 != sha256
                {
                    check_cancelled(&cancel)?;
                    let name = if !found.file_name.is_empty() {
                        found.file_name.clone()
                    } else {
                        label.clone()
                    };
                    let locator = if !found.purl.is_empty() {
                        found.purl.clone()
                    } else {
                        current_purl.clone()
                    };
                    if let Ok(artifact) = from_hopper(&shared, &found, &name).await {
                        drop(fetch_permit);
                        tracing::debug!(
                            purl = %current_purl,
                            baseline_sha256 = %found.sha256,
                            "resolved drift predecessor from Hopper after upstream failure"
                        );
                        let mut baseline = Baseline {
                            artifact,
                            name,
                            locator,
                            sha256: found.sha256.clone(),
                            url: String::new(),
                            stamp: refresh.then_some(found),
                            current_purl,
                            analyzed: None,
                        };
                        baseline.analyzed = maybe_analyze_parallel(
                            &shared, &resources, &baseline, follow, revision, &cancel,
                        )
                        .await;
                        return Ok(Some(baseline));
                    }
                }
                if is_no_release(&upstream_err) {
                    return Ok(None);
                }
                return Err(upstream_err);
            }
        };
        let Some(Previous {
            locator,
            candidate,
            fallback_file_name,
            hopper_only,
        }) = resolved
        else {
            return Ok(None);
        };
        check_cancelled(&cancel)?;
        let mut stamp = None;
        if let Some(candidate) = &candidate {
            let checksum = candidate.checksums.get("sha256").map(String::as_str);
            let checksum = checksum.filter(|text| super::sha256_from_hex(text).is_some());
            if checksum == Some(sha256.as_str()) {
                return Ok(None);
            }
            let result = match checksum {
                Some(sha256) => shared.hopper.drift_artifact_by_digest(sha256).await,
                None => {
                    shared
                        .hopper
                        .drift_artifact(&[("purl", &locator), ("file_name", &candidate.file_name)])
                        .await
                }
            };
            match result {
                Ok(found) => stamp = Some(found),
                Err(error) => tracing::debug!(%locator, %error, "baseline stamp unavailable"),
            }
        } else {
            // Even when upstream release metadata timed out or failed, Hopper
            // may already hold this predecessor release by PURL (and expected
            // filename for multi-artifact ecosystems like PyPI).
            let mut query = vec![("purl", locator.as_str())];
            if let Some(name) = fallback_file_name.as_deref() {
                query.push(("file_name", name));
            }
            match shared.hopper.drift_artifact(&query).await {
                Ok(found) => stamp = Some(found),
                Err(error) => tracing::debug!(%locator, %error, "baseline stamp unavailable"),
            }
        }
        if let Some(found) = stamp.as_ref()
            && found.held
            && !found.sha256.is_empty()
            && found.sha256 != sha256
        {
            check_cancelled(&cancel)?;
            let name = candidate
                .as_ref()
                .map(|c| c.file_name.as_str())
                .filter(|name| !name.is_empty())
                .or_else(|| (!found.file_name.is_empty()).then_some(found.file_name.as_str()))
                .or(fallback_file_name.as_deref())
                .unwrap_or(&label)
                .to_owned();
            match from_hopper(&shared, found, &name).await {
                Ok(artifact) => {
                    drop(fetch_permit);
                    let mut baseline = Baseline {
                        artifact,
                        name,
                        locator,
                        sha256: found.sha256.clone(),
                        url: candidate.map(|c| c.url).unwrap_or_default(),
                        stamp: if refresh { stamp } else { None },
                        current_purl,
                        analyzed: None,
                    };
                    baseline.analyzed = maybe_analyze_parallel(
                        &shared, &resources, &baseline, follow, revision, &cancel,
                    )
                    .await;
                    return Ok(Some(baseline));
                }
                Err(error) => {
                    tracing::debug!(%locator, %error, "baseline unavailable from Hopper")
                }
            }
        }

        if hopper_only {
            anyhow::bail!(
                "upstream release metadata unavailable and predecessor not held in Hopper"
            );
        }

        // Fletch verifies the artifact and reuses a cached blob when it has one.
        check_cancelled(&cancel)?;
        let mut baseline =
            fetch_baseline_with_retry(&shared.spool, locator, current_purl, &cancel).await?;
        drop(fetch_permit);
        check_cancelled(&cancel)?;
        if baseline.sha256 == sha256 {
            return Ok(None);
        }
        if refresh {
            baseline.stamp = stamp.filter(|found| found.sha256 == baseline.sha256);
            if baseline.stamp.is_none() {
                match shared
                    .hopper
                    .drift_artifact_by_digest(&baseline.sha256)
                    .await
                {
                    Ok(found) => baseline.stamp = Some(found),
                    // An unavailable stamp still permits the local comparison.
                    // It should not turn a Hopper outage into redundant uploads.
                    Err(error) => {
                        tracing::debug!(sha256 = %baseline.sha256, %error, "baseline stamp unavailable")
                    }
                }
            }
        }
        baseline.analyzed =
            maybe_analyze_parallel(&shared, &resources, &baseline, follow, revision, &cancel).await;
        Ok(Some(baseline))
    })))
}

async fn acquire_fetch_permit(
    gate: &Arc<tokio::sync::Semaphore>,
    cancel: &Arc<AtomicBool>,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    tokio::select! {
        permit = Arc::clone(gate).acquire_owned() => permit.context("drift fetch gate closed"),
        () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
    }
}

async fn maybe_analyze_parallel(
    shared: &Arc<WorkerShared>,
    resources: &Arc<ModelResources>,
    baseline: &Baseline,
    follow: FetchPolicy,
    revision: i64,
    cancel: &Arc<AtomicBool>,
) -> Option<(cleave::AnalysisReport, std::time::Instant)> {
    if check_cancelled(cancel).is_err() || cleave::cache::traits_revision_fingerprint() != revision
    {
        return None;
    }
    let baseline_size = baseline.artifact.reservation.size;
    let permit = shared.cleave_gate.try_admit(baseline_size)?;
    let on_disk_bytes = i64::try_from(baseline_size).unwrap_or(i64::MAX);
    let admission = shared.admission.try_admit(
        Arc::from(baseline.sha256.as_str()),
        Arc::from(baseline.name.as_str()),
        Arc::from(""),
        on_disk_bytes,
        None,
    )?;
    let path = baseline.artifact.file.to_path_buf();
    let name = baseline.name.clone();
    let expected_sha256 = baseline.sha256.clone();
    let resources = Arc::clone(resources);
    let cancel = Arc::clone(cancel);
    let slow_rule_ms = shared.slow_rule_ms;
    let started = std::time::Instant::now();
    let report = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _admission = admission;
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
    match report {
        Ok(Ok(old)) if old.target.sha256 == expected_sha256 => {
            tracing::debug!(sha256 = %expected_sha256, "analyzed drift baseline simultaneously");
            Some((old, started))
        }
        Ok(Ok(_)) => {
            tracing::warn!(sha256 = %expected_sha256, "parallel baseline analysis digest changed");
            None
        }
        Ok(Err(error)) => {
            tracing::debug!(sha256 = %expected_sha256, %error, "parallel baseline analysis unavailable; falling back to serial");
            None
        }
        Err(error) => {
            tracing::warn!(sha256 = %expected_sha256, %error, "parallel baseline task join failed; falling back to serial");
            None
        }
    }
}

async fn fetch_baseline_with_retry(
    spool: &Arc<SpoolState>,
    locator: String,
    current_purl: String,
    cancel: &Arc<AtomicBool>,
) -> Result<Baseline> {
    let mut attempt = 0;
    loop {
        check_cancelled(cancel)?;
        let spool = Arc::clone(spool);
        let fetch_cancel = Arc::clone(cancel);
        let locator_attempt = locator.clone();
        let current_attempt = current_purl.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let target = RefLocator::Purl(locator_attempt.clone());
            scan::fetch::fetch_with(target, |name, record, body| {
                check_cancelled(&fetch_cancel).map_err(io::Error::other)?;
                let size = record
                    .size
                    .ok_or_else(|| io::Error::other("baseline size is unavailable"))?;
                let sha256 = record
                    .content_sha256
                    .clone()
                    .ok_or_else(|| io::Error::other("baseline digest is unavailable"))?;
                let artifact = Staged::write(&spool, name, size, body)?;
                Ok(Baseline {
                    artifact,
                    name: name.to_owned(),
                    locator: locator_attempt,
                    sha256,
                    url: record.source_url().unwrap_or_default().to_owned(),
                    stamp: None,
                    current_purl: current_attempt,
                    analyzed: None,
                })
            })
        })
        .await?;
        match fetched {
            Ok(baseline) => return Ok(baseline),
            Err(error)
                if is_transient_registry_error(&error) && attempt < REGISTRY_RETRY_DELAYS.len() =>
            {
                let delay = retry_delay(attempt, &locator);
                attempt += 1;
                tracing::debug!(%locator, attempt, %error, "transient baseline fetch failure; retrying");
                sleep_unless_cancelled(delay, cancel).await?;
            }
            Err(error) => return Err(error),
        }
    }
}

async fn from_hopper(
    shared: &WorkerShared,
    stamp: &BaselineArtifact,
    name: &str,
) -> Result<Staged> {
    let reservation = SpoolReservation::new(&shared.spool, stamp.size)?;
    let staged = shared
        .hopper
        .download_to_spool_named(reservation, &stamp.sha256, name, Some(name))
        .await?;
    match staged.file {
        SpoolFile::Named {
            path,
            _reservation: reservation,
        } => Ok(Staged {
            file: path,
            reservation,
        }),
        #[cfg(target_os = "linux")]
        SpoolFile::Mapped(_) => anyhow::bail!("baseline download needs a named file"),
    }
}

pub(super) fn observe(
    shared: &Arc<WorkerShared>,
    preparation: Preparation,
    analysis: Analysis<'_>,
    input: Input<'_>,
    current: (cleave::diff::DiffInput, i64),
    hold: Option<CpuHold>,
    result: &mut ScanResult,
) -> Option<Refresh> {
    match compare(shared, preparation, analysis, input, current, hold, result) {
        Ok(refresh) => refresh,
        Err(error) => {
            tracing::info!(sha256 = %result.sha256, error = %format_args!("{error:#}"), "drift comparison unavailable");
            None
        }
    }
}

fn compare(
    shared: &Arc<WorkerShared>,
    mut preparation: Preparation,
    mut analysis: Analysis<'_>,
    input: Input<'_>,
    current: (cleave::diff::DiffInput, i64),
    mut hold: Option<CpuHold>,
    result: &mut ScanResult,
) -> Result<Option<Refresh>> {
    let (report, revision) = current;
    let check_revision = || -> Result<()> {
        anyhow::ensure!(
            cleave::cache::traits_revision_fingerprint() == revision,
            "traits changed during the release comparison"
        );
        Ok(())
    };
    let (Some(doc), Some(cancel)) = (result.upload.as_mut(), analysis.cancellation) else {
        return Ok(None);
    };
    let phase = analysis.phase.take();
    let mark = |stage| {
        if let Some(phase) = phase {
            phase.set(stage);
        }
    };
    let runtime = tokio::runtime::Handle::current();
    check_cancelled(cancel)?;
    mark("drift:baseline");
    let baseline = runtime.block_on(async {
        if hold.is_some() {
            tokio::select! {
                biased;
                ready = &mut preparation.0 => return ready?,
                () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
                () = tokio::time::sleep(HOLD_WAIT) => {}
            }
            // Baseline prep is still waiting on network I/O or finishing its
            // own parallel cleave; release our CPU hold while we wait.
            drop(hold.take());
        }
        tokio::select! {
            ready = &mut preparation.0 => ready?,
            () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
        }
    })?;
    let Some(baseline) = baseline else {
        return Ok(None);
    };
    if baseline.sha256 == result.sha256 {
        return Ok(None);
    }
    anyhow::ensure!(
        report.sha256() == result.sha256,
        "current analysis digest changed"
    );

    let old_path = baseline.artifact.file.as_ref();
    let baseline_size = baseline.artifact.reservation.size;
    let size = result.size_bytes.saturating_add(baseline_size);
    let on_disk_bytes = i64::try_from(size).unwrap_or(i64::MAX);
    let baseline_analysis = || Analysis {
        cancellation: Some(cancel),
        upload: true,
        background: true,
        follow: analysis.follow,
        ..Analysis::new(&baseline.name, analysis.resources, analysis.slow_rule_ms)
    };
    let (old, started) = if let Some(pre) = baseline.analyzed {
        pre
    } else {
        // When we kept the primary job's CPU hold, analyze the baseline
        // serially under it with zero re-admission delay. If the hold was
        // released during a slow baseline download, re-enter via the priority
        // drift lane so we do not queue behind hundreds of newly claimed jobs.
        if hold.is_none() {
            mark("drift:admission");
            hold = Some(runtime.block_on(async {
                tokio::select! {
                    admitted = async {
                        let permit = shared.cleave_gate.admit_drift(baseline_size).await?;
                        let admission = shared.admission.admit(
                            Arc::from(result.sha256.as_str()),
                            Arc::from(analysis.label),
                            Arc::from(result.file_type.as_str()),
                            on_disk_bytes,
                            None,
                        ).await;
                        Ok::<_, anyhow::Error>(CpuHold {
                            _permit: permit,
                            _admission: admission,
                        })
                    } => admitted,
                    () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
                }
            })?);
        }
        let started = std::time::Instant::now();
        check_revision()?;
        mark("drift:analyze-baseline");
        let old = analyze_file(old_path, &baseline_analysis())?;
        anyhow::ensure!(
            old.target.sha256 == baseline.sha256,
            "baseline analysis digest changed"
        );
        (old, started)
    };
    let new = match input {
        Input::Path(_) => None,
        Input::Bytes { bytes, name } => Some(Staged::write(
            &shared.spool,
            name,
            bytes.len() as u64,
            &mut &*bytes,
        )?),
    };
    let new_path = match input {
        Input::Path(path) => path,
        Input::Bytes { .. } => new
            .as_ref()
            .context("new artifact was not staged")?
            .file
            .as_ref(),
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let needs_refresh = baseline
        .stamp
        .as_ref()
        .is_some_and(|stamp| stamp.needs_refresh(doc.ruleset(), now));

    // Both reports already exist. Build the comparison before giving the old
    // report to the ordinary classifier on the refresh path.
    mark("drift:compare");
    let options = analysis.options();
    let change = Change::from_reports(
        Side {
            name: &baseline.locator,
            path: old_path,
        },
        Side {
            name: &baseline.current_purl,
            path: new_path,
        },
        &options,
        &old,
        report,
    )?;
    check_revision()?;
    let refresh = if needs_refresh && check_cancelled(cancel).is_ok() {
        mark("drift:classify-baseline");
        match classify_analyzed_file(
            old_path,
            old,
            Analysis {
                // Defer a standalone LLM pass as for any worker-owned
                // classification; Hopper's describe queue handles admitted
                // samples via scans.llm_admission. The pair holds its permit
                // until drift is ready to release it.
                cpu_lease: Some(Box::new(|| {})),
                ..baseline_analysis()
            },
        ) {
            Ok(refresh) if refresh.sha256 == baseline.sha256 => Some(refresh),
            Ok(_) => {
                tracing::warn!(sha256 = %baseline.sha256, "baseline verdict digest changed");
                None
            }
            Err(error) => {
                tracing::info!(sha256 = %baseline.sha256, %error, "baseline classification unavailable");
                None
            }
        }
    } else {
        drop(old);
        None
    };
    check_revision()?;
    mark("drift:opinion");
    if check_cancelled(cancel).is_ok() {
        let measured = scan::drift::record_measured(
            &change,
            &baseline.sha256,
            result.size_bytes,
            Analysis {
                cpu_lease: Some(Box::new(move || {
                    drop(hold);
                })),
                ..analysis
            },
            doc,
        );
        if let Err(error) = measured {
            tracing::info!(sha256 = %result.sha256, %error, "drift opinion unavailable");
        }
    }
    if !needs_refresh {
        return Ok(None);
    }
    let held = baseline.stamp.is_some_and(|stamp| stamp.held);
    if held {
        return Ok(refresh.map(|result| {
            Refresh::Renew(Box::new(Verdict {
                result,
                deps: Vec::new(),
                elapsed: started.elapsed(),
            }))
        }));
    }
    check_cancelled(cancel)?;

    // Upload the baseline bytes alongside the classified result we already
    // computed, so Hopper immediately holds both the artifact and its cleave
    // report (and queues standalone LLM via scans.llm_admission when needed).
    // If classification failed, still upload the bytes so Hopper ingests them.
    let stamp = refresh.as_ref().unwrap_or(result);
    let version = stamp.version.clone();
    let analyzed_at = stamp.analyzed_at.clone();
    let mut dep = DepResult {
        sha256: baseline.sha256,
        locator: baseline.locator,
        url: baseline.url,
        size: baseline.artifact.reservation.size,
        provenance: None,
        verdict: None,
        members: Default::default(),
        upload: None,
    };
    if let Some(renewal) = refresh {
        dep.verdict = renewal.upload.as_ref().and_then(|doc| doc.verdict());
        dep.members = renewal.embedded_files;
        dep.upload = renewal.upload;
    }
    Ok(Some(Refresh::Upload {
        version,
        analyzed_at,
        dep: Box::new(dep),
    }))
}

pub(super) enum Refresh {
    Upload {
        version: String,
        analyzed_at: String,
        dep: Box<DepResult>,
    },
    Renew(Box<Verdict>),
}

impl Refresh {
    pub(super) async fn publish(self, hopper: &Hopper) {
        match self {
            Self::Upload {
                version,
                analyzed_at,
                dep,
            } => {
                let worker = format!("{BASELINE_PREFIX}{}", hopper.worker);
                hopper
                    .sync_dependencies(worker, version, analyzed_at, vec![*dep])
                    .await;
            }
            Self::Renew(verdict) => {
                let sha256 = verdict.result.sha256.clone();
                hopper.post_result(&sha256, Post::Verdict(*verdict)).await;
            }
        }
    }
}

impl Hopper {
    async fn drift_predecessor(
        &self,
        purl: &str,
        file_name: Option<&str>,
    ) -> Result<Option<BaselineArtifact>> {
        let mut query = vec![("purl", purl), ("predecessor", "1")];
        if let Some(name) = file_name.filter(|name| !name.is_empty()) {
            query.push(("file_name", name));
        }
        let response = self
            .get(self.url(["v1", "lookup"]))
            .query(&query)
            .timeout(Duration::from_secs(3))
            .send()
            .await?;
        if matches!(
            response.status(),
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::BAD_REQUEST
        ) {
            return Ok(None);
        }
        let body = read_capped(response.error_for_status()?, 4096).await?;
        let artifact: BaselineArtifact = serde_json::from_slice(&body)?;
        if super::sha256_from_hex(&artifact.sha256).is_none() {
            return Ok(None);
        }
        Ok(Some(artifact))
    }

    async fn drift_artifact_by_digest(&self, sha: &str) -> Result<BaselineArtifact> {
        anyhow::ensure!(
            super::sha256_from_hex(sha).is_some(),
            "invalid baseline digest"
        );
        let mut stamp = self.drift_artifact(&[("sha256", sha)]).await?;
        if stamp.sha256.is_empty() {
            stamp.sha256 = sha.to_owned();
        }
        anyhow::ensure!(stamp.sha256 == sha, "baseline stamp digest changed");
        Ok(stamp)
    }

    async fn drift_artifact(&self, query: &[(&str, &str)]) -> Result<BaselineArtifact> {
        let response = self
            .get(self.url(["v1", "lookup"]))
            .query(query)
            .query(&[("artifact", "1")])
            .timeout(Duration::from_secs(3))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            let body = read_capped(response, 4096).await?;
            let error: serde_json::Value = serde_json::from_slice(&body)?;
            anyhow::ensure!(
                error["error"]["code"] == "unknown_artifact",
                "scan stamp endpoint unavailable"
            );
            return Ok(BaselineArtifact::default());
        }
        let body = read_capped(response.error_for_status()?, 4096).await?;
        Ok(serde_json::from_slice(&body)?)
    }
}

struct Previous {
    locator: String,
    candidate: Option<ArtifactCandidate>,
    fallback_file_name: Option<String>,
    /// True when upstream release metadata failed for a multi-artifact release:
    /// we can still use Hopper's exact `(purl, file_name)` copy, but must not
    /// fall back to fetching an arbitrary preferred asset upstream.
    hopper_only: bool,
}

async fn predecessor_with_retry(
    purl: &Purl,
    label: &str,
    cancel: &Arc<AtomicBool>,
) -> Result<Option<Previous>> {
    let mut attempt = 0;
    let key = purl.to_string();
    loop {
        check_cancelled(cancel)?;
        let purl_attempt = purl.clone();
        let label_attempt = label.to_owned();
        let resolved =
            tokio::task::spawn_blocking(move || predecessor(&purl_attempt, &label_attempt)).await?;
        match resolved {
            Ok(previous) => return Ok(previous),
            Err(error)
                if is_transient_registry_error(&error) && attempt < REGISTRY_RETRY_DELAYS.len() =>
            {
                let delay = retry_delay(attempt, &key);
                attempt += 1;
                tracing::debug!(purl = %key, attempt, %error, "transient predecessor lookup failure; retrying");
                sleep_unless_cancelled(delay, cancel).await?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn is_no_release(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ResolveError>(),
        Some(ResolveError::Unresolved(
            fletch::fetch::Unresolved::NoRelease
        ))
    )
}

fn is_unsupported_registry(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ResolveError>(),
        Some(ResolveError::Unresolved(
            fletch::fetch::Unresolved::Unsupported
        ))
    )
}

/// Whether an upstream registry/fetch error looks transient (timeout, reset,
/// 5xx, rate limit) and is worth a short retry.
fn is_transient_registry_error(error: &anyhow::Error) -> bool {
    if is_unsupported_registry(error) || is_no_release(error) {
        return false;
    }
    let text = format!("{error:#}").to_ascii_lowercase();
    [
        "timed out",
        "timeout",
        "connection reset",
        "broken pipe",
        "unexpected eof",
        "temporarily unavailable",
        "429",
        "502",
        "503",
        "504",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn retry_delay(attempt: usize, key: &str) -> Duration {
    let base = REGISTRY_RETRY_DELAYS
        .get(attempt)
        .copied()
        .unwrap_or(Duration::from_secs(1));
    // Deterministic small jitter (0..128ms) spread across concurrent packages.
    let jitter_ms = key.bytes().fold(0_u64, |acc, b| {
        acc.wrapping_mul(31).wrapping_add(u64::from(b))
    }) & 0x7f;
    base + Duration::from_millis(jitter_ms)
}

async fn sleep_unless_cancelled(delay: Duration, cancel: &AtomicBool) -> Result<()> {
    tokio::select! {
        () = tokio::time::sleep(delay) => check_cancelled(cancel),
        () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
    }
}

/// Select the prior version through fletch, carrying selectors which identify
/// the artifact independently of its version. An explicit archive filename,
/// including a PyPI wheel's tags, must match a counterpart in that release.
fn predecessor(purl: &Purl, name: &str) -> Result<Option<Previous>> {
    let Some(version) = purl.version() else {
        return Ok(None);
    };
    let previous = match scan::fetch::previous_version(&purl.to_string()) {
        Ok(previous) => previous,
        Err(error) if is_unsupported_registry(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    let Some(previous) = previous else {
        return Ok(None);
    };
    let previous = Purl::parse(&previous)?;
    let selectors = ["arch", "platform", "classifier", "type"]
        .into_iter()
        .filter_map(|key| Some((key.to_owned(), purl.qualifier(key)?.to_owned())))
        .collect();
    let previous = previous.artifact(&selectors)?;
    let filename = purl
        .qualifier("file_name")
        .or_else(|| (purl.typ() == "pypi").then_some(name));
    let Some(filename) = filename else {
        let locator = previous.to_string();
        let candidate = scan::fetch::release_artifacts(&locator)
            .ok()
            .and_then(|matrix| {
                matrix
                    .candidates
                    .into_iter()
                    .find(|candidate| candidate.preferred)
            });
        return Ok(Some(Previous {
            locator,
            candidate,
            fallback_file_name: None,
            hopper_only: false,
        }));
    };
    let Some(shape) = filename.rsplit_once(version) else {
        return Ok(None);
    };
    let old_version = previous.version().context("predecessor has no version")?;
    let expected_name = expected_predecessor_filename(shape, old_version);
    match scan::fetch::release_artifacts(&previous.to_string()) {
        Ok(artifacts) => Ok(
            counterpart(artifacts, old_version, shape, &selectors).and_then(|candidate| {
                Some(Previous {
                    locator: candidate.artifact_purl.clone()?,
                    candidate: Some(candidate),
                    fallback_file_name: Some(expected_name.clone()),
                    hopper_only: false,
                })
            }),
        ),
        Err(error) if is_transient_registry_error(&error) => {
            // Fall back to Hopper's copy of the predecessor by PURL + expected
            // filename if upstream release metadata is temporarily unreachable.
            tracing::debug!(
                purl = %previous,
                file_name = %expected_name,
                %error,
                "upstream release artifacts unavailable; falling back to Hopper lookup"
            );
            Ok(Some(Previous {
                locator: previous.to_string(),
                candidate: None,
                fallback_file_name: Some(expected_name),
                hopper_only: true,
            }))
        }
        Err(error) => Err(error),
    }
}

fn expected_predecessor_filename(shape: (&str, &str), old_version: &str) -> String {
    format!("{}{old_version}{}", shape.0, shape.1)
}

fn counterpart(
    artifacts: ArtifactMatrix,
    version: &str,
    shape: (&str, &str),
    selectors: &std::collections::BTreeMap<String, String>,
) -> Option<ArtifactCandidate> {
    artifacts.candidates.into_iter().find(|candidate| {
        if candidate.yanked
            || candidate.checksum_mismatch
            || candidate.file_name.rsplit_once(version) != Some(shape)
            || selectors
                .iter()
                .any(|(key, value)| candidate.qualifiers.get(key) != Some(value))
        {
            return false;
        }
        candidate.artifact_purl.is_some()
    })
}

struct Staged {
    file: tempfile::TempPath,
    reservation: SpoolReservation,
}

impl Staged {
    fn write(
        spool: &Arc<SpoolState>,
        name: &str,
        size: u64,
        body: &mut dyn io::Read,
    ) -> io::Result<Self> {
        let reservation = SpoolReservation::new(spool, size).map_err(io::Error::other)?;
        let name = Path::new(name)
            .file_name()
            .context("artifact has no filename")
            .map_err(io::Error::other)?;
        let mut file = tempfile::Builder::new()
            .prefix("drift-")
            .suffix(name)
            .tempfile_in(&spool.dir)?;
        let written = io::copy(&mut body.take(size.saturating_add(1)), file.as_file_mut())?;
        if written != size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "drift input size changed",
            ));
        }
        Ok(Self {
            file: file.into_temp_path(),
            reservation,
        })
    }
}

fn check_cancelled(cancel: &AtomicBool) -> Result<()> {
    anyhow::ensure!(
        !cancel.load(Ordering::Acquire),
        "drift comparison cancelled"
    );
    Ok(())
}

async fn cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_discovered_predecessor_only_becomes_a_target_on_explicit_rescan() -> Result<()> {
        let target = |collector: &str, forced_rescan: bool| -> Result<Option<Purl>> {
            let upload = scan::provenance::Upload {
                filename: "example.1.2.3.nupkg",
                sha256: "abc",
                size_bytes: 100,
                at: "2026-12-01T00:00:00Z",
                collector,
                purl: Some("pkg:nuget/Example@1.2.3"),
                url: "https://example.org/example.1.2.3.nupkg",
            };
            Ok(comparison_target(
                &upload.sidecar(None, &[])?,
                upload.sha256,
                forced_rescan,
            ))
        };
        let baseline = format!("scan+{BASELINE_PREFIX}worker");
        assert!(target("forager", false)?.is_some());
        assert!(target("scan+ordinary-worker", false)?.is_some());
        assert!(target(&baseline, false)?.is_none());
        assert!(target(&baseline, true)?.is_some());
        Ok(())
    }

    #[test]
    fn unanalyzed_or_stale_baselines_are_refreshed_while_fresh_ones_are_skipped() {
        let mut stamp = BaselineArtifact::default();
        assert!(stamp.needs_refresh("current", 0));
        stamp.held = true;
        assert!(stamp.needs_refresh("current", 0));
        stamp.has_result = true;
        assert!(stamp.needs_refresh("current", 0));
        stamp.traits_version = Some("current".into());
        assert!(!stamp.needs_refresh("current", 0));
    }

    #[test]
    fn baseline_reuse_accepts_same_rules_or_a_recent_confirmation() {
        let mut stamp = BaselineArtifact {
            traits_version: Some("baseline".into()),
            analyzed_at: Some("2026-12-01T00:00:00Z".into()),
            has_result: true,
            ..BaselineArtifact::default()
        };
        let now =
            scan::corpus_precheck::parse_rfc3339_epoch("2026-12-03T00:00:00Z").expect("test time");
        assert!(stamp.reusable("current", now));
        assert!(!stamp.reusable("current", now + 1));
        assert!(stamp.reusable("baseline", now + 1));
        stamp.analyzed_at = None;
        assert!(!stamp.reusable("current", now));
        assert!(!BaselineArtifact::default().reusable("current", now));
    }

    #[test]
    fn predecessor_artifact_keeps_the_wheel_variant() -> Result<()> {
        let artifacts = serde_json::from_value(serde_json::json!({
            "locator": "pkg:pypi/example@1.9.0",
            "candidates": [
                {
                    "artifact_purl": "pkg:pypi/example@1.9.0?file_name=example-1.9.0.tar.gz",
                    "url": "https://example.com/example-1.9.0.tar.gz",
                    "file_name": "example-1.9.0.tar.gz",
                    "kind": "sdist",
                    "preferred": true
                },
                {
                    "artifact_purl": "pkg:pypi/example@1.9.0?file_name=example-1.9.0-cp311-none-any.whl",
                    "url": "https://example.com/example-1.9.0-cp311-none-any.whl",
                    "file_name": "example-1.9.0-cp311-none-any.whl",
                    "kind": "wheel"
                }
            ]
        }))?;
        let chosen = counterpart(
            artifacts,
            "1.9.0",
            ("example-", "-cp311-none-any.whl"),
            &Default::default(),
        );
        assert_eq!(
            chosen
                .and_then(|candidate| candidate.artifact_purl)
                .as_deref(),
            Some("pkg:pypi/example@1.9.0?file_name=example-1.9.0-cp311-none-any.whl")
        );
        Ok(())
    }

    #[test]
    fn staged_baseline_is_bounded_and_releases_its_reservation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let spool = Arc::new(SpoolState {
            disk_headroom_bytes: 0,
            ..SpoolState::new(dir.path().into(), 12, 0)
        });
        let bytes = b"baseline";
        let file = Staged::write(&spool, "package.tgz", 8, &mut bytes.as_slice())?;
        assert_eq!(std::fs::read(&file.file)?, bytes);
        assert_eq!(spool.used.load(Ordering::Acquire), 8);
        drop(file);
        assert!(Staged::write(&spool, "package.tgz", 2, &mut bytes.as_slice()).is_err());
        assert_eq!(spool.used.load(Ordering::Acquire), 0);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 0);
        Ok(())
    }

    #[test]
    fn transient_registry_error_classification_filters_permanent_failures() {
        assert!(is_transient_registry_error(&anyhow::anyhow!(
            "registry read failed: timed out"
        )));
        assert!(is_transient_registry_error(&anyhow::anyhow!(
            "HTTP 503 Service Unavailable"
        )));
        assert!(is_transient_registry_error(&anyhow::anyhow!(
            "connection reset by peer"
        )));
        assert!(!is_transient_registry_error(&anyhow::anyhow!(
            "HTTP 404 Not Found"
        )));
        assert!(!is_transient_registry_error(&anyhow::Error::new(
            ResolveError::Unresolved(fletch::fetch::Unresolved::NoRelease)
        )));
        assert!(!is_transient_registry_error(&anyhow::Error::new(
            ResolveError::Unresolved(fletch::fetch::Unresolved::Unsupported)
        )));
    }

    #[test]
    fn no_release_is_distinguished_from_unsupported_for_hopper_fallback() {
        let no_release = anyhow::Error::new(ResolveError::Unresolved(
            fletch::fetch::Unresolved::NoRelease,
        ));
        let unsupported = anyhow::Error::new(ResolveError::Unresolved(
            fletch::fetch::Unresolved::Unsupported,
        ));
        let timeout = anyhow::anyhow!("registry read failed: timed out");

        assert!(is_no_release(&no_release));
        assert!(!is_unsupported_registry(&no_release));
        assert!(!is_transient_registry_error(&no_release));

        assert!(is_unsupported_registry(&unsupported));
        assert!(!is_no_release(&unsupported));

        assert!(!is_no_release(&timeout));
        assert!(!is_unsupported_registry(&timeout));
    }

    #[test]
    fn expected_predecessor_filename_replaces_the_version_token() {
        let shape = "example-2.0.0-cp311-none-any.whl"
            .rsplit_once("2.0.0")
            .expect("version present");
        assert_eq!(
            expected_predecessor_filename(shape, "1.9.0"),
            "example-1.9.0-cp311-none-any.whl"
        );
    }

    #[test]
    fn retry_delay_is_bounded_and_deterministic() {
        let d0 = retry_delay(0, "pkg:nuget/ScoutWall@1.3.2");
        let d1 = retry_delay(1, "pkg:nuget/ScoutWall@1.3.2");
        assert_eq!(d0, retry_delay(0, "pkg:nuget/ScoutWall@1.3.2"));
        assert!(d0 >= REGISTRY_RETRY_DELAYS[0]);
        assert!(d0 < REGISTRY_RETRY_DELAYS[0] + Duration::from_millis(128));
        assert!(d1 >= REGISTRY_RETRY_DELAYS[1]);
        assert!(d1 < REGISTRY_RETRY_DELAYS[1] + Duration::from_millis(128));
    }

    #[test]
    fn baseline_artifact_decodes_optional_purl_for_predecessor_lookup() -> Result<()> {
        let with_purl: BaselineArtifact = serde_json::from_value(serde_json::json!({
            "sha256": "c1549613c6342a6257d6df284e72fde9647846e3180bb6703b94790e7b5ca899",
            "purl": "pkg:nuget/ScoutWall@1.3.1",
            "file_name": "scoutwall.1.3.1.nupkg",
            "size": 268020,
            "held": true,
            "has_result": true
        }))?;
        assert_eq!(with_purl.purl, "pkg:nuget/ScoutWall@1.3.1");
        assert_eq!(with_purl.file_name, "scoutwall.1.3.1.nupkg");
        assert!(with_purl.held);
        assert!(with_purl.has_result);

        let without_purl: BaselineArtifact = serde_json::from_value(serde_json::json!({
            "sha256": "c1549613c6342a6257d6df284e72fde9647846e3180bb6703b94790e7b5ca899",
            "size": 268020,
            "held": true,
            "has_result": false
        }))?;
        assert!(without_purl.purl.is_empty());
        assert!(without_purl.file_name.is_empty());
        Ok(())
    }
}
