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
use scan::analysis::{Analysis, analyze_file, classify_analyzed_file};
use scan::drift::{Change, Side};
use scan::engine::{DepResult, ScanResult};

use super::{
    Hopper, Input, Post, SpoolFile, SpoolReservation, SpoolState, Verdict, WorkerShared,
    read_capped,
};

const BASELINE_MAX_AGE: u64 = 48 * 60 * 60;

// Drift is best-effort and runs after the primary scan has already finished,
// while still holding the job's blocking thread, DiffInput, ScanResult, and
// staged baseline. Bound how long it waits for a congested cleave gate or
// memory admission instead of parking hundreds of threads behind slow whales.
const ADMISSION_WAIT: Duration = Duration::from_secs(30);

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

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Discover,
    Renew,
    Skip,
}

#[derive(Default, serde::Deserialize)]
struct BaselineArtifact {
    sha256: String,
    size: u64,
    traits_version: Option<String>,
    analyzed_at: Option<String>,
    held: bool,
    has_result: bool,
}

impl BaselineArtifact {
    fn action(&self, ruleset: &str, now: u64) -> Action {
        if !self.has_result {
            // Held bytes are already awaiting a first scan. A provisional
            // result would take that job out of Hopper's queue.
            if self.held {
                Action::Skip
            } else {
                Action::Discover
            }
        } else if self.reusable(ruleset, now) {
            Action::Skip
        } else {
            Action::Renew
        }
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
}

pub(super) struct Preparation(tokio::task::JoinHandle<Result<Option<Baseline>>>);

impl Drop for Preparation {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Fetch and check the predecessor while the ordinary scan runs.
pub(super) fn start(
    shared: &Arc<WorkerShared>,
    provenance: Option<&[u8]>,
    sha256: &str,
    label: &str,
    forced_rescan: bool,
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
        let resolved = tokio::task::spawn_blocking(move || predecessor(&purl, &label)).await??;
        let Some(Previous { locator, candidate }) = resolved else {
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
            if let Some(found) = stamp.as_ref()
                && found.held
                && found.sha256 != sha256
            {
                check_cancelled(&cancel)?;
                match from_hopper(&shared, found, &candidate.file_name).await {
                    Ok(artifact) => {
                        return Ok(Some(Baseline {
                            artifact,
                            name: candidate.file_name.clone(),
                            locator,
                            sha256: found.sha256.clone(),
                            url: candidate.url.clone(),
                            stamp: if refresh { stamp } else { None },
                            current_purl,
                        }));
                    }
                    Err(error) => {
                        tracing::debug!(%locator, %error, "baseline unavailable from Hopper")
                    }
                }
            }
        }

        // Fletch verifies the artifact and reuses a cached blob when it has one.
        check_cancelled(&cancel)?;
        let spool = Arc::clone(&shared.spool);
        let fetch_cancel = Arc::clone(&cancel);
        let mut baseline = tokio::task::spawn_blocking(move || {
            let target = RefLocator::Purl(locator.clone());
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
                    locator,
                    sha256,
                    url: record.source_url().unwrap_or_default().to_owned(),
                    stamp: None,
                    current_purl,
                })
            })
        })
        .await??;
        check_cancelled(&cancel)?;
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
        Ok(Some(baseline))
    })))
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
    result: &mut ScanResult,
) -> Option<Refresh> {
    match compare(shared, preparation, analysis, input, current, result) {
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
    let Some(baseline) = runtime.block_on(async {
        tokio::select! {
            ready = &mut preparation.0 => ready?,
            () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
        }
    })?
    else {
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
    mark("drift:admission");
    let (permit, admission) = runtime.block_on(async {
        tokio::select! {
            result = async {
                // Only the baseline is analyzed here; routing on its own size
                // keeps <=1 MiB baselines in the small lane instead of bumping
                // 512 KiB-1 MiB pairs into the congested whale gate.
                let permit = shared.cleave_gate.admit(baseline_size).await?;
                let admission = shared.admission.admit(
                    Arc::from(result.sha256.as_str()),
                    Arc::from(analysis.label),
                    Arc::from(result.file_type.as_str()),
                    on_disk_bytes,
                    None,
                ).await;
                Ok::<_, anyhow::Error>((permit, admission))
            } => result,
            () = tokio::time::sleep(ADMISSION_WAIT) => anyhow::bail!("drift admission timed out"),
            () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
        }
    })?;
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
    let started = std::time::Instant::now();
    let baseline_analysis = || Analysis {
        cancellation: Some(cancel),
        upload: true,
        background: true,
        follow: analysis.follow,
        ..Analysis::new(&baseline.name, analysis.resources, analysis.slow_rule_ms)
    };
    check_revision()?;
    mark("drift:analyze-baseline");
    let old = analyze_file(old_path, &baseline_analysis())?;
    anyhow::ensure!(
        old.target.sha256 == baseline.sha256,
        "baseline analysis digest changed"
    );
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let action = baseline
        .stamp
        .as_ref()
        .map_or(Action::Skip, |stamp| stamp.action(doc.ruleset(), now));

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
    let refresh = if action == Action::Renew && check_cancelled(cancel).is_ok() {
        mark("drift:classify-baseline");
        match classify_analyzed_file(
            old_path,
            old,
            Analysis {
                // Defer a standalone LLM pass as for any worker-owned
                // classification. The pair holds its permit until drift is
                // ready to release it.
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
                    drop(permit);
                    drop(admission);
                })),
                ..analysis
            },
            doc,
        );
        if let Err(error) = measured {
            tracing::info!(sha256 = %result.sha256, %error, "drift opinion unavailable");
        }
    }
    if action == Action::Discover {
        check_cancelled(cancel)?;
    } else if refresh.is_none() {
        return Ok(None);
    }
    if baseline.stamp.is_some_and(|stamp| stamp.held) {
        return Ok(refresh.map(|result| {
            Refresh::Renew(Box::new(Verdict {
                result,
                deps: Vec::new(),
                elapsed: started.elapsed(),
            }))
        }));
    }

    // A discovery carries only bytes and provenance, so Hopper runs a
    // normal first scan with its own LLM admission. A stale verdict can be
    // renewed in place even if Hopper also needs its bytes restored.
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
        Err(error)
            if matches!(
                error.downcast_ref::<ResolveError>(),
                Some(ResolveError::Unresolved(
                    fletch::fetch::Unresolved::Unsupported | fletch::fetch::Unresolved::NoRelease
                ))
            ) =>
        {
            return Ok(None);
        }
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
        return Ok(Some(Previous { locator, candidate }));
    };
    let Some(shape) = filename.rsplit_once(version) else {
        return Ok(None);
    };
    let old_version = previous.version().context("predecessor has no version")?;
    let artifacts = scan::fetch::release_artifacts(&previous.to_string())?;
    Ok(
        counterpart(artifacts, old_version, shape, &selectors).and_then(|candidate| {
            Some(Previous {
                locator: candidate.artifact_purl.clone()?,
                candidate: Some(candidate),
            })
        }),
    )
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
    fn first_scan_belongs_to_hopper_and_only_stale_results_are_renewed() {
        let mut stamp = BaselineArtifact::default();
        assert_eq!(stamp.action("current", 0), Action::Discover);
        stamp.held = true;
        assert_eq!(stamp.action("current", 0), Action::Skip);
        stamp.has_result = true;
        assert_eq!(stamp.action("current", 0), Action::Renew);
        stamp.traits_version = Some("current".into());
        assert_eq!(stamp.action("current", 0), Action::Skip);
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
}
