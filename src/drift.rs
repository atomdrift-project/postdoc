//! Shared release-drift primitives for both `worker` and `serve`.
//!
//! Predecessor resolution, artifact matching, bounded registry retries, and
//! Hopper baseline-stamp decoding are identical across both daemons. Each mode
//! keeps only its own scheduling, storage, and upload policy.

use std::io::{self, Read as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};
use fletch::RefLocator;
use fletch::fetch::{ArtifactCandidate, ArtifactMatrix, ResolveError};
use fletch::purl::Purl;

/// A previously analyzed baseline verdict from another ruleset is reused for
/// this long before triggering a refresh.
pub(crate) const BASELINE_MAX_AGE: u64 = 48 * 60 * 60;

/// Short grace window to wait on an almost-ready baseline preparation before
/// releasing the primary lease (`worker`) or fast-returning the primary result
/// (`serve`).
pub(crate) const HOLD_WAIT: Duration = Duration::from_millis(250);

/// Bounded retries for transient upstream registry or download failures.
pub(crate) const REGISTRY_RETRY_DELAYS: [Duration; 2] =
    [Duration::from_millis(300), Duration::from_millis(900)];

/// Scan prefixes the worker name with `"scan+"` in upload sidecars.
/// Preserve that convention so Hopper recognizes a baseline discovered by
/// drift and workers do not recursively diff its own predecessor.
pub(crate) const BASELINE_PREFIX: &str = "drift-baseline+";

/// Hopper's metadata stamp for a candidate baseline artifact.
#[derive(Default, Debug, Clone, serde::Deserialize)]
pub(crate) struct BaselineArtifact {
    pub(crate) sha256: String,
    #[serde(default)]
    pub(crate) purl: String,
    #[serde(default)]
    pub(crate) file_name: String,
    pub(crate) size: u64,
    pub(crate) traits_version: Option<String>,
    pub(crate) analyzed_at: Option<String>,
    pub(crate) held: bool,
    pub(crate) has_result: bool,
}

impl BaselineArtifact {
    /// Whether this baseline should be re-classified/uploaded to Hopper.
    pub(crate) fn needs_refresh(&self, ruleset: &str, now: u64) -> bool {
        !self.reusable(ruleset, now)
    }

    /// Whether Hopper's stored verdict for this baseline is already fresh enough.
    pub(crate) fn reusable(&self, ruleset: &str, now: u64) -> bool {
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

/// The resolved predecessor artifact for a package release.
pub(crate) struct Previous {
    pub(crate) locator: String,
    pub(crate) candidate: Option<ArtifactCandidate>,
    pub(crate) fallback_file_name: Option<String>,
    /// True when upstream release metadata failed for a multi-artifact release:
    /// we can still use Hopper's exact `(purl, file_name)` copy, but must not
    /// fall back to fetching an arbitrary preferred asset upstream.
    pub(crate) hopper_only: bool,
}

/// A baseline artifact fetched from an upstream registry into a temp file.
pub(crate) struct FetchedTemp {
    pub(crate) file: tempfile::TempPath,
    pub(crate) name: String,
    pub(crate) sha256: String,
    pub(crate) size: u64,
    pub(crate) url: String,
}

/// Whether `purl` is a versioned package coordinate eligible for drift
/// comparison (no `download_url` override).
pub(crate) fn eligible_purl(purl: &Purl) -> bool {
    purl.version().is_some() && purl.qualifier("download_url").is_none()
}

/// Acquire a permit from the concurrent drift-fetch semaphore unless cancelled.
pub(crate) async fn acquire_fetch_permit(
    gate: &Arc<tokio::sync::Semaphore>,
    cancel: &Arc<AtomicBool>,
) -> Result<tokio::sync::OwnedSemaphorePermit> {
    tokio::select! {
        permit = Arc::clone(gate).acquire_owned() => permit.context("drift fetch gate closed"),
        () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
    }
}

/// Resolve the predecessor release via fletch with bounded transient retries.
pub(crate) async fn predecessor_with_retry(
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

/// Fetch a predecessor artifact from its upstream registry into a temp file,
/// bounded by `max_bytes` and retried on transient errors.
pub(crate) async fn fetch_baseline_tempfile(
    locator: String,
    max_bytes: u64,
    cancel: &Arc<AtomicBool>,
) -> Result<FetchedTemp> {
    let mut attempt = 0;
    loop {
        check_cancelled(cancel)?;
        let fetch_cancel = Arc::clone(cancel);
        let locator_attempt = locator.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let target = RefLocator::Purl(locator_attempt);
            scan::fetch::fetch_with(target, |name, record, body| {
                check_cancelled(&fetch_cancel).map_err(io::Error::other)?;
                let size = record
                    .size
                    .ok_or_else(|| io::Error::other("baseline size is unavailable"))?;
                if size > max_bytes {
                    return Err(io::Error::other(format!(
                        "baseline size {size} exceeds limit {max_bytes}"
                    )));
                }
                let sha256 = record
                    .content_sha256
                    .clone()
                    .ok_or_else(|| io::Error::other("baseline digest is unavailable"))?;
                let file = write_tempfile(name, size, body)?;
                Ok(FetchedTemp {
                    file,
                    name: name.to_owned(),
                    sha256,
                    size,
                    url: record.source_url().unwrap_or_default().to_owned(),
                })
            })
        })
        .await?;
        match fetched {
            Ok(temp) => return Ok(temp),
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

/// Write exactly `size` bytes from `body` into a `drift-` temp file carrying
/// `name`'s basename suffix so archive/type sniffers preserve its extension.
pub(crate) fn write_tempfile(
    name: &str,
    size: u64,
    body: &mut dyn io::Read,
) -> io::Result<tempfile::TempPath> {
    let suffix = Path::new(name)
        .file_name()
        .context("artifact has no filename")
        .map_err(io::Error::other)?;
    let mut file = tempfile::Builder::new()
        .prefix("drift-")
        .suffix(suffix)
        .tempfile()?;
    let written = io::copy(&mut body.take(size.saturating_add(1)), file.as_file_mut())?;
    if written != size {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "drift input size changed",
        ));
    }
    Ok(file.into_temp_path())
}

/// Validate a 404 response body from Hopper's `?artifact=1` lookup endpoint.
pub(crate) fn ensure_unknown_artifact_404(body: &[u8]) -> Result<()> {
    let error: serde_json::Value = serde_json::from_slice(body)?;
    anyhow::ensure!(
        error["error"]["code"] == "unknown_artifact",
        "scan stamp endpoint unavailable"
    );
    Ok(())
}

/// Decode a `?predecessor=1` JSON body, ignoring entries without a valid SHA.
pub(crate) fn parse_predecessor_artifact(body: &[u8]) -> Result<Option<BaselineArtifact>> {
    let artifact: BaselineArtifact = serde_json::from_slice(body)?;
    if burton::parse_sha256_hex(&artifact.sha256).is_none() {
        return Ok(None);
    }
    Ok(Some(artifact))
}

pub(crate) fn is_no_release(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ResolveError>(),
        Some(ResolveError::Unresolved(
            fletch::fetch::Unresolved::NoRelease
        ))
    )
}

pub(crate) fn is_unsupported_registry(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<ResolveError>(),
        Some(ResolveError::Unresolved(
            fletch::fetch::Unresolved::Unsupported
        ))
    )
}

/// Whether an upstream registry/fetch error looks transient (timeout, reset,
/// 5xx, rate limit) and is worth a short retry.
pub(crate) fn is_transient_registry_error(error: &anyhow::Error) -> bool {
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

pub(crate) fn retry_delay(attempt: usize, key: &str) -> Duration {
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

pub(crate) async fn sleep_unless_cancelled(delay: Duration, cancel: &AtomicBool) -> Result<()> {
    tokio::select! {
        () = tokio::time::sleep(delay) => check_cancelled(cancel),
        () = cancelled(cancel) => anyhow::bail!("drift comparison cancelled"),
    }
}

/// Select the prior version through fletch, carrying selectors which identify
/// the artifact independently of its version. An explicit archive filename,
/// including a PyPI wheel's tags, must match a counterpart in that release.
pub(crate) fn predecessor(purl: &Purl, name: &str) -> Result<Option<Previous>> {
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

pub(crate) fn expected_predecessor_filename(shape: (&str, &str), old_version: &str) -> String {
    format!("{}{old_version}{}", shape.0, shape.1)
}

pub(crate) fn counterpart(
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

pub(crate) fn check_cancelled(cancel: &AtomicBool) -> Result<()> {
    anyhow::ensure!(
        !cancel.load(Ordering::Acquire),
        "drift comparison cancelled"
    );
    Ok(())
}

pub(crate) async fn cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn eligible_purl_requires_version_and_no_download_url() -> Result<()> {
        assert!(eligible_purl(&Purl::parse("pkg:npm/left-pad@1.3.0")?));
        assert!(!eligible_purl(&Purl::parse("pkg:npm/left-pad")?));
        assert!(!eligible_purl(&Purl::parse(
            "pkg:npm/left-pad@1.3.0?download_url=https://example.com/a.tgz"
        )?));
        Ok(())
    }
}
