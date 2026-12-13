//! Keeping a long-running process's rules and model bundle current.
//!
//! A pull worker and a server each fetch rules and models every
//! [`FETCH_EVERY`] and reload them in place. A server's idle worker shares the
//! server's installed tree, so it never fetches: the server is the one writer
//! on its host, and the idle worker follows what the server installs, looking
//! every [`FOLLOW_EVERY`].
//!
//! Both decide to reload by the same test: the install sidecars on disk
//! against the ones this process loaded. Asking "did my fetch change
//! anything" instead never sees an install made by another process. Until
//! 2026-12-12 a server refreshed only at startup and its idle worker only
//! ever loaded what that refresh left, so a host analyzed with its deploy's
//! rules until the next deploy, which paged `PostdocWorkerRulesStale` the
//! first time a day passed without one.

use std::future::Future;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::Result;
use scan::analysis::ModelResources;

use crate::worker::Rules;

/// How often a process that fetches checks for new rules and models.
const FETCH_EVERY: Duration = Duration::from_secs(10 * 60);

/// How often a follower checks for what its host's fetcher installed. Two
/// small file reads, and results name the rules on disk
/// (`cleave::traits_repo::version`), so a follower that lags labels them with
/// rules it has not loaded yet: keep the lag short.
const FOLLOW_EVERY: Duration = Duration::from_secs(60);

/// How a process keeps its rules current.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `--no-update`: the rules loaded at startup, for the whole run.
    Pinned,
    /// Fetch every [`FETCH_EVERY`] and reload what changed.
    Fetch,
    /// Never fetch; reload when another process on this host (the server
    /// that spawned this worker) installs new rules.
    Follow,
}

/// How a process keeps its rules current, and what was installed when it
/// started: the baseline its first renewal compares against.
///
/// Read once the startup refresh is done and before anything loads, so the
/// baseline can only be older than what is loaded, never newer. An install
/// that lands while loading then costs one extra reload. Read afterwards, it
/// would be taken as already loaded, and the process would keep the older
/// rules until the next install.
#[derive(Debug, Clone)]
pub(crate) struct Renewal {
    mode: Mode,
    start: Installed,
}

impl Renewal {
    /// Rules loaded at startup and kept for the whole run.
    #[cfg(test)]
    pub(crate) fn pinned() -> Self {
        Self {
            mode: Mode::Pinned,
            start: Installed::default(),
        }
    }

    /// `mode`, with the baseline read from what is installed now.
    pub(crate) fn new(mode: Mode, model_dir: &Path) -> Self {
        let start = match mode {
            Mode::Pinned => Installed::default(),
            Mode::Fetch | Mode::Follow => Installed::read(model_dir),
        };
        Self { mode, start }
    }
}

/// The rules and model bundle installed on disk, as their sidecars name them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Installed {
    traits: Option<String>,
    models: Option<String>,
}

impl Installed {
    fn read(model_dir: &Path) -> Self {
        Self {
            traits: cleave::rule_update::installed(&cleave::traits_repo::install_target())
                .map(|installed| installed.commit),
            models: scan::model_update::installed(model_dir).map(|installed| installed.commit),
        }
    }

    /// `self` with what it lacks taken from `loaded`. A sidecar missing on
    /// disk is no change: a development tree has none, and an install leaves
    /// none for the instant between its two renames.
    fn or(self, loaded: &Self) -> Self {
        Self {
            traits: self.traits.or_else(|| loaded.traits.clone()),
            models: self.models.or_else(|| loaded.models.clone()),
        }
    }
}

struct State {
    /// What the resources in use were loaded from.
    loaded: Installed,
    /// The last install that failed validation or loading while it was still
    /// the one on disk. It stays there, so it is not retried until something
    /// else is installed.
    rejected: Option<Installed>,
}

/// Renews one process's rules; see the module documentation.
pub(crate) struct Renewer {
    rules: Arc<Rules>,
    state: Mutex<State>,
}

impl Renewer {
    /// A renewer for `rules`, or `None` when they are pinned.
    pub(crate) fn new(rules: Arc<Rules>) -> Option<Self> {
        if rules.renewal.mode == Mode::Pinned {
            tracing::info!("--no-update: rules and models are pinned for this run");
            return None;
        }
        let loaded = rules.renewal.start.clone();
        tracing::info!(
            mode = ?rules.renewal.mode,
            traits = loaded.traits.as_deref(),
            models = loaded.models.as_deref(),
            "rules renewal enabled",
        );
        Some(Self {
            rules,
            state: Mutex::new(State {
                loaded,
                rejected: None,
            }),
        })
    }

    /// Renew until `sleep`, given the interval, reports a stop, handing every
    /// newly loaded bundle to `install`.
    pub(crate) async fn run<F>(
        self,
        mut sleep: impl FnMut(Duration) -> F,
        install: impl Fn(Arc<ModelResources>),
    ) where
        F: Future<Output = bool>,
    {
        let every = match self.rules.renewal.mode {
            Mode::Follow => FOLLOW_EVERY,
            Mode::Fetch | Mode::Pinned => FETCH_EVERY,
        };
        let renewer = Arc::new(self);
        while !sleep(every).await {
            let renewer = Arc::clone(&renewer);
            match tokio::task::spawn_blocking(move || renewer.renew()).await {
                Ok(Ok(Some(resources))) => {
                    let spec_version = resources.model.spec().version();
                    install(resources);
                    tracing::info!(spec_version, "rules renewed");
                }
                Ok(Ok(None)) => {}
                Ok(Err(error)) => tracing::error!(
                    error = format!("{error:#}"),
                    "rules renewal failed; keeping the rules in use",
                ),
                Err(error) => tracing::error!(
                    %error,
                    "rules renewal panicked; keeping the rules in use",
                ),
            }
        }
    }

    /// Fetch, if this process fetches, then reload when what is installed is
    /// not what was loaded. `Ok(None)` when there is nothing new.
    fn renew(&self) -> Result<Option<Arc<ModelResources>>> {
        if self.rules.renewal.mode == Mode::Fetch {
            fetch();
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let target = Installed::read(&self.rules.model_dir).or(&state.loaded);
        if target == state.loaded || state.rejected.as_ref() == Some(&target) {
            return Ok(None);
        }
        tracing::info!(
            from_traits = state.loaded.traits.as_deref(),
            to_traits = target.traits.as_deref(),
            from_models = state.loaded.models.as_deref(),
            to_models = target.models.as_deref(),
            "installed rules changed; revalidating",
        );
        match self.reload() {
            Ok(resources) => {
                state.loaded = target;
                state.rejected = None;
                Ok(Some(resources))
            }
            Err(error) => {
                // Another install may have landed under the reload and be what
                // failed to read; then the next look tries that one.
                if Installed::read(&self.rules.model_dir).or(&state.loaded) == target {
                    state.rejected = Some(target);
                }
                Err(error)
            }
        }
    }

    /// Validate and load what is installed, and swap cleave's rules for it.
    fn reload(&self) -> Result<Arc<ModelResources>> {
        self.rules.validate()?;
        let resources = self.rules.load()?;
        let (traits, composites) = cleave::reload_capability_mapper()
            .map_err(|error| anyhow::anyhow!("reload cleave capability mapper: {error:#}"))?;
        tracing::info!(traits, composites, "cleave capability mapper renewed");
        Ok(resources)
    }
}

/// Fetch the newest models and rules into place. A failure leaves what is
/// installed, and says so.
fn fetch() {
    if let Err(error) = scan::models_repo::install_target()
        .and_then(|dir| scan::model_update::update(&dir, false, false))
    {
        tracing::warn!(
            error = format!("{error:#}"),
            "model fetch failed; keeping the installed models"
        );
    }
    if let Err(error) = scan::traits_repo::update(false, true) {
        // A refused feed is not an outage to ride out quietly: the host goes
        // on serving the rules it has, and says so at error level on every
        // renewal until someone fixes the subscription.
        if let Some(reason) = scan::traits_repo::feed_refusal(&error) {
            tracing::error!(
                feed = cleave::feed::current().slug(),
                reason,
                "rule feed refused at renewal; serving the installed rules"
            );
        } else {
            tracing::warn!(
                error = format!("{error:#}"),
                "traits fetch failed; keeping the installed rules"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn installed(traits: Option<&str>, models: Option<&str>) -> Installed {
        Installed {
            traits: traits.map(str::to_owned),
            models: models.map(str::to_owned),
        }
    }

    #[test]
    fn a_missing_sidecar_is_no_change() {
        let loaded = installed(Some("t1"), Some("m1"));
        assert_eq!(installed(None, None).or(&loaded), loaded);
        assert_eq!(
            installed(Some("t2"), None).or(&loaded),
            installed(Some("t2"), Some("m1"))
        );
        assert_eq!(
            installed(None, Some("m2")).or(&loaded),
            installed(Some("t1"), Some("m2"))
        );
    }

    #[test]
    fn nothing_installed_stays_nothing() {
        let loaded = installed(None, None);
        assert_eq!(installed(None, None).or(&loaded), loaded);
    }
}
