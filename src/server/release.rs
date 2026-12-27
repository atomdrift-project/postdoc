//! Attach the shared scan release listing to postdoc’s analysis and lookup.

use std::sync::Arc;

use axum::response::{IntoResponse, Json, Response};
use scan::server::decision::{FprSelection, V1Decision};
use scan::server::locate::Ask;
use scan::server::release::{self, LookupAnswer};

use super::corpus::Corpus;
use super::v1::Named;

pub(super) use scan::server::release::WithFiles;
pub(super) type Release = release::Release<Corpus>;

/// `decided`, with the files of the release when `release` is a package's
/// (`named` a PURL).
pub(super) async fn finish(
    release: Option<&Release>,
    named: &Named,
    decided: V1Decision,
    budget: FprSelection,
) -> WithFiles {
    match (release, named) {
        (Some(release), Named::Purl { asked, .. }) => {
            let files = release.files(budget, &decided).await;
            WithFiles::new(decided, files, Some(asked))
        }
        _ => decided.into(),
    }
}

/// A held answer about a package, with the files of its release; `Err` with
/// how many of them nobody has analyzed. A file nobody has analyzed is what
/// an analysis exists to fix, so the release is answered from what is held
/// only when every file is.
pub(super) async fn held(
    release: Option<&Release>,
    decided: V1Decision,
    budget: FprSelection,
    asked: &str,
) -> Result<WithFiles, usize> {
    let Some(release) = release else {
        return Ok(decided.into());
    };
    let files = release.files(budget, &decided).await;
    let unsettled = files
        .iter()
        .flatten()
        .filter(|file| !file.settled())
        .count();
    if unsettled > 0 {
        return Err(unsettled);
    }
    Ok(WithFiles::new(decided, files, Some(asked)))
}

/// Look up the same release files as atomscan serve, using postdoc’s corpus.
pub(super) async fn lookup(
    ask: Ask,
    corpus: Option<&Arc<Corpus>>,
    budget: FprSelection,
    fresh: bool,
    full: bool,
) -> Response {
    let (answer, source) = release::lookup(ask, corpus, budget, fresh).await;
    if full
        && let LookupAnswer::One(row) = &answer
        && let Some(resp) = super::v1::held_full(corpus.map(Arc::as_ref), row, fresh).await
    {
        return resp;
    }
    let mut resp = Json(answer).into_response();
    resp.headers_mut().insert("X-Scan-Source", source.into());
    resp
}
