//! Produce one real result, for reviewing the wire shape against real output.
//!
//! ```sh
//! cargo run --profile quick --example report -- NEW [OLD]
//! ```
//!
//! Prints the version 8 body postdoc would upload for `NEW`, without the
//! worker name. Supply `OLD` to record drift opinions for an explicit baseline.
//! `POSTDOC_SCANNERS` (default `none`) adds third-party scanners' opinions
//! under `scanners`, as the daemons' `--scanners` does, found where the
//! daemons find them or at `POSTDOC_CLAMAV`, `POSTDOC_MALCONTENT` and
//! `POSTDOC_GUARDDOG`.
//!
//! An example rather than a test: it runs a real analysis against the model
//! and trait bundles, and postdoc's test suite stays runnable without either.

use std::error::Error;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use postdoc::scanners::{Input, Scanners, Settings, parse_names};
use scan::analysis::{Analysis, ModelResources, classify_file};
use scan::drift::{Side, record};

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (new, old) = match args.as_slice() {
        [new] => (PathBuf::from(new), None),
        [new, old] => (PathBuf::from(new), Some(PathBuf::from(old))),
        _ => {
            eprintln!("usage: report NEW [OLD]");
            std::process::exit(2);
        }
    };

    let scanners = Scanners::start(Settings {
        names: parse_names(&std::env::var("POSTDOC_SCANNERS").unwrap_or_default())?,
        clamav: std::env::var_os("POSTDOC_CLAMAV").map(PathBuf::from),
        malcontent: std::env::var_os("POSTDOC_MALCONTENT").map(PathBuf::from),
        guarddog: std::env::var_os("POSTDOC_GUARDDOG").map(PathBuf::from),
    })?;
    let models = scan::models_repo::ensure_model_dir()?;
    let level = scan::cli::operating_level(None, false, &models);
    let resources = ModelResources {
        model: scan::models_repo::load(&models, None, level)?,
        shap: None,
        interpret: None,
        fetch: scan::fetch::FetchPolicy::default(),
        zip_passwords: scan::ArchivePasswords::default(),
        drift: scan::DriftMode::Off,
    };
    let label = filename(&new);
    let analysis = || Analysis {
        upload: true,
        ..Analysis::new(&label, &resources, 0)
    };
    scan::engine::prefetch_cleave_resources_for(std::slice::from_ref(&new));
    let mut result = classify_file(&new, analysis())?;
    if let (Some(old), Some(doc)) = (&old, result.upload.as_mut()) {
        record(
            Side {
                name: &filename(old),
                path: old,
            },
            Side {
                name: &label,
                path: &new,
            },
            analysis(),
            doc,
        )?;
    }
    scanners.run(&mut result, Input::Path(&new));
    let body = result
        .full_body(scan::engine::Members::Kept)
        .ok_or("the result could not be written as a version 8 body")?;
    std::io::stdout().lock().write_all(&body)?;
    Ok(())
}

fn filename(path: &Path) -> String {
    path.file_name().map_or_else(
        || "artifact".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    )
}
