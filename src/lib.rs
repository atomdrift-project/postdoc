//! Worker and server coordination for the Atomdrift analysis fleet.
//!
//! postdoc claims artifacts from hopper and uploads scan's version 8 results.
//! When a claimed artifact has a versioned package coordinate in its
//! provenance, the worker asks fletch for the previous release. Scan adds
//! the resulting drift opinions to the upload alongside the artifact verdict.
//! Optional third-party opinions live under `scanners`.

pub mod scanners;

/// The longest prefix of `text` within `max` bytes that ends on a character
/// boundary.
fn bounded(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_on_a_character_boundary() {
        assert_eq!(bounded("aé", 2), "a");
        assert_eq!(bounded("short", 400), "short");
        assert!(bounded(&"é".repeat(400), 400).len() <= 400);
    }
}
