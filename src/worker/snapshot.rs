//! Stream downloads into a named temporary file or a private snapshot.
use super::{SpoolFile, SpoolReservation};
use std::{io, path::Path};
use tokio::io::AsyncWriteExt as _;

enum Target {
    Named(tempfile::TempPath),
    #[cfg(target_os = "linux")]
    Private,
}

/// Keep the writable descriptor private until the download is complete.
/// Only a non-linkable inode can become a mapped input.
pub(super) struct Writer {
    file: tokio::fs::File,
    target: Target,
}

impl Writer {
    pub(super) fn new(dir: &Path, prefix: &str, suffix: &str, map_input: bool) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        if map_input {
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(file) = std::fs::File::options()
                .read(true)
                .write(true)
                .mode(0o000)
                .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
                .open(dir)
            {
                return Ok(Self {
                    file: tokio::fs::File::from_std(file),
                    target: Target::Private,
                });
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = map_input;
        // Also covers filesystems without O_TMPFILE support.
        let temp = tempfile::Builder::new()
            .prefix(prefix)
            .suffix(suffix)
            .tempfile_in(dir)?;
        let (file, path) = temp.into_parts();
        Ok(Self {
            file: tokio::fs::File::from_std(file),
            target: Target::Named(path),
        })
    }

    pub(super) async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.file.write_all(bytes).await
    }

    pub(super) async fn finish(mut self, reservation: SpoolReservation) -> io::Result<SpoolFile> {
        self.file.flush().await?;
        match self.target {
            Target::Named(path) => Ok(SpoolFile::Named {
                path,
                _reservation: reservation,
            }),
            #[cfg(target_os = "linux")]
            Target::Private => {
                self.file.sync_data().await?;
                mapped(self.file.into_std().await, reservation)
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn mapped(file: std::fs::File, reservation: SpoolReservation) -> io::Result<SpoolFile> {
    use memmap2::Mmap;
    use std::sync::Arc;

    struct Snapshot {
        map: Mmap,
        _reservation: SpoolReservation,
    }

    // SAFETY: Writer owns the only descriptor. The inode has no name, cannot
    // be linked and has no open permissions. All writes have finished.
    let map = unsafe { Mmap::map(&file)? };
    drop(file);
    let snapshot = Arc::new(Snapshot {
        map,
        _reservation: reservation,
    });
    // A scan can spend minutes walking members after its first pass over
    // an archive. Let the kernel reclaim those pages while the walk runs.
    // Use weak references so a sleeping task never keeps a download alive.
    let delay = if snapshot.map.len() as u64 >= super::GIB {
        std::time::Duration::from_millis(100)
    } else {
        std::time::Duration::from_secs(1)
    };
    let weak = Arc::downgrade(&snapshot);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(delay).await;
            if weak.strong_count() == 0 {
                break;
            }
            let reader = weak.clone();
            let result = tokio::task::spawn_blocking(move || {
                let Some(active) = reader.upgrade() else {
                    return 0;
                };
                let m = &active.map;
                // SAFETY: this shared read-only mapping is held by active.
                // Linux drops page table entries only. Refaults read the
                // identical bytes from our immutable inode. Never use on
                // private or anonymous mappings.
                unsafe { libc::madvise(m.as_ptr().cast_mut().cast(), m.len(), libc::MADV_DONTNEED) }
            })
            .await;
            if !matches!(result, Ok(0)) {
                break;
            }
        }
    });
    struct Owner(Arc<Snapshot>);
    impl AsRef<[u8]> for Owner {
        fn as_ref(&self) -> &[u8] {
            &self.0.map
        }
    }
    Ok(SpoolFile::Mapped(bytes::Bytes::from_owner(Owner(snapshot))))
}
