//! Stable disk-backed bytes for very large downloads.
use memmap2::Mmap;
use std::fs::File;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub(super) fn create(dir: &Path) -> io::Result<File> {
    File::options()
        .read(true)
        .write(true)
        .mode(0)
        .custom_flags(libc::O_TMPFILE | libc::O_EXCL)
        .open(dir)
}

struct Snapshot(Arc<Mmap>);
impl AsRef<[u8]> for Snapshot {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

#[allow(unsafe_code)]
pub(super) fn finish(file: File) -> io::Result<bytes::Bytes> {
    // SAFETY: the only descriptor belongs to this download. The inode
    // has no name, cannot be linked and has no open permissions. Writing
    // and digest validation are complete. The descriptor closes here.
    let map = Arc::new(unsafe { Mmap::map(&file)? });
    drop(file);
    let weak = Arc::downgrade(&map);
    std::thread::Builder::new()
        .name("spool-reclaim".into())
        .spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(100));
                let Some(m) = weak.upgrade() else { break };
                // SAFETY: the shared read-only mapping is held here. On Linux
                // this drops page table entries only. Refaults read exactly
                // the same bytes from the immutable file. Never apply this to a
                // writable, private or anonymous mapping.
                let rc = unsafe {
                    libc::madvise(m.as_ptr().cast_mut().cast(), m.len(), libc::MADV_DONTNEED)
                };
                if rc != 0 {
                    break;
                }
            }
        })?;
    Ok(bytes::Bytes::from_owner(Snapshot(map)))
}
