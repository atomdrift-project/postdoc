//! Request bodies as they arrive: in memory, or in a file once large.
//!
//! An upload is read from the front once, to be hashed, unpacked and scanned,
//! and then mostly waits while its members are analyzed: for minutes, when it
//! is large. On the heap it is resident for all of that time, and a 2.6 GiB
//! package was a fifth of the server's peak memory. As a mapping of an
//! unlinked file its pages need not be, but the kernel keeps a mapped file's
//! pages in the resident set until memory runs short (on macOS neither
//! `madvise` nor `msync` lets one go, only the end of the mapping). So the
//! file is mapped again over the same addresses every so often: what was
//! resident leaves, and what is read afterwards comes back from the page
//! cache.

/// A request body being received.
pub(super) struct Buffered(Inner);

enum Inner {
    Memory(bytes::BytesMut),
    #[cfg(unix)]
    Spooled(spool::Spool),
}

impl Buffered {
    /// Room for a body declared to be `declared` bytes. Memory is sized once
    /// from the declared length (which the caller has bounded): grown from
    /// empty, a 600 MiB upload doubled into a 1 GiB buffer, copying as it
    /// went and holding the slack until the bytes were staged.
    pub(super) fn new(declared: usize) -> Self {
        #[cfg(unix)]
        if declared >= spool::MIN_BYTES {
            match spool::Spool::new() {
                Ok(spool) => return Self(Inner::Spooled(spool)),
                Err(error) => {
                    tracing::warn!(%error, "no file to spool a large body to; holding it in memory");
                }
            }
        }
        Self(Inner::Memory(bytes::BytesMut::with_capacity(declared)))
    }

    /// Append `chunk`.
    ///
    /// # Errors
    /// The file a large body is spooled to could not be written.
    pub(super) fn push(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        match &mut self.0 {
            Inner::Memory(buf) => {
                #[cfg(unix)]
                if buf.len().saturating_add(chunk.len()) >= spool::MIN_BYTES
                    && let Ok(mut spool) = spool::Spool::new()
                {
                    // A body that declared no length, or less than it sent,
                    // and has turned out large.
                    spool.write(buf)?;
                    spool.write(chunk)?;
                    self.0 = Inner::Spooled(spool);
                    return Ok(());
                }
                buf.extend_from_slice(chunk);
                Ok(())
            }
            #[cfg(unix)]
            Inner::Spooled(spool) => spool.write(chunk),
        }
    }

    /// The whole body.
    ///
    /// # Errors
    /// The file a large body was spooled to could not be mapped.
    pub(super) fn finish(self) -> std::io::Result<bytes::Bytes> {
        match self.0 {
            Inner::Memory(buf) => Ok(buf.freeze()),
            #[cfg(unix)]
            Inner::Spooled(spool) => spool.finish(),
        }
    }
}

/// A body in an unlinked temporary file, mapped to be read.
#[cfg(unix)]
mod spool {
    use std::fs::File;
    use std::io::{self, Write as _};
    use std::os::fd::AsRawFd as _;
    use std::ptr::NonNull;
    use std::sync::{Arc, Weak};
    use std::time::Duration;

    /// Bodies of this size and up are spooled. Smaller ones are not worth a file:
    /// they cost little while they wait.
    pub(super) const MIN_BYTES: usize = 64 * 1024 * 1024;

    /// How often a spooled body's resident pages are let go. A page in use comes
    /// straight back from the page cache, so this bounds how long one read once
    /// stays resident, at the cost of a fault for each page read on both sides of
    /// a tick. A whole-body pass (a hash, a signature scan) reads gigabytes a
    /// second, so the interval is what bounds how much of the body it leaves
    /// resident: at two seconds one pass brought back all 2.6 GiB of a package.
    const RELEASE_EVERY: Duration = Duration::from_millis(250);

    /// A request body being written to an unlinked temporary file.
    pub(super) struct Spool {
        file: File,
        len: usize,
    }

    impl Spool {
        /// # Errors
        /// The temporary file could not be created.
        pub(super) fn new() -> io::Result<Self> {
            Ok(Self {
                file: tempfile::tempfile()?,
                len: 0,
            })
        }

        /// Append `chunk`. The write lands in the page cache, as a copy to the
        /// heap would have landed in memory, so it is made where the body is
        /// read.
        ///
        /// # Errors
        /// The file could not be written.
        pub(super) fn write(&mut self, chunk: &[u8]) -> io::Result<()> {
            self.file.write_all(chunk)?;
            self.len += chunk.len();
            Ok(())
        }

        /// The file, mapped to be read.
        ///
        /// # Errors
        /// The file could not be mapped.
        #[allow(unsafe_code)]
        pub(super) fn map(self) -> io::Result<Spooled> {
            // SAFETY: a new mapping at an address the kernel picks, of a file
            // the result keeps open; it is checked before use.
            let start = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    self.len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    self.file.as_raw_fd(),
                    0,
                )
            };
            if start == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            let start = NonNull::new(start.cast::<u8>())
                .ok_or_else(|| io::Error::other("the body was mapped at address zero"))?;
            Ok(Spooled {
                start,
                len: self.len,
                file: self.file,
            })
        }

        /// The body as bytes, its resident pages let go every [`RELEASE_EVERY`]
        /// for as long as any of it is held.
        ///
        /// # Errors
        /// The file could not be mapped.
        pub(super) fn finish(self) -> io::Result<bytes::Bytes> {
            let spooled = Arc::new(self.map()?);
            tokio::spawn(release_while_held(Arc::downgrade(&spooled)));
            Ok(bytes::Bytes::from_owner(Held(spooled)))
        }
    }

    async fn release_while_held(spooled: Weak<Spooled>) {
        let mut tick = tokio::time::interval(RELEASE_EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Some(spooled) = spooled.upgrade() else {
                return;
            };
            if let Err(error) = spooled.release() {
                tracing::debug!(%error, "spooled body: resident pages not released");
                return;
            }
        }
    }

    /// The owner [`bytes::Bytes`] reads a spooled body through.
    struct Held(Arc<Spooled>);

    impl AsRef<[u8]> for Held {
        fn as_ref(&self) -> &[u8] {
            self.0.bytes()
        }
    }

    /// A read-only mapping of a whole file nothing else can open or change.
    pub(super) struct Spooled {
        start: NonNull<u8>,
        len: usize,
        file: File,
    }

    // SAFETY: the mapping is read-only and is this value's alone; `start` is its
    // address, not a pointer into anything a thread owns.
    #[allow(unsafe_code)]
    unsafe impl Send for Spooled {}
    // SAFETY: as above; `release` replaces the mapping with one of the same
    // bytes, which the kernel does atomically for a thread reading it.
    #[allow(unsafe_code)]
    unsafe impl Sync for Spooled {}

    impl Spooled {
        #[allow(unsafe_code)]
        pub(super) fn bytes(&self) -> &[u8] {
            // SAFETY: `start..start + len` is mapped readable for as long as
            // `self` lives, and the file behind it is unlinked and never written
            // after it is mapped, so the bytes do not change.
            unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.len) }
        }

        /// Let the resident pages go, leaving every byte readable as before.
        #[allow(unsafe_code)]
        pub(super) fn release(&self) -> io::Result<()> {
            // SAFETY: `MAP_FIXED` over exactly the range this value mapped
            // replaces it in one step with a mapping of the same file at the
            // same offset: a concurrent reader sees the same bytes from the old
            // pages or the new. No other mapping lies in the range.
            let again = unsafe {
                libc::mmap(
                    self.start.as_ptr().cast(),
                    self.len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE | libc::MAP_FIXED,
                    self.file.as_raw_fd(),
                    0,
                )
            };
            if again == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for Spooled {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            // SAFETY: the range is this value's mapping and nothing borrows it
            // once the value is dropped.
            unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_small_body_stays_in_memory() {
        let mut body = Buffered::new(0);
        body.push(b"small ").unwrap();
        body.push(b"body").unwrap();
        assert!(matches!(body.0, Inner::Memory(_)));
        assert_eq!(&body.finish().unwrap()[..], b"small body");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_body_declared_large_is_spooled_and_reads_back_whole() {
        let mut body = Buffered::new(spool::MIN_BYTES);
        assert!(matches!(body.0, Inner::Spooled(_)));
        let chunk: Vec<u8> = (0..=u8::MAX).cycle().take(70_001).collect();
        for _ in 0..3 {
            body.push(&chunk).unwrap();
        }
        let bytes = body.finish().unwrap();
        assert_eq!(&bytes[..], chunk.repeat(3));
        assert_eq!(&bytes.slice(70_001..70_011)[..], &chunk[..10]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_body_that_turns_out_large_moves_to_the_spool() {
        let mut body = Buffered::new(0);
        let chunk = vec![7_u8; 1 << 20];
        for _ in 0..spool::MIN_BYTES >> 20 {
            body.push(&chunk).unwrap();
        }
        assert!(matches!(body.0, Inner::Spooled(_)));
        body.push(b"tail").unwrap();
        let bytes = body.finish().unwrap();
        assert_eq!(bytes.len(), spool::MIN_BYTES + 4);
        assert!(bytes[..spool::MIN_BYTES].iter().all(|&b| b == 7));
        assert_eq!(&bytes[spool::MIN_BYTES..], b"tail");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn released_pages_read_back_the_same() {
        let chunk: Vec<u8> = (0..=u8::MAX).cycle().take(200_003).collect();
        let mut spool = spool::Spool::new().unwrap();
        spool.write(&chunk).unwrap();
        let spooled = spool.map().unwrap();
        assert_eq!(spooled.bytes(), chunk);
        spooled.release().unwrap();
        assert_eq!(spooled.bytes(), chunk);
    }
}
