//! Tree copy by directory file descriptor. Every component is opened with
//! `openat(O_NOFOLLOW)` from the fd of the directory above it, so a component
//! swapped for a symlink mid-copy is refused instead of followed: what was
//! opened is what gets read or written.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path};

fn cstr(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

/// One plain name: a `/`, `.` or `..` would let `openat` leave the directory.
fn plain(name: &OsStr) -> io::Result<()> {
    let b = name.as_bytes();
    if b.is_empty() || b == b"." || b == b".." || b.contains(&b'/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "'{}' is not a single path component",
                name.to_string_lossy()
            ),
        ));
    }
    Ok(())
}

/// The components of absolute `path`, each a plain name.
fn names(path: &Path) -> io::Result<Vec<&OsStr>> {
    let mut out = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => {}
            Component::Normal(n) => out.push(n),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a plain absolute path", path.display()),
                ));
            }
        }
    }
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not absolute", path.display()),
        ));
    }
    Ok(out)
}

/// What [`Dir::lstat`] saw, without following a symlink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

/// An open directory; every operation is relative to its fd.
pub struct Dir(OwnedFd);

impl Dir {
    fn open_raw(base: libc::c_int, name: &OsStr) -> io::Result<Self> {
        let c = cstr(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c` is NUL-terminated; `base` is AT_FDCWD or a live fd.
        let fd = check(unsafe { libc::openat(base, c.as_ptr(), flags) })?;
        // SAFETY: `fd` was just returned by openat and nothing else owns it.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Open absolute `path`, refusing a symlink at any component.
    pub fn open(path: &Path) -> io::Result<Self> {
        let mut dir = Self::open_raw(libc::AT_FDCWD, OsStr::new("/"))?;
        for n in names(path)? {
            dir = dir.open_dir(n)?;
        }
        Ok(dir)
    }

    /// Open a directory orca itself owns, such as a backup payload, following
    /// symlinks in its path; only what lies below it is walked by fd.
    pub fn open_trusted(path: &Path) -> io::Result<Self> {
        let c = cstr(path.as_os_str())?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        // SAFETY: `c` is NUL-terminated.
        let fd = check(unsafe { libc::openat(libc::AT_FDCWD, c.as_ptr(), flags) })?;
        // SAFETY: `fd` was just returned by openat and nothing else owns it.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        plain(name)?;
        Self::open_raw(self.0.as_raw_fd(), name)
    }

    /// `name` as a directory, made with mode 0700 if absent.
    pub fn create_dir(&self, name: &OsStr) -> io::Result<Self> {
        plain(name)?;
        let c = cstr(name)?;
        // SAFETY: `c` is NUL-terminated and the fd is live.
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        self.open_dir(name)
    }

    pub fn lstat(&self, name: &OsStr) -> io::Result<(Kind, u32)> {
        plain(name)?;
        let c = cstr(name)?;
        // SAFETY: zeroed `stat` is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is NUL-terminated, the fd is live, `st` is writable.
        check(unsafe {
            libc::fstatat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        })?;
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFDIR => Kind::Dir,
            libc::S_IFREG => Kind::File,
            libc::S_IFLNK => Kind::Symlink,
            _ => Kind::Other,
        };
        // `mode_t` is u16 on macOS and u32 on Linux.
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(st.st_mode) & 0o7777;
        Ok((kind, mode))
    }

    /// Entry names, without `.` and `..`.
    pub fn entries(&self) -> io::Result<Vec<OsString>> {
        // SAFETY: duplicating a live fd; the copy is handed to fdopendir.
        let fd = check(unsafe { libc::dup(self.0.as_raw_fd()) })?;
        // SAFETY: `fd` is a fresh directory fd that fdopendir takes ownership of.
        let dirp = unsafe { libc::fdopendir(fd) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            // SAFETY: fdopendir failed, so `fd` is still ours to close.
            unsafe { libc::close(fd) };
            return Err(e);
        }
        // SAFETY: `dirp` is a live DIR*; the dup shares the offset, so rewind.
        unsafe { libc::rewinddir(dirp) };
        let mut out = Vec::new();
        loop {
            // SAFETY: `dirp` is live until closedir below.
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: readdir returned a valid dirent with a NUL-terminated name.
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                out.push(OsString::from_vec(name.to_vec()));
            }
        }
        // SAFETY: `dirp` is live and closed exactly once.
        unsafe { libc::closedir(dirp) };
        Ok(out)
    }

    pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
        self.file(name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
    }

    pub fn create_file(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        self.file(name, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, mode)
    }

    fn file(&self, name: &OsStr, flags: libc::c_int, mode: u32) -> io::Result<File> {
        plain(name)?;
        let c = cstr(name)?;
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `c` is NUL-terminated and the fd is live.
        let fd = check(unsafe {
            libc::openat(self.0.as_raw_fd(), c.as_ptr(), flags, mode as libc::c_uint)
        })?;
        // SAFETY: `fd` was just returned by openat and nothing else owns it.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub fn readlink(&self, name: &OsStr) -> io::Result<OsString> {
        plain(name)?;
        let c = cstr(name)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: `buf` is writable for its length; `c` is NUL-terminated.
        let n = unsafe {
            libc::readlinkat(
                self.0.as_raw_fd(),
                c.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        buf.truncate(n as usize);
        Ok(OsString::from_vec(buf))
    }

    /// Put a symlink to `target` at `name`, replacing a non-directory there.
    pub fn symlink(&self, target: &OsStr, name: &OsStr) -> io::Result<()> {
        plain(name)?;
        let c = cstr(name)?;
        match self.lstat(name) {
            Ok((Kind::Dir, _)) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to replace directory {}", name.to_string_lossy()),
                ));
            }
            // SAFETY: `c` is NUL-terminated and the fd is live.
            Ok(_) => {
                check(unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) }).map(drop)?
            }
            Err(_) => {}
        }
        let t = cstr(target)?;
        // SAFETY: both strings are NUL-terminated and the fd is live.
        check(unsafe { libc::symlinkat(t.as_ptr(), self.0.as_raw_fd(), c.as_ptr()) }).map(drop)
    }
}

/// The open directory holding `path`, and `path`'s last component.
pub fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} has no parent directory", path.display()),
        )),
    }
}

#[cfg(test)]
pub type Hook = Box<dyn FnMut(&OsStr)>;

#[cfg(test)]
thread_local! {
    /// Called with each directory name just before it is opened, so tests can
    /// race a swap into the copy.
    pub static BEFORE_OPEN: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
}

fn before_open(_name: &OsStr) {
    #[cfg(test)]
    BEFORE_OPEN.with(|h| {
        if let Some(f) = h.borrow_mut().as_mut() {
            f(_name)
        }
    });
}

/// Copy entry `name` of `from` to entry `as_name` of `into`, never following
/// a symlink on either side. Symlinks are recreated as symlinks; sockets,
/// fifos and devices are skipped. Returns files copied.
pub fn copy(from: &Dir, name: &OsStr, into: &Dir, as_name: &OsStr) -> io::Result<u64> {
    let (kind, mode) = from.lstat(name)?;
    match kind {
        Kind::Symlink => {
            into.symlink(&from.readlink(name)?, as_name)?;
            Ok(1)
        }
        Kind::Dir => {
            before_open(name);
            let src = from.open_dir(name)?;
            let dest = into.create_dir(as_name)?;
            let mut n = 0;
            for entry in src.entries()? {
                n += copy(&src, &entry, &dest, &entry)?;
            }
            Ok(n)
        }
        Kind::File => {
            let mut src = from.open_file(name)?;
            let mut dest = into.create_file(as_name, mode)?;
            io::copy(&mut src, &mut dest)?;
            use std::os::unix::fs::PermissionsExt;
            dest.set_permissions(std::fs::Permissions::from_mode(mode))?;
            Ok(1)
        }
        Kind::Other => Ok(0),
    }
}
