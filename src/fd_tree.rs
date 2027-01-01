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

const FILE_MODE_MASK: u32 = 0o777;
const DIR_MODE_MASK: u32 = 0o1777;

const MAX_DEPTH: usize = 256;

fn errno_location() -> *mut libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        libc::__error()
    }
}

fn fstat(fd: libc::c_int) -> io::Result<libc::stat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::fstat(fd, &mut st) })?;
    Ok(st)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File,
    Symlink,
    Other,
}

pub struct Dir(OwnedFd);

impl Dir {
    fn open_raw(base: libc::c_int, name: &OsStr) -> io::Result<Self> {
        let c = cstr(name)?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = check(unsafe { libc::openat(base, c.as_ptr(), flags) })?;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn open(path: &Path) -> io::Result<Self> {
        let mut dir = Self::open_raw(libc::AT_FDCWD, OsStr::new("/"))?;
        for n in names(path)? {
            dir = dir.open_dir(n)?;
        }
        Ok(dir)
    }

    pub fn open_trusted(path: &Path) -> io::Result<Self> {
        let c = cstr(path.as_os_str())?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
        let fd = check(unsafe { libc::openat(libc::AT_FDCWD, c.as_ptr(), flags) })?;
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
        plain(name)?;
        Self::open_raw(self.0.as_raw_fd(), name)
    }

    fn dev(&self) -> io::Result<u64> {
        #[allow(clippy::unnecessary_cast)]
        Ok(fstat(self.0.as_raw_fd())?.st_dev as u64)
    }

    fn open_dir_same_fs(&self, name: &OsStr) -> io::Result<Self> {
        plain(name)?;
        #[cfg(target_os = "linux")]
        if let Some(r) = self.openat2_dir(name) {
            return r;
        }
        let child = self.open_dir(name)?;
        if child.dev()? != self.dev()? {
            return Err(io::Error::other(format!(
                "{} is a mount point; a copy never crosses into another filesystem",
                name.to_string_lossy()
            )));
        }
        Ok(child)
    }

    #[cfg(target_os = "linux")]
    fn openat2_dir(&self, name: &OsStr) -> Option<io::Result<Self>> {
        let c = match cstr(name) {
            Ok(c) => c,
            Err(e) => return Some(Err(e)),
        };
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags =
            (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                self.0.as_raw_fd(),
                c.as_ptr(),
                &how as *const libc::open_how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            let e = io::Error::last_os_error();
            return match e.raw_os_error() {
                Some(libc::ENOSYS) | Some(libc::EPERM) => None,
                _ => Some(Err(e)),
            };
        }
        Some(Ok(Self(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })))
    }

    pub fn create_dir(&self, name: &OsStr) -> io::Result<Self> {
        plain(name)?;
        let c = cstr(name)?;
        let rc = unsafe { libc::mkdirat(self.0.as_raw_fd(), c.as_ptr(), 0o700) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::AlreadyExists {
                return Err(e);
            }
        }
        self.open_dir(name)
    }

    fn create_dir_same_fs(&self, name: &OsStr) -> io::Result<Self> {
        drop(self.create_dir(name)?);
        self.open_dir_same_fs(name)
    }

    pub fn lstat(&self, name: &OsStr) -> io::Result<(Kind, u32)> {
        plain(name)?;
        let c = cstr(name)?;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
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
        #[allow(clippy::useless_conversion)]
        let mode = u32::from(st.st_mode) & 0o7777;
        Ok((kind, mode))
    }

    pub fn entries(&self) -> io::Result<Vec<OsString>> {
        let fd = check(unsafe { libc::dup(self.0.as_raw_fd()) })?;
        let dirp = unsafe { libc::fdopendir(fd) };
        if dirp.is_null() {
            let e = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(e);
        }
        unsafe { libc::rewinddir(dirp) };
        let mut out = Vec::new();
        let failed = loop {
            unsafe { *errno_location() = 0 };
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                let errno = unsafe { *errno_location() };
                break (errno != 0).then(|| io::Error::from_raw_os_error(errno));
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
            if name != b"." && name != b".." {
                out.push(OsString::from_vec(name.to_vec()));
            }
        };
        unsafe { libc::closedir(dirp) };
        match failed {
            Some(e) => Err(e),
            None => Ok(out),
        }
    }

    pub fn open_file(&self, name: &OsStr) -> io::Result<File> {
        let file = self.file(name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        if fstat(file.as_raw_fd())?.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(io::Error::other(format!(
                "{} is not a regular file",
                name.to_string_lossy()
            )));
        }
        Ok(file)
    }

    fn set_mode(&self, mode: u32) -> io::Result<()> {
        check(unsafe { libc::fchmod(self.0.as_raw_fd(), mode as libc::mode_t) }).map(drop)
    }

    pub fn create_file(&self, name: &OsStr, mode: u32) -> io::Result<File> {
        plain(name)?;
        let c = cstr(name)?;
        match self.lstat(name) {
            Ok((Kind::Dir, _)) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to replace directory {}", name.to_string_lossy()),
                ));
            }
            Ok(_) => {
                check(unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) }).map(drop)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let file = self.file(name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, mode)?;
        let st = fstat(file.as_raw_fd())?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_nlink != 1 {
            return Err(io::Error::other(format!(
                "{} is not a fresh regular file",
                name.to_string_lossy()
            )));
        }
        Ok(file)
    }

    fn file(&self, name: &OsStr, flags: libc::c_int, mode: u32) -> io::Result<File> {
        plain(name)?;
        let c = cstr(name)?;
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let fd = check(unsafe {
            libc::openat(self.0.as_raw_fd(), c.as_ptr(), flags, mode as libc::c_uint)
        })?;
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    pub fn readlink(&self, name: &OsStr) -> io::Result<OsString> {
        plain(name)?;
        let c = cstr(name)?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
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
            Ok(_) => {
                check(unsafe { libc::unlinkat(self.0.as_raw_fd(), c.as_ptr(), 0) }).map(drop)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let t = cstr(target)?;
        check(unsafe { libc::symlinkat(t.as_ptr(), self.0.as_raw_fd(), c.as_ptr()) }).map(drop)
    }
}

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

pub fn copy(from: &Dir, name: &OsStr, into: &Dir, as_name: &OsStr) -> io::Result<u64> {
    copy_at(from, name, into, as_name, 0, MAX_DEPTH)
}

fn copy_at(
    from: &Dir,
    name: &OsStr,
    into: &Dir,
    as_name: &OsStr,
    depth: usize,
    max_depth: usize,
) -> io::Result<u64> {
    let (kind, mode) = from.lstat(name)?;
    match kind {
        Kind::Symlink => {
            into.symlink(&from.readlink(name)?, as_name)?;
            Ok(1)
        }
        Kind::Dir => {
            if depth >= max_depth {
                return Err(io::Error::other(format!(
                    "{} is nested more than {max_depth} directories deep",
                    name.to_string_lossy()
                )));
            }
            before_open(name);
            let (src, dest) = if depth == 0 {
                (from.open_dir(name)?, into.create_dir(as_name)?)
            } else {
                (
                    from.open_dir_same_fs(name)?,
                    into.create_dir_same_fs(as_name)?,
                )
            };
            let mut n = 0;
            for entry in src.entries()? {
                n += copy_at(&src, &entry, &dest, &entry, depth + 1, max_depth)?;
            }
            dest.set_mode(mode & DIR_MODE_MASK)?;
            Ok(n)
        }
        Kind::File => {
            let mode = mode & FILE_MODE_MASK;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("fd-tree-{name}-{}", std::process::id()));
        if d.exists() {
            std::fs::remove_dir_all(&d).unwrap();
        }
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_fifo_at_the_destination_is_replaced_not_written_into() {
        let d = scratch("fifo");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("dest")).unwrap();
        std::fs::write(d.join("src/f"), "new").unwrap();
        let fifo = CString::new(d.join("dest/f").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let (src, dest) = (
            Dir::open(&d.join("src")).unwrap(),
            Dir::open(&d.join("dest")).unwrap(),
        );
        copy(&src, OsStr::new("f"), &dest, OsStr::new("f")).unwrap();
        let meta = std::fs::symlink_metadata(d.join("dest/f")).unwrap();
        assert!(meta.is_file());
        assert_eq!(std::fs::read_to_string(d.join("dest/f")).unwrap(), "new");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_hardlink_at_the_destination_never_changes_its_other_name() {
        let d = scratch("hardlink");
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("dest")).unwrap();
        std::fs::write(d.join("src/f"), "new").unwrap();
        std::fs::write(d.join("outside"), "keep").unwrap();
        std::fs::hard_link(d.join("outside"), d.join("dest/f")).unwrap();
        let (src, dest) = (
            Dir::open(&d.join("src")).unwrap(),
            Dir::open(&d.join("dest")).unwrap(),
        );
        copy(&src, OsStr::new("f"), &dest, OsStr::new("f")).unwrap();
        assert_eq!(std::fs::read_to_string(d.join("outside")).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(d.join("dest/f")).unwrap(), "new");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn copied_modes_drop_setuid_setgid_and_keep_directory_modes() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("modes");
        std::fs::create_dir_all(d.join("src/dir")).unwrap();
        std::fs::create_dir_all(d.join("dest")).unwrap();
        std::fs::write(d.join("src/dir/suid"), "x").unwrap();
        std::fs::set_permissions(
            d.join("src/dir/suid"),
            std::fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        std::fs::set_permissions(d.join("src/dir"), std::fs::Permissions::from_mode(0o2750))
            .unwrap();
        let (src, dest) = (
            Dir::open(&d.join("src")).unwrap(),
            Dir::open(&d.join("dest")).unwrap(),
        );
        copy(&src, OsStr::new("dir"), &dest, OsStr::new("dir")).unwrap();
        let mode = |p: &str| {
            std::fs::symlink_metadata(d.join(p))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("dest/dir/suid"), 0o755);
        assert_eq!(mode("dest/dir"), 0o750);
        std::fs::set_permissions(d.join("src/dir"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_fifo_source_is_never_read_as_a_file() {
        let d = scratch("fifo-src");
        let fifo = CString::new(d.join("p").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(Dir::open(&d).unwrap().open_file(OsStr::new("p")).is_err());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn nesting_past_the_depth_cap_is_refused() {
        let d = scratch("depth");
        std::fs::create_dir_all(d.join("src/a/b/c")).unwrap();
        std::fs::create_dir_all(d.join("dest")).unwrap();
        let (src, dest) = (
            Dir::open(&d.join("src")).unwrap(),
            Dir::open(&d.join("dest")).unwrap(),
        );
        let e = copy_at(&src, OsStr::new("a"), &dest, OsStr::new("a"), 0, 2).unwrap_err();
        assert!(e.to_string().contains("more than 2"), "{e}");
        assert!(copy_at(&src, OsStr::new("a"), &dest, OsStr::new("a"), 0, 3).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn entries_lists_every_name_but_dot_entries() {
        let d = scratch("entries");
        for n in ["a", "b", "c"] {
            std::fs::write(d.join(n), "").unwrap();
        }
        let mut names = Dir::open(&d).unwrap().entries().unwrap();
        names.sort();
        assert_eq!(names, ["a", "b", "c"]);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_same_filesystem_is_not_a_mount_crossing() {
        let d = scratch("samefs");
        std::fs::create_dir_all(d.join("sub")).unwrap();
        assert!(
            Dir::open(&d)
                .unwrap()
                .open_dir_same_fs(OsStr::new("sub"))
                .is_ok()
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
