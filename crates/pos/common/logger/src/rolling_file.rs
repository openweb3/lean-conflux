// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! A log file that is rotated by size, with old files compressed by gzip.

use chrono::Utc;
use flate2::{write::GzEncoder, Compression};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions, Permissions},
    io::{self, Write},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::Duration,
};

/// The shape of the time in a rotated name, where `0` stands for any digit.
const TIME_SHAPE: &[u8] = b"-0000-00-00-00-00-00-000";
/// The suffix of a compressed file.
const GZ: &str = ".gz";
/// The suffix of a file that is being compressed.
const TMP: &str = ".gz.tmp";

/// Writes to `<stem><ext>`. A full file is renamed to
/// `<stem>-<UTC time><ext>` and then compressed to `<stem>-<UTC time><ext>.gz`
/// in the background. New files get the permissions of the full one.
pub(crate) struct RollingFile {
    path: PathBuf,
    /// `None` if the file could not be reopened after a rotation. The next
    /// write tries again.
    file: Option<File>,
    /// The permissions of the last full file.
    permissions: Option<Permissions>,
    size: u64,
    max_size: u64,
    /// The number of files to keep, including the one being written.
    max_files: usize,
    compression: Option<JoinHandle<()>>,
}

impl RollingFile {
    pub(crate) fn open(
        path: PathBuf, max_files: usize, max_size: u64,
    ) -> io::Result<Self> {
        if max_files == 0 || max_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the number and the size of log files must not be zero",
            ));
        }
        let mut this = Self {
            path,
            file: None,
            permissions: None,
            size: 0,
            max_size,
            max_files,
            compression: None,
        };
        this.reopen()?;
        this.remove_old_files();
        Ok(this)
    }

    /// Writes one or more whole lines.
    pub(crate) fn write(&mut self, lines: &[u8]) -> io::Result<()> {
        if self.file.is_none() {
            self.reopen()?;
        }
        self.file.as_mut().expect("opened above").write_all(lines)?;
        self.size += lines.len() as u64;

        if self.size >= self.max_size {
            self.rotate()?;
        }
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<()> {
        let existing = OpenOptions::new().append(true).open(&self.path);
        let file = match existing {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create(&self.path, self.permissions.as_ref())?
            }
            existing => existing?,
        };
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        // At most one compression runs at a time, and none while old files are
        // removed below.
        self.wait_for_compression();

        // Windows cannot rename an open file, so close it first.
        if let Some(file) = self.file.take() {
            self.permissions = Some(file.metadata()?.permissions());
        }
        let rotated_path = self.unused_rotated_path();
        fs::rename(&self.path, &rotated_path)?;
        self.remove_old_files();
        if rotated_path.exists() {
            self.compression = thread::Builder::new()
                .spawn(move || compress(&rotated_path))
                .inspect_err(|e| eprintln!("Unable to compress old log: {e}"))
                .ok();
        }
        self.reopen()
    }

    fn wait_for_compression(&mut self) {
        if let Some(handle) = self.compression.take() {
            let _ = handle.join();
        }
    }

    /// Removes the oldest files above the limit. What cannot be removed now is
    /// found again after the next rotation.
    fn remove_old_files(&self) {
        let rotated = match self.find_rotated() {
            Ok(rotated) => rotated,
            Err(e) => {
                eprintln!("Unable to list old logs of {:?}: {e}", self.path);
                return;
            }
        };
        let excess = (rotated.len() + 1).saturating_sub(self.max_files);
        for name in rotated.iter().take(excess) {
            let path = self.path.with_file_name(name);
            for path in [with_suffix(&path, TMP), with_suffix(&path, GZ), path]
            {
                match fs::remove_file(&path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        eprintln!("Unable to remove old log {path:?}: {e}")
                    }
                    _ => {}
                }
            }
        }
    }

    fn unused_rotated_path(&self) -> PathBuf {
        let (stem, ext) = self.stem_and_ext();
        loop {
            let time = Utc::now().format("%Y-%m-%d-%H-%M-%S-%3f");
            let path = self.path.with_file_name(format!("{stem}-{time}{ext}"));
            if !path.exists() && !with_suffix(&path, GZ).exists() {
                return path;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// The names of all rotated files without the suffix of the compressed
    /// form. They sort by time.
    fn find_rotated(&self) -> io::Result<BTreeSet<String>> {
        let (stem, ext) = self.stem_and_ext();
        let dir = match self.path.parent() {
            Some(dir) if dir != Path::new("") => dir,
            _ => Path::new("."),
        };
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let name = name
                .strip_suffix(GZ)
                .or_else(|| name.strip_suffix(TMP))
                .unwrap_or(&name);
            let is_rotated = name
                .strip_prefix(&stem)
                .and_then(|rest| rest.strip_suffix(&ext))
                .is_some_and(is_time);
            if is_rotated && entry.file_type()?.is_file() {
                names.insert(name.to_owned());
            }
        }
        Ok(names)
    }

    /// The parts of the file name before and from the last dot.
    fn stem_and_ext(&self) -> (String, String) {
        let name = self.path.file_name().unwrap_or_default().to_string_lossy();
        let (stem, ext) = name.split_at(name.rfind('.').unwrap_or(name.len()));
        (stem.to_owned(), ext.to_owned())
    }
}

impl Drop for RollingFile {
    fn drop(&mut self) { self.wait_for_compression() }
}

fn is_time(text: &str) -> bool {
    text.len() == TIME_SHAPE.len()
        && text.bytes().zip(TIME_SHAPE).all(|(byte, shape)| {
            if *shape == b'0' {
                byte.is_ascii_digit()
            } else {
                byte == *shape
            }
        })
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

/// Creates a new file with the given permissions, or the default ones. Fails if
/// it exists, so that the log never goes into a file made by someone else.
fn create(path: &Path, permissions: Option<&Permissions>) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.append(true).create_new(true);
    let Some(permissions) = permissions else {
        return options.open(path);
    };
    // The file must not be readable by others even for a moment.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(permissions.mode() & 0o777);
    }
    let file = options.open(path)?;
    // The mode above is limited by the umask.
    file.set_permissions(permissions.clone())?;
    Ok(file)
}

/// Replaces `path` with a compressed copy, or keeps it if that fails.
fn compress(path: &Path) {
    let tmp_path = with_suffix(path, TMP);
    let result = File::open(path).and_then(|source| {
        let permissions = source.metadata()?.permissions();
        Ok((source, create(&tmp_path, Some(&permissions))?))
    });
    let (mut source, target) = match result {
        Ok(files) => files,
        Err(e) => {
            eprintln!("Unable to compress log file {path:?}: {e}");
            return;
        }
    };
    let result = (|| {
        let mut encoder = GzEncoder::new(target, Compression::default());
        io::copy(&mut source, &mut encoder)?;
        encoder.finish()?.sync_all()?;
        // Only a complete file may get the final name.
        fs::rename(&tmp_path, with_suffix(path, GZ))
    })();
    let result = match result {
        Ok(()) => fs::remove_file(path),
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            Err(e)
        }
    };
    if let Err(e) = result {
        eprintln!("Unable to compress log file {path:?}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// Reads all logs, oldest first.
    fn contents(dir: &Path) -> String {
        let mut text = String::new();
        for name in names(dir) {
            let mut file = File::open(dir.join(&name)).unwrap();
            if name.ends_with(".gz") {
                GzDecoder::new(file).read_to_string(&mut text).unwrap();
            } else {
                file.read_to_string(&mut text).unwrap();
            }
        }
        text
    }

    fn write(path: &Path, max_files: usize, lines: std::ops::Range<usize>) {
        let mut log =
            RollingFile::open(path.to_owned(), max_files, 100).unwrap();
        for i in lines {
            log.write(format!("line {i:04}\n").as_bytes()).unwrap();
        }
    }

    fn lines(range: std::ops::Range<usize>) -> String {
        range.map(|i| format!("line {i:04}\n")).collect()
    }

    #[test]
    fn rotates_without_losing_lines() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("pos.log"), 100, 0..95);

        // Each full file has 10 lines of 10 bytes.
        let names = names(dir.path());
        assert_eq!(names.len(), 10);
        assert_eq!(names.last().unwrap(), "pos.log");
        for name in &names[..9] {
            let time = name
                .strip_prefix("pos")
                .and_then(|n| n.strip_suffix(".log.gz"))
                .unwrap();
            assert!(is_time(time), "{name}");
        }
        assert_eq!(contents(dir.path()), lines(0..95));
    }

    #[test]
    fn keeps_the_newest_files_also_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pos.log");
        write(&path, 3, 0..55);
        assert_eq!(contents(dir.path()), lines(30..55));

        write(&path, 3, 55..75);
        assert_eq!(names(dir.path()).len(), 3);
        assert_eq!(contents(dir.path()), lines(50..75));
    }

    #[test]
    fn can_keep_only_the_current_file() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("pos.log"), 1, 0..25);
        assert_eq!(names(dir.path()), ["pos.log"]);
        assert_eq!(contents(dir.path()), lines(20..25));
    }

    #[test]
    fn leaves_other_files_alone() {
        let dir = tempfile::tempdir().unwrap();
        let others = [
            "other-2020-01-01-00-00-00-000.log.gz",
            "pos-2020-01-01-00-00-00-000.txt",
            "pos-2020-01-01-00-00-00.log",
            "pos-backup.log",
            "pos-old-2020-01-01-00-00-00-000.log",
        ];
        for name in others {
            fs::write(dir.path().join(name), "").unwrap();
        }
        fs::write(dir.path().join("pos-2020-01-01-00-00-00-000.log"), "")
            .unwrap();

        write(&dir.path().join("pos.log"), 1, 0..10);
        let mut expected = others.to_vec();
        expected.push("pos.log");
        assert_eq!(names(dir.path()), expected);
    }

    #[test]
    fn rejects_zero_limits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pos.log");
        assert!(RollingFile::open(path.clone(), 0, 100).is_err());
        assert!(RollingFile::open(path, 3, 0).is_err());
    }

    #[test]
    #[cfg(unix)]
    fn recovers_when_rotation_fails() {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir(&logs).unwrap();
        let mut log = RollingFile::open(logs.join("pos.log"), 3, 10).unwrap();

        // The open file is still writable, but it cannot be renamed.
        fs::rename(&logs, dir.path().join("moved")).unwrap();
        assert!(log.write(b"line 0000\n").is_err());
        assert!(log.write(b"line 0001\n").is_err());

        fs::create_dir(&logs).unwrap();
        log.write(b"short\n").unwrap();
        assert_eq!(contents(&logs), "short\n");
    }

    #[test]
    fn applies_a_lower_limit_on_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pos.log");
        write(&path, 5, 0..45);
        // Left behind by a process that stopped while compressing.
        let tmp = format!("{}.tmp", names(dir.path())[0]);
        fs::write(dir.path().join(tmp), "").unwrap();

        write(&path, 2, 0..0);
        assert_eq!(names(dir.path()).len(), 2);
        assert_eq!(contents(dir.path()), lines(30..45));
    }

    #[test]
    #[cfg(unix)]
    fn keeps_the_permissions() {
        use std::os::unix::fs::PermissionsExt;

        for mode in [0o600, 0o664] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pos.log");
            fs::write(&path, "").unwrap();
            fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();

            write(&path, 3, 0..25);
            let names = names(dir.path());
            assert_eq!(names.len(), 3);
            for name in names {
                let metadata = fs::metadata(dir.path().join(name)).unwrap();
                assert_eq!(metadata.permissions().mode() & 0o777, mode);
            }
        }
    }

    #[test]
    #[cfg(unix)]
    fn works_without_permission_to_list_the_directory() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let set_mode = |mode| {
            fs::set_permissions(dir.path(), Permissions::from_mode(mode))
                .unwrap()
        };
        set_mode(0o300);
        if fs::read_dir(dir.path()).is_ok() {
            // Root is not limited by the mode.
            return;
        }
        write(&dir.path().join("pos.log"), 2, 0..25);
        set_mode(0o700);
        assert_eq!(contents(dir.path()), lines(0..25));
    }
}
