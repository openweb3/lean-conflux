// Copyright 2021 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

//! A log file that is rotated by size, with old files compressed by gzip.

use chrono::Utc;
use flate2::{write::GzEncoder, Compression};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    thread::{self, JoinHandle},
    time::Duration,
};

/// The shape of the time in a rotated name, where `0` stands for any digit.
const TIME_SHAPE: &[u8] = b"-0000-00-00-00-00-00-000";

/// Writes lines to `<stem><ext>`. A full file is renamed to
/// `<stem>-<UTC time><ext>` and then compressed to `<stem>-<UTC time><ext>.gz`
/// in the background.
pub(crate) struct RollingFile {
    path: PathBuf,
    /// `None` if the file could not be reopened after a rotation. The next
    /// write tries again.
    file: Option<File>,
    size: u64,
    max_size: u64,
    /// The number of files to keep, including the one being written.
    max_files: usize,
    /// Names of the rotated files without `.gz`. They sort by time.
    rotated: BTreeSet<String>,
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
            size: 0,
            max_size,
            max_files,
            rotated: BTreeSet::new(),
            compression: None,
        };
        this.reopen()?;
        this.rotated = this.find_rotated()?;
        Ok(this)
    }

    pub(crate) fn write_line(&mut self, line: &str) -> io::Result<()> {
        if self.file.is_none() {
            self.reopen()?;
        }
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        self.file.as_mut().expect("opened above").write_all(&buf)?;
        self.size += buf.len() as u64;

        if self.size >= self.max_size {
            self.rotate()?;
        }
        Ok(())
    }

    fn reopen(&mut self) -> io::Result<()> {
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(&self.path)?;
        self.size = file.metadata()?.len();
        self.file = Some(file);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        // At most one compression runs at a time, and none while old files are
        // removed below.
        self.wait_for_compression();

        // Windows cannot rename an open file.
        self.file = None;
        let name = self.unused_rotated_name();
        let rotated_path = self.path.with_file_name(&name);
        fs::rename(&self.path, &rotated_path)?;
        self.rotated.insert(name);
        self.remove_old_files();
        if rotated_path.exists() {
            self.compression =
                Some(thread::spawn(move || compress(&rotated_path)));
        }
        self.reopen()
    }

    fn wait_for_compression(&mut self) {
        if let Some(handle) = self.compression.take() {
            let _ = handle.join();
        }
    }

    fn remove_old_files(&mut self) {
        while self.rotated.len() >= self.max_files {
            let Some(name) = self.rotated.pop_first() else {
                break;
            };
            let path = self.path.with_file_name(name);
            for path in [gz_path(&path), path] {
                match fs::remove_file(&path) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        eprintln!("Unable to remove old log {path:?}: {e}")
                    }
                    _ => {}
                }
            }
        }
    }

    fn unused_rotated_name(&self) -> String {
        let (stem, ext) = self.stem_and_ext();
        loop {
            let time = Utc::now().format("%Y-%m-%d-%H-%M-%S-%3f");
            let name = format!("{stem}-{time}{ext}");
            let path = self.path.with_file_name(&name);
            if !path.exists() && !gz_path(&path).exists() {
                return name;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Finds the files that were rotated before a restart.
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
            let name = name.strip_suffix(".gz").unwrap_or(&name);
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

fn gz_path(path: &Path) -> PathBuf {
    let mut path = path.as_os_str().to_owned();
    path.push(".gz");
    path.into()
}

/// Replaces `path` with a compressed copy, or keeps it if that fails.
fn compress(path: &Path) {
    let gz_path = gz_path(path);
    let result = (|| {
        let mut source = File::open(path)?;
        let mut encoder =
            GzEncoder::new(File::create(&gz_path)?, Compression::default());
        io::copy(&mut source, &mut encoder)?;
        encoder.finish()?.sync_all()
    })();
    let result = match result {
        Ok(()) => fs::remove_file(path),
        Err(e) => {
            let _ = fs::remove_file(&gz_path);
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
            log.write_line(&format!("line {i:04}")).unwrap();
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
        assert!(log.write_line("line 0000").is_err());
        assert!(log.write_line("line 0001").is_err());

        fs::create_dir(&logs).unwrap();
        log.write_line("short").unwrap();
        assert_eq!(contents(&logs), "short\n");
    }
}
