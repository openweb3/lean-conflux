// Copyright 2015-2018 Parity Technologies (UK) Ltd.
// This file is part of Parity.

// Parity is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// Parity is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with Parity.  If not, see <http://www.gnu.org/licenses/>.

// Copyright 2019 Conflux Foundation. All rights reserved.
// Conflux is free software and distributed under GNU General Public License.
// See http://www.gnu.org/licenses/

use std::{
    cmp,
    collections::HashMap,
    error, fs, io, mem,
    path::Path,
    result,
    sync::atomic::{AtomicBool, Ordering},
};

use parking_lot::{Mutex, MutexGuard, RwLock};
use rocksdb::{
    BlockBasedOptions, Cache, ChecksumType, ColumnFamily,
    ColumnFamilyDescriptor, CompactOptions, DBCompressionType,
    DataBlockIndexType, ErrorKind, Options, ReadOptions, WriteBatch,
    WriteOptions, DB, DEFAULT_COLUMN_FAMILY_NAME,
};

use kvdb::{DBKey, DBOp, DBTransaction, DBValue, KeyValueDB};
use log::warn;

use malloc_size_of::{MallocSizeOf, MallocSizeOfOps};
use malloc_size_of_derive::MallocSizeOf as MallocSizeOfDerive;
#[cfg(target_os = "linux")]
use regex::Regex;
#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;

type DBError = rocksdb::Error;

/// The table options that every column family must start from.
///
/// They select a file format that RocksDB 6.4 can read, which Conflux used
/// before. With the default format a node cannot go back to an older release.
/// That would already happen when a database is opened, because RocksDB then
/// writes the contents of the log to new files.
///
/// Note that `Options::optimize_for_point_lookup` replaces the table options,
/// so it must not be used.
pub fn table_options() -> BlockBasedOptions {
    let mut opts = BlockBasedOptions::default();
    opts.set_format_version(4);
    opts.set_checksum_type(ChecksumType::CRC32c);
    // The default of RocksDB 6.4. Now it is 32 MB for each column family.
    opts.set_block_cache(&Cache::new_lru_cache(8 * MB));
    opts
}

fn other_io_err<E>(e: E) -> io::Error
where E: Into<Box<dyn error::Error + Send + Sync>> {
    io::Error::new(io::ErrorKind::Other, e)
}

const KB: usize = 1024;
const MB: usize = 1024 * KB;
const DB_DEFAULT_MEMORY_BUDGET_MB: usize = 128;

#[derive(MallocSizeOfDerive)]
enum KeyState {
    Insert(DBValue),
    Delete,
}

/// Compaction profile for the database settings
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct CompactionProfile {
    /// L0-L1 target file size
    pub initial_file_size: u64,
    /// block size
    pub block_size: usize,
    /// rate limiter for background flushes and compactions, bytes/sec, if any
    pub write_rate_limit: Option<u64>,
}

impl Default for CompactionProfile {
    /// Default profile suitable for most storage
    fn default() -> CompactionProfile { CompactionProfile::ssd() }
}

/// Given output of df command return Linux rotational flag file path.
#[cfg(target_os = "linux")]
pub fn rotational_from_df_output(df_out: Vec<u8>) -> Option<PathBuf> {
    use std::str;
    str::from_utf8(df_out.as_slice())
        .ok()
        // Get the drive name.
        .and_then(|df_str| {
            Regex::new(r"/dev/(sd[:alpha:]{1,2})")
                .ok()
                .and_then(|re| re.captures(df_str))
                .and_then(|captures| captures.get(1))
        })
        // Generate path e.g. /sys/block/sda/queue/rotational
        .map(|drive_path| {
            let mut p = PathBuf::from("/sys/block");
            p.push(drive_path.as_str());
            p.push("queue/rotational");
            p
        })
}

impl CompactionProfile {
    /// Attempt to determine the best profile automatically, only Linux for now.
    #[cfg(target_os = "linux")]
    pub fn auto(db_path: &Path) -> CompactionProfile {
        use std::io::Read;
        let hdd_check_file = db_path
            .to_str()
            .and_then(|path_str| Command::new("df").arg(path_str).output().ok())
            .and_then(|df_res| match df_res.status.success() {
                true => Some(df_res.stdout),
                false => None,
            })
            .and_then(rotational_from_df_output);
        // Read out the file and match compaction profile.
        if let Some(hdd_check) = hdd_check_file {
            if let Ok(mut file) = File::open(hdd_check.as_path()) {
                let mut buffer = [0; 1];
                if file.read_exact(&mut buffer).is_ok() {
                    // 0 means not rotational.
                    if buffer == [48] {
                        return Self::ssd();
                    }
                    // 1 means rotational.
                    if buffer == [49] {
                        return Self::hdd();
                    }
                }
            }
        }
        // Fallback if drive type was not determined.
        Self::default()
    }

    /// Just default for other platforms.
    #[cfg(not(target_os = "linux"))]
    pub fn auto(_db_path: &Path) -> CompactionProfile { Self::default() }

    /// Default profile suitable for SSD storage
    pub fn ssd() -> CompactionProfile {
        CompactionProfile {
            initial_file_size: 64 * MB as u64,
            block_size: 16 * KB,
            write_rate_limit: None,
        }
    }

    /// Slow HDD compaction profile
    pub fn hdd() -> CompactionProfile {
        CompactionProfile {
            initial_file_size: 256 * MB as u64,
            block_size: 64 * KB,
            write_rate_limit: Some(16 * MB as u64),
        }
    }
}

/// Database configuration
#[derive(Clone)]
pub struct DatabaseConfig {
    /// Max number of open files.
    pub max_open_files: i32,
    /// Memory budget (in MiB) used for setting block cache size, write buffer
    /// size.
    pub memory_budget: Option<usize>,
    /// Compaction profile
    pub compaction: CompactionProfile,
    /// Set number of columns
    pub columns: u32,
    /// Disable WAL if set to `true`
    pub disable_wal: bool,
}

impl DatabaseConfig {
    /// Create new `DatabaseConfig` with default parameters and specified set of
    /// columns. Note that cache sizes must be explicitly set.
    pub fn with_columns(columns: u32) -> Self {
        let mut config = Self::default();
        config.columns = columns;
        config
    }

    pub fn memory_budget(&self) -> usize {
        self.memory_budget.unwrap_or(DB_DEFAULT_MEMORY_BUDGET_MB) * MB
    }

    pub fn memory_budget_per_col(&self) -> usize {
        self.memory_budget() / self.columns as usize
    }

    pub fn memory_budget_mb(&self) -> usize {
        self.memory_budget.unwrap_or(DB_DEFAULT_MEMORY_BUDGET_MB)
    }
}

impl Default for DatabaseConfig {
    fn default() -> DatabaseConfig {
        DatabaseConfig {
            max_open_files: 512,
            memory_budget: None,
            compaction: CompactionProfile::default(),
            columns: 1,
            disable_wal: false,
        }
    }
}

struct DBAndColumns {
    db: DB,
    column_names: Vec<String>,
}

impl DBAndColumns {
    fn get_cf(&self, i: usize) -> &ColumnFamily {
        self.db
            .cf_handle(&self.column_names[i])
            .expect("the specified column name is correct; qed")
    }

    fn static_property_or_warn(&self, col: usize, prop: &str) -> Option<usize> {
        match self.db.property_int_value_cf(self.get_cf(col), prop) {
            Ok(Some(v)) => Some(v as usize),
            _ => {
                warn!("Cannot read expected static property of RocksDb database: {}", prop);
                None
            }
        }
    }
}

impl MallocSizeOf for DBAndColumns {
    fn size_of(&self, ops: &mut MallocSizeOfOps) -> usize {
        let mut total = MallocSizeOf::size_of(&self.column_names, ops)
            // we have at least one column always, so we can call property on it
            + self.static_property_or_warn(0, "rocksdb.block-cache-usage").unwrap_or(0);

        for v in 0..self.column_names.len() {
            total += self
                .static_property_or_warn(
                    v,
                    "rocksdb.estimate-table-readers-mem",
                )
                .unwrap_or(0);
            total += self
                .static_property_or_warn(v, "rocksdb.cur-size-all-mem-tables")
                .unwrap_or(0);
        }

        total
    }
}

// get column family configuration from database config.
fn col_config(config: &DatabaseConfig) -> Options {
    // The profile's `block_size` is not used. It never was in effect, because
    // the old code replaced the table options after setting it.
    let cache_size = config.memory_budget_mb() / 3 * MB;
    let mut table_opts = table_options();
    table_opts.set_block_cache(&Cache::new_lru_cache(cache_size));
    table_opts.set_bloom_filter(10.0, false);
    table_opts.set_data_block_index_type(DataBlockIndexType::BinaryAndHash);
    table_opts.set_data_block_hash_ratio(0.75);

    let mut opts = Options::default();

    opts.set_level_compaction_dynamic_level_bytes(true);
    opts.set_compression_per_level(&[
        DBCompressionType::None,
        DBCompressionType::None,
        DBCompressionType::Lz4,
        DBCompressionType::Lz4,
        DBCompressionType::Lz4,
        DBCompressionType::Zstd,
        DBCompressionType::Zstd,
    ]);
    opts.set_bottommost_compression_type(DBCompressionType::Zstd);
    opts.set_block_based_table_factory(&table_opts);
    opts.set_memtable_prefix_bloom_ratio(0.02);
    opts.set_memtable_whole_key_filtering(true);
    opts.optimize_level_style_compaction(config.memory_budget_per_col());
    opts.set_target_file_size_base(config.compaction.initial_file_size);
    opts.set_write_buffer_size(config.memory_budget_per_col() / 2);

    opts
}

/// Key-Value database.
#[derive(MallocSizeOfDerive)]
pub struct Database {
    db: RwLock<Option<DBAndColumns>>,
    #[ignore_malloc_size_of = "insignificant"]
    config: DatabaseConfig,
    path: String,
    #[ignore_malloc_size_of = "insignificant"]
    write_opts: WriteOptions,
    #[ignore_malloc_size_of = "insignificant"]
    read_opts: ReadOptions,
    // Dirty values added with `write_buffered`. Cleaned on `flush`.
    overlay: RwLock<Vec<HashMap<DBKey, KeyState>>>,
    // Values currently being flushed. Cleared when `flush` completes.
    flushing: RwLock<Vec<HashMap<DBKey, KeyState>>>,
    // Prevents concurrent flushes.
    // Value indicates if a flush is in progress.
    flushing_lock: Mutex<bool>,
    // Fast-path flag: true while `overlay` or `flushing` may contain entries.
    has_buffered: AtomicBool,
}

#[inline]
fn check_for_corruption<T, P: AsRef<Path>>(
    path: P, res: result::Result<T, DBError>,
) -> io::Result<T> {
    if let Err(ref s) = res {
        if is_corrupted(s) {
            warn!(
                "DB corrupted: {}. Repair will be triggered on next restart",
                s
            );
            let _ = fs::File::create(
                path.as_ref().join(Database::CORRUPTION_FILE_NAME),
            );
        }
    }

    res.map_err(other_io_err)
}

fn is_corrupted(err: &DBError) -> bool { err.kind() == ErrorKind::Corruption }

/// Generate the options for RocksDB, based on the given `DatabaseConfig`.
fn generate_options(config: &DatabaseConfig) -> Options {
    let mut opts = Options::default();

    // For the default column family, and for files written by a repair.
    opts.set_block_based_table_factory(&table_options());

    //TODO: rate_limiter_bytes_per_sec={} was removed

    opts.set_use_fsync(false);
    opts.create_if_missing(true);
    opts.set_max_open_files(config.max_open_files);
    opts.set_bytes_per_sync(1 * MB as u64);
    opts.set_keep_log_file_num(1);
    // Cap total live WAL size so cold column families (e.g. COL_MISC) are
    // flushed automatically instead of pinning gigabytes of obsolete `.log`
    // files across many column families.
    let max_total_wal_size = cmp::min(
        256 * MB as u64,
        cmp::max(1 * MB as u64, config.memory_budget() as u64),
    );
    opts.set_max_total_wal_size(max_total_wal_size);
    opts.increase_parallelism(cmp::max(1, num_cpus::get() as i32 / 2));
    opts.enable_statistics();
    opts.create_missing_column_families(true);

    opts
}

impl Database {
    const CORRUPTION_FILE_NAME: &'static str = "CORRUPTED";

    /// Open database with default settings.
    pub fn open_default(path: &str) -> io::Result<Database> {
        Database::open(&DatabaseConfig::default(), path)
    }

    /// Open database file. Creates if it does not exist.
    pub fn open(config: &DatabaseConfig, path: &str) -> io::Result<Database> {
        let opts = generate_options(config);

        // attempt database repair if it has been previously marked as corrupted
        let db_corrupted = Path::new(path).join(Database::CORRUPTION_FILE_NAME);
        if db_corrupted.exists() {
            warn!(
                "DB has been previously marked as corrupted, attempting repair"
            );
            DB::repair(&opts, path).map_err(other_io_err)?;
            fs::remove_file(db_corrupted)?;
        }

        let columns = config.columns as usize;
        if columns == 0 {
            return Err(other_io_err("columns number cannot be 0"));
        }

        let column_names: Vec<_> =
            (0..columns).map(|c| format!("col{}", c)).collect();
        let cf_descriptors = || {
            let default = (DEFAULT_COLUMN_FAMILY_NAME, opts.clone());
            column_names
                .iter()
                .map(|name| (name.as_str(), col_config(config)))
                .chain([default])
                .map(|(name, opts)| ColumnFamilyDescriptor::new(name, opts))
        };

        let mut write_opts = WriteOptions::default();
        write_opts.disable_wal(config.disable_wal);
        let mut read_opts = ReadOptions::default();
        read_opts.set_prefix_same_as_start(true);
        read_opts.set_verify_checksums(false);

        // This also creates the columns that do not exist yet. It fails if the
        // database has more columns than `config`. Do not repair it then: that
        // does not help, and it loses the data that is only in the WAL.
        let db = match DB::open_cf_descriptors(&opts, path, cf_descriptors()) {
            Ok(db) => db,
            Err(ref s) if is_corrupted(s) => {
                warn!("DB corrupted: {}, attempting repair", s);
                DB::repair(&opts, path).map_err(other_io_err)?;
                DB::open_cf_descriptors(&opts, path, cf_descriptors())
                    .map_err(other_io_err)?
            }
            Err(s) => return Err(other_io_err(s)),
        };
        let num_cols = column_names.len();
        Ok(Database {
            db: RwLock::new(Some(DBAndColumns { db, column_names })),
            config: config.clone(),
            overlay: RwLock::new(
                (0..=num_cols).map(|_| HashMap::new()).collect(),
            ),
            flushing: RwLock::new(
                (0..=num_cols).map(|_| HashMap::new()).collect(),
            ),
            flushing_lock: Mutex::new(false),
            has_buffered: AtomicBool::new(false),
            path: path.to_owned(),
            read_opts,
            write_opts,
        })
    }

    /// Helper to create new transaction for this database.
    pub fn transaction(&self) -> DBTransaction { DBTransaction::new() }

    /// Commit transaction to database.
    pub fn write_buffered(&self, tr: DBTransaction) {
        if tr.ops.is_empty() {
            return;
        }
        let mut overlay = self.overlay.write();
        let ops = tr.ops;
        for op in ops {
            match op {
                DBOp::Insert { col, key, value } => {
                    overlay[col as usize].insert(key, KeyState::Insert(value));
                }
                DBOp::Delete { col, key } => {
                    overlay[col as usize].insert(key, KeyState::Delete);
                }
                DBOp::DeletePrefix { .. } => {
                    unimplemented!("DeletePrefix is not supported")
                }
            }
        }
        self.has_buffered.store(true, Ordering::Release);
    }

    /// Commit buffered changes to database. Must be called under `flush_lock`
    fn write_flushing_with_lock(
        &self, _lock: &mut MutexGuard<'_, bool>,
    ) -> io::Result<()> {
        match *self.db.read() {
            Some(ref cfs) => {
                let mut batch = WriteBatch::default();
                {
                    let mut overlay = self.overlay.write();
                    let mut flushing = self.flushing.write();
                    if flushing.iter().all(|c| c.is_empty()) {
                        mem::swap(&mut *overlay, &mut *flushing);
                    } else {
                        // A previous flush failed and left pending ops in
                        // `flushing`. Merge newer `overlay` ops on top so no
                        // previously queued updates are lost or hidden.
                        for (col, col_overlay) in
                            overlay.iter_mut().enumerate()
                        {
                            if let Some(col_flushing) = flushing.get_mut(col) {
                                for (key, state) in col_overlay.drain() {
                                    col_flushing.insert(key, state);
                                }
                            }
                        }
                    }
                }
                {
                    for (c, column) in self.flushing.read().iter().enumerate() {
                        for (key, state) in column.iter() {
                            match *state {
                                KeyState::Delete => {
                                    let cf = cfs.get_cf(c);
                                    batch.delete_cf(cf, key);
                                }
                                KeyState::Insert(ref value) => {
                                    let cf = cfs.get_cf(c);
                                    batch.put_cf(cf, key, value);
                                }
                            }
                        }
                    }
                }

                check_for_corruption(
                    &self.path,
                    cfs.db.write_opt(batch, &self.write_opts),
                )?;

                {
                    let overlay = self.overlay.read();
                    let mut flushing = self.flushing.write();
                    for column in flushing.iter_mut() {
                        column.clear();
                        column.shrink_to_fit();
                    }
                    if overlay.iter().all(|c| c.is_empty()) {
                        self.has_buffered.store(false, Ordering::Release);
                    }
                }
                Ok(())
            }
            None => Err(other_io_err("Database is closed")),
        }
    }

    /// Trigger full range compaction on a single column family to reclaim
    /// tombstones after bulk deletions/freezing.
    ///
    /// RocksDB makes manual compactions exclusive by default, which holds back
    /// automatic compactions of the whole DB until they finish and can stall
    /// writes meanwhile, so that is turned off here.
    pub fn compact_column(&self, col: u32) -> io::Result<()> {
        match *self.db.read() {
            Some(ref cfs) => {
                let cf = cfs.get_cf(col as usize);
                let mut options = CompactOptions::default();
                options.set_exclusive_manual_compaction(false);
                cfs.db.compact_range_cf_opt(
                    cf,
                    None::<&[u8]>,
                    None::<&[u8]>,
                    &options,
                );
                Ok(())
            }
            None => Err(other_io_err("Database is closed")),
        }
    }

    /// Commit buffered changes to database.
    pub fn flush(&self) -> io::Result<()> {
        let mut lock = self.flushing_lock.lock();
        // If RocksDB batch allocation fails the thread gets terminated and the
        // lock is released. The value inside the lock is used to detect
        // that.
        if *lock {
            // This can only happen if another flushing thread is terminated
            // unexpectedly.
            return Err(other_io_err(
                "Database write failure. Running low on memory perhaps?",
            ));
        }
        *lock = true;
        let result = self.write_flushing_with_lock(&mut lock);
        *lock = false;
        result
    }

    /// Commit transaction to database, borrowing its operations so callers can
    /// retry the same transaction if writing fails.
    pub fn write_ref(&self, tr: &DBTransaction) -> io::Result<()> {
        // Fast path: nothing is buffered, so there are no entries to
        // invalidate. The shared `overlay` lock lets `get` and other direct
        // writes proceed during the RocksDB write, and still keeps
        // `write_buffered` from inserting until this write is done, so a newer
        // buffered entry is never overtaken. `has_buffered` only becomes true
        // under `overlay.write()`, so it cannot be set while we hold the lock.
        {
            let db = self.db.read();
            let Some(cfs) = db.as_ref() else {
                return Err(other_io_err("Database is closed"));
            };
            let _overlay = self.overlay.read();
            if !self.has_buffered.load(Ordering::Acquire) {
                return self.write_ops(cfs, &tr.ops);
            }
        }

        // Slow path. Follow flush()'s exact lock order:
        // `flushing_lock` -> `db.read()` -> `overlay.write()` -> `flushing.write()`.
        // Holding `overlay.write()` and `flushing.write()` across the direct
        // RocksDB write prevents concurrent `write_buffered` from racing with
        // path selection or inserting newer entries that invalidation would drop.
        let _flush_lock = self.flushing_lock.lock();
        if *_flush_lock {
            return Err(other_io_err(
                "Database write failure. Running low on memory perhaps?",
            ));
        }
        match *self.db.read() {
            Some(ref cfs) => {
                let mut overlay = self.overlay.write();
                let mut flushing = self.flushing.write();
                self.write_ops(cfs, &tr.ops)?;

                if self.has_buffered.load(Ordering::Relaxed) {
                    for op in &tr.ops {
                        overlay[op.col() as usize].remove(op.key());
                        flushing[op.col() as usize].remove(op.key());
                    }
                    if overlay.iter().all(|c| c.is_empty())
                        && flushing.iter().all(|c| c.is_empty())
                    {
                        self.has_buffered.store(false, Ordering::Release);
                    }
                }
                Ok(())
            }
            None => Err(other_io_err("Database is closed")),
        }
    }

    /// Write `ops` to RocksDB as one atomic batch, bypassing the buffers.
    fn write_ops(&self, cfs: &DBAndColumns, ops: &[DBOp]) -> io::Result<()> {
        let mut batch = WriteBatch::default();
        for op in ops {
            match op {
                DBOp::Insert { col, key, value } => {
                    batch.put_cf(cfs.get_cf(*col as usize), key, value)
                }
                DBOp::Delete { col, key } => {
                    batch.delete_cf(cfs.get_cf(*col as usize), key)
                }
                DBOp::DeletePrefix { .. } => {
                    unimplemented!("DeletePrefix is not supported")
                }
            }
        }
        check_for_corruption(
            &self.path,
            cfs.db.write_opt(batch, &self.write_opts),
        )
    }

    /// Commit transaction to database.
    pub fn write(&self, tr: DBTransaction) -> io::Result<()> {
        self.write_ref(&tr)
    }

    /// Get value by key.
    pub fn get(&self, col: u32, key: &[u8]) -> io::Result<Option<DBValue>> {
        match *self.db.read() {
            Some(ref cfs) => {
                let overlay = self.overlay.read();
                match overlay[col as usize].get(key) {
                    Some(&KeyState::Insert(ref value)) => {
                        return Ok(Some(value.clone()));
                    }
                    Some(&KeyState::Delete) => return Ok(None),
                    None => {}
                }
                let flushing = self.flushing.read();
                drop(overlay);
                match flushing[col as usize].get(key) {
                    Some(&KeyState::Insert(ref value)) => {
                        Ok(Some(value.clone()))
                    }
                    Some(&KeyState::Delete) => Ok(None),
                    None => cfs
                        .db
                        .get_cf_opt(
                            cfs.get_cf(col as usize),
                            key,
                            &self.read_opts,
                        )
                        .map_err(other_io_err),
                }
            }
            None => Ok(None),
        }
    }

    /// The number of non-default column families.
    pub fn num_columns(&self) -> u32 {
        self.db
            .read()
            .as_ref()
            .and_then(|db| {
                if db.column_names.is_empty() {
                    None
                } else {
                    Some(db.column_names.len())
                }
            })
            .map(|n| n as u32)
            .unwrap_or(0)
    }

    /// Drop a column family.
    pub fn drop_column(&self) -> io::Result<()> {
        match *self.db.write() {
            Some(DBAndColumns {
                ref mut db,
                ref mut column_names,
            }) => {
                if let Some(name) = column_names.pop() {
                    db.drop_cf(&name).map_err(other_io_err)?;
                }
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Add a column family.
    pub fn add_column(&self) -> io::Result<()> {
        match *self.db.write() {
            Some(DBAndColumns {
                ref mut db,
                ref mut column_names,
            }) => {
                let col = column_names.len() as u32;
                let name = format!("col{}", col);
                db.create_cf(&name, &col_config(&self.config))
                    .map_err(other_io_err)?;
                column_names.push(name);
                Ok(())
            }
            None => Ok(()),
        }
    }
}

// duplicate declaration of methods here to avoid trait import in certain
// existing cases at time of addition.
impl KeyValueDB for Database {
    fn get(&self, col: u32, key: &[u8]) -> io::Result<Option<DBValue>> {
        Database::get(self, col, key)
    }

    fn get_by_prefix(
        &self, _col: u32, _prefix: &[u8],
    ) -> io::Result<Option<DBValue>> {
        unimplemented!()
    }

    fn write(&self, transaction: DBTransaction) -> io::Result<()> {
        Database::write(self, transaction)
    }

    fn iter<'a>(
        &'a self, _col: u32,
    ) -> Box<dyn Iterator<Item = io::Result<kvdb::DBKeyValue>> + 'a> {
        unimplemented!()
    }

    fn iter_with_prefix<'a>(
        &'a self, _col: u32, _prefix: &'a [u8],
    ) -> Box<dyn Iterator<Item = io::Result<kvdb::DBKeyValue>> + 'a> {
        unimplemented!()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        // write all buffered changes if we can.
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cfx_types::H256;
    use std::str::FromStr;
    use tempfile::tempdir;

    /// Checks the format version and the checksum type of all table files.
    fn assert_old_format(dir: &Path) {
        const CRC32C: u8 = 1;
        let files = fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
        let formats: Vec<(u8, u8)> = files
            .filter(|path| path.extension().map_or(false, |e| e == "sst"))
            // RocksDB may have deleted the file in the meantime.
            .filter_map(|path| fs::read(path).ok())
            .map(|file| {
                // The footer: the checksum type, 40 bytes of block handles,
                // the format version, and 8 bytes of magic number.
                let footer = &file[file.len() - 53..];
                (footer[41], footer[0])
            })
            .collect();
        assert!(!formats.is_empty());
        assert!(formats.iter().all(|format| *format == (4, CRC32C)));
    }

    fn sample(col: u32, i: u32) -> (Vec<u8>, Vec<u8>) {
        let value = format!("value-{}", i * 7).repeat((i % 5) as usize);
        (format!("key-{col}-{i:04}").into(), value.into())
    }

    /// The files in `test_data` were written by the last version of this crate
    /// that used RocksDB 6.4: 300 compacted entries, and a log with 100 more
    /// entries and the deletion of every tenth one.
    #[test]
    fn opens_database_of_rocksdb_6_4() {
        let dir = tempdir().unwrap();
        let old = concat!(env!("CARGO_MANIFEST_DIR"), "/test_data/rocksdb-6.4");
        for file in fs::read_dir(old).unwrap() {
            let file = file.unwrap();
            fs::copy(file.path(), dir.path().join(file.file_name())).unwrap();
        }

        let config = DatabaseConfig::with_columns(2);
        let db = Database::open(&config, dir.path().to_str().unwrap()).unwrap();
        for col in 0..2 {
            for i in 0..400 {
                let (key, value) = sample(col, i);
                let expected = (i % 10 != 0).then_some(value);
                assert_eq!(db.get(col, &key).unwrap(), expected);
            }
        }
    }

    #[test]
    fn writes_files_that_rocksdb_6_4_can_read() {
        let dir = tempdir().unwrap();
        let path = dir.path().to_str().unwrap();
        let config = DatabaseConfig::with_columns(2);
        let write = |db: &Database| {
            let mut tx = db.transaction();
            for col in 0..2 {
                for i in 0..400 {
                    let (key, value) = sample(col, i);
                    tx.put(col, &key, &value);
                }
            }
            db.write(tx).unwrap();
        };

        // A compaction
        let db = Database::open(&config, path).unwrap();
        write(&db);
        db.compact_column(0).unwrap();
        db.compact_column(1).unwrap();
        assert_old_format(dir.path());

        // The default column family is not used, but it must be safe too.
        {
            let lock = db.db.read();
            let rocksdb = &lock.as_ref().unwrap().db;
            rocksdb.put(b"key", b"value").unwrap();
            rocksdb.flush().unwrap();
        }
        assert_old_format(dir.path());

        // A repair, which writes the log to new files
        write(&db);
        drop(db);
        DB::repair(&generate_options(&config), path).unwrap();
        assert_old_format(dir.path());
    }

    fn test_db(config: &DatabaseConfig) {
        let tempdir = tempdir().unwrap();
        let db =
            Database::open(config, tempdir.path().to_str().unwrap()).unwrap();
        let key1 = H256::from_str(
            "02c69be41d0b7e40352fc85be1cd65eb03d40ef8427a0ca4596b1ead9a00e9fc",
        )
        .unwrap();
        let key2 = H256::from_str(
            "03c69be41d0b7e40352fc85be1cd65eb03d40ef8427a0ca4596b1ead9a00e9fc",
        )
        .unwrap();
        let key3 = H256::from_str(
            "01c69be41d0b7e40352fc85be1cd65eb03d40ef8427a0ca4596b1ead9a00e9fc",
        )
        .unwrap();

        let mut batch = db.transaction();
        batch.put(0, key1.as_bytes(), b"cat");
        batch.put(0, key2.as_bytes(), b"dog");
        db.write(batch).unwrap();

        assert_eq!(&*db.get(0, key1.as_bytes()).unwrap().unwrap(), b"cat");

        // TODO implement iter
        //        let contents: Vec<_> = db.iter(None).collect();
        //        assert_eq!(contents.len(), 2);
        //        assert_eq!(&*contents[0].0, key1.as_bytes());
        //        assert_eq!(&*contents[0].1, b"cat");
        //        assert_eq!(&*contents[1].0, key2.as_bytes());
        //        assert_eq!(&*contents[1].1, b"dog");

        let mut batch = db.transaction();
        batch.delete(0, key1.as_bytes());
        db.write(batch).unwrap();

        assert!(db.get(0, key1.as_bytes()).unwrap().is_none());

        let mut batch = db.transaction();
        batch.put(0, key1.as_bytes(), b"cat");
        db.write(batch).unwrap();

        let mut transaction = db.transaction();
        transaction.put(0, key3.as_bytes(), b"elephant");
        transaction.delete(0, key1.as_bytes());
        db.write(transaction).unwrap();
        assert!(db.get(0, key1.as_bytes()).unwrap().is_none());
        assert_eq!(&*db.get(0, key3.as_bytes()).unwrap().unwrap(), b"elephant");

        // TODO Implement get_by_prefix
        //        assert_eq!(
        //            &*db.get_by_prefix(None, key3.as_bytes()).unwrap(),
        //            b"elephant"
        //        );
        //        assert_eq!(&*db.get_by_prefix(None, key2.as_bytes()).unwrap(),
        // b"dog");

        let mut transaction = db.transaction();
        transaction.put(0, key1.as_bytes(), b"horse");
        transaction.delete(0, key3.as_bytes());
        db.write_buffered(transaction);
        assert!(db.get(0, key3.as_bytes()).unwrap().is_none());
        assert_eq!(&*db.get(0, key1.as_bytes()).unwrap().unwrap(), b"horse");

        db.flush().unwrap();
        assert!(db.get(0, key3.as_bytes()).unwrap().is_none());
        assert_eq!(&*db.get(0, key1.as_bytes()).unwrap().unwrap(), b"horse");
    }

    #[test]
    fn kvdb() {
        let tempdir = tempdir().unwrap();
        let _ =
            Database::open_default(tempdir.path().to_str().unwrap()).unwrap();
        test_db(&DatabaseConfig::default());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn df_to_rotational() {
        use std::path::PathBuf;
        // Example df output.
        let example_df = vec![
            70, 105, 108, 101, 115, 121, 115, 116, 101, 109, 32, 32, 32, 32,
            32, 49, 75, 45, 98, 108, 111, 99, 107, 115, 32, 32, 32, 32, 32, 85,
            115, 101, 100, 32, 65, 118, 97, 105, 108, 97, 98, 108, 101, 32, 85,
            115, 101, 37, 32, 77, 111, 117, 110, 116, 101, 100, 32, 111, 110,
            10, 47, 100, 101, 118, 47, 115, 100, 97, 49, 32, 32, 32, 32, 32,
            32, 32, 54, 49, 52, 48, 57, 51, 48, 48, 32, 51, 56, 56, 50, 50, 50,
            51, 54, 32, 32, 49, 57, 52, 52, 52, 54, 49, 54, 32, 32, 54, 55, 37,
            32, 47, 10,
        ];
        let expected_output =
            Some(PathBuf::from("/sys/block/sda/queue/rotational"));
        assert_eq!(rotational_from_df_output(example_df), expected_output);
    }

    #[test]
    fn add_columns() {
        let config = DatabaseConfig::default();
        let config_5 = DatabaseConfig::with_columns(5);

        let tempdir = tempdir().unwrap();

        // open empty, add 5.
        {
            let db = Database::open(&config, tempdir.path().to_str().unwrap())
                .unwrap();
            assert_eq!(db.num_columns(), 1);

            for i in 0..4 {
                db.add_column().unwrap();
                assert_eq!(db.num_columns(), i + 2);
            }
        }

        // reopen as 5.
        {
            let db =
                Database::open(&config_5, tempdir.path().to_str().unwrap())
                    .unwrap();
            assert_eq!(db.num_columns(), 5);
        }
    }

    /// Creates a database with `columns` columns and one key in each of them.
    fn create_filled(path: &str, columns: u32) -> DatabaseConfig {
        let config = DatabaseConfig::with_columns(columns);
        let db = Database::open(&config, path).unwrap();
        let mut batch = db.transaction();
        for col in 0..columns {
            batch.put(col, b"key", &[col as u8]);
        }
        db.write(batch).unwrap();
        config
    }

    #[test]
    fn does_not_repair_when_columns_are_omitted() {
        let tempdir = tempdir().unwrap();
        let path = tempdir.path().to_str().unwrap();
        let config_5 = create_filled(path, 5);

        // A repair moves the old manifest into the directory `lost`.
        for columns in [1, 4] {
            let config = DatabaseConfig::with_columns(columns);
            let err = Database::open(&config, path).err().unwrap();
            assert!(err.to_string().contains("Column families not opened"));
            assert!(!tempdir.path().join("lost").exists());
        }

        let db = Database::open(&config_5, path).unwrap();
        for col in 0..5 {
            let value = db.get(col, b"key").unwrap().unwrap();
            assert_eq!(&*value, &[col as u8]);
        }
    }

    #[test]
    fn repairs_a_corrupted_database() {
        let tempdir = tempdir().unwrap();
        let path = tempdir.path().to_str().unwrap();
        let config = create_filled(path, 2);

        // Write the data of both columns to files, then lose one of them.
        drop(Database::open(&config, path).unwrap());
        let sst = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "sst"))
            .max()
            .unwrap();
        fs::remove_file(sst).unwrap();

        let db = Database::open(&config, path).unwrap();
        assert!(tempdir.path().join("lost").exists());
        let found =
            (0..2).filter(|col| db.get(*col, b"key").unwrap().is_some());
        assert_eq!(found.count(), 1);
    }

    #[test]
    fn drop_columns() {
        let config = DatabaseConfig::default();
        let config_5 = DatabaseConfig::with_columns(5);

        let tempdir = tempdir().unwrap();

        // open 5, remove all.
        {
            let db =
                Database::open(&config_5, tempdir.path().to_str().unwrap())
                    .unwrap();
            assert_eq!(db.num_columns(), 5);

            for i in (0..5).rev() {
                db.drop_column().unwrap();
                assert_eq!(db.num_columns(), i);
            }
        }

        // reopen as 0.
        {
            let db = Database::open(&config, tempdir.path().to_str().unwrap())
                .unwrap();
            assert_eq!(db.num_columns(), 1);
        }
    }

    #[test]
    fn write_clears_buffered_ops() {
        let tempdir = tempdir().unwrap();
        let config = DatabaseConfig::default();
        let db =
            Database::open(&config, tempdir.path().to_str().unwrap()).unwrap();

        let mut batch = db.transaction();
        batch.put(0, b"foo", b"bar");
        db.write_buffered(batch);

        let mut batch = db.transaction();
        batch.put(0, b"foo", b"baz");
        db.write(batch).unwrap();

        assert_eq!(db.get(0, b"foo").unwrap().unwrap(), b"baz");
    }

    #[test]
    fn test_memory_property() {
        let tempdir = tempdir().unwrap();
        let db = Database::open(
            &DatabaseConfig::default(),
            tempdir.path().to_str().unwrap(),
        )
        .unwrap();
        let key1 = H256::from_str(
            "02c69be41d0b7e40352fc85be1cd65eb03d40ef8427a0ca4596b1ead9a00e9fc",
        )
        .unwrap();
        let mut tx = db.transaction();
        tx.put(0, key1.as_bytes(), b"123");
        db.write(tx).unwrap();
        db.flush().unwrap();
        let db_locked = db.db.read();
        let db_and_col = db_locked.as_ref().unwrap();
        assert!(db_and_col
            .static_property_or_warn(0, "rocksdb.block-cache-usage")
            .is_some());
        assert!(db_and_col
            .static_property_or_warn(0, "rocksdb.estimate-table-readers-mem",)
            .is_some());
        assert!(db_and_col
            .static_property_or_warn(0, "rocksdb.cur-size-all-mem-tables")
            .is_some());
        assert!(db_and_col
            .static_property_or_warn(0, "rocksdb.fake-property")
            .is_none());
    }

    #[test]
    fn max_total_wal_size_bounds_wal_with_cold_cf() {
        let tempdir = tempdir().unwrap();
        let config = DatabaseConfig {
            columns: 2,
            memory_budget: Some(1),
            ..DatabaseConfig::default()
        };
        let db =
            Database::open(&config, tempdir.path().to_str().unwrap()).unwrap();

        // Write once to cold CF 0 and never touch it again.
        let mut cold_tx = db.transaction();
        cold_tx.put(0, b"cold_key", b"cold_val");
        db.write(cold_tx).unwrap();

        // Write ~6 MiB to hot CF 1 across many batches to force WAL rollovers.
        let payload = vec![0xABu8; 4 * KB];
        for batch_idx in 0u32..30 {
            let mut tx = db.transaction();
            for item_idx in 0u32..50 {
                let id = batch_idx * 50 + item_idx;
                tx.put(1, &id.to_be_bytes(), &payload);
            }
            db.write(tx).unwrap();
        }

        let wal_bytes: u64 = fs::read_dir(tempdir.path())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry.path().extension().and_then(|e| e.to_str()) == Some("log")
            })
            // RocksDB may have deleted the file in the meantime.
            .filter_map(|entry| entry.metadata().ok())
            .map(|metadata| metadata.len())
            .sum();

        assert!(
            wal_bytes < 4 * MB as u64,
            "expected RocksDB max_total_wal_size to bound WAL below 4 MiB, got {} bytes",
            wal_bytes
        );
        assert_eq!(
            db.get(0, b"cold_key").unwrap().as_deref(),
            Some(&b"cold_val"[..])
        );
    }

    #[test]
    fn compact_column_drops_deleted_data_and_keeps_the_rest() {
        let tempdir = tempdir().unwrap();
        let db = Database::open(
            &DatabaseConfig::with_columns(1),
            tempdir.path().to_str().unwrap(),
        )
        .unwrap();
        let mut value = vec![0u8; 4 * KB];
        let mut puts = db.transaction();
        let mut deletes = db.transaction();
        for i in 0u32..500 {
            // Incompressible enough to show up in the SST size.
            let mut x = i.wrapping_mul(2_654_435_761) | 1;
            for byte in value.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *byte = x as u8;
            }
            puts.put(0, &i.to_be_bytes(), &value);
            if i != 0 {
                deletes.delete(0, &i.to_be_bytes());
            }
        }
        let sst_bytes = || {
            db.db
                .read()
                .as_ref()
                .unwrap()
                .static_property_or_warn(0, "rocksdb.total-sst-files-size")
                .unwrap()
        };

        db.write(puts).unwrap();
        db.compact_column(0).unwrap();
        let before = sst_bytes();
        db.write(deletes).unwrap();
        db.compact_column(0).unwrap();
        let after = sst_bytes();

        assert!(before > MB, "expected data on disk, got {} bytes", before);
        assert!(after < before / 10, "{} -> {} bytes", before, after);
        assert!(db.get(0, &0u32.to_be_bytes()).unwrap().is_some());
        assert!(db.get(0, &1u32.to_be_bytes()).unwrap().is_none());
    }

    #[test]
    fn write_ref_borrows_and_flush_merges_pending_flushing() {
        let tempdir = tempdir().unwrap();
        let db = Database::open(
            &DatabaseConfig::default(),
            tempdir.path().to_str().unwrap(),
        )
        .unwrap();

        let mut tx = db.transaction();
        tx.put(0, b"k1", b"v1");
        db.write_ref(&tx).unwrap();
        // Original transaction ops remain intact for retry.
        assert_eq!(tx.ops.len(), 1);
        assert_eq!(db.get(0, b"k1").unwrap().as_deref(), Some(&b"v1"[..]));

        // Simulate a failed flush leaving ops in `flushing`, then buffer a
        // newer update to `k2`, an unrelated `k3`, and overwrite `k4` directly.
        db.flushing.write()[0]
            .insert(DBKey::from_slice(b"k2"), KeyState::Insert(b"old".to_vec()));
        db.flushing.write()[0]
            .insert(DBKey::from_slice(b"k3"), KeyState::Insert(b"keep".to_vec()));
        db.flushing.write()[0]
            .insert(DBKey::from_slice(b"k4"), KeyState::Insert(b"old".to_vec()));
        db.has_buffered.store(true, Ordering::Release);

        let mut direct = db.transaction();
        direct.put(0, b"k4", b"direct_new");
        db.write_ref(&direct).unwrap();
        assert_eq!(db.get(0, b"k4").unwrap().as_deref(), Some(&b"direct_new"[..]));

        let mut newer = db.transaction();
        newer.put(0, b"k2", b"new");
        db.write_buffered(newer);

        db.flush().unwrap();
        assert_eq!(db.get(0, b"k2").unwrap().as_deref(), Some(&b"new"[..]));
        assert_eq!(db.get(0, b"k3").unwrap().as_deref(), Some(&b"keep"[..]));
        assert_eq!(db.get(0, b"k4").unwrap().as_deref(), Some(&b"direct_new"[..]));
    }

    #[test]
    fn write_ref_and_write_buffered_concurrent_ordering() {
        use std::sync::Arc;
        let tempdir = tempdir().unwrap();
        let db = Arc::new(
            Database::open(
                &DatabaseConfig::default(),
                tempdir.path().to_str().unwrap(),
            )
            .unwrap(),
        );

        let rounds = 200u32;
        let db_buf = db.clone();
        let buf_thread = std::thread::spawn(move || {
            for i in 0..rounds {
                let mut tx = db_buf.transaction();
                tx.put(0, format!("shared_{}", i).as_bytes(), b"buffered");
                db_buf.write_buffered(tx);
            }
        });
        let db_dir = db.clone();
        let dir_thread = std::thread::spawn(move || {
            for i in 0..rounds {
                let mut tx = db_dir.transaction();
                tx.put(0, format!("shared_{}", i).as_bytes(), b"direct");
                db_dir.write_ref(&tx).unwrap();
            }
        });
        buf_thread.join().unwrap();
        dir_thread.join().unwrap();

        // After flush, every key must match what get() observed before flush
        // (no newer buffered entry lost by a racing direct write invalidation).
        let before_flush: Vec<_> = (0..rounds)
            .map(|i| {
                db.get(0, format!("shared_{}", i).as_bytes())
                    .unwrap()
                    .expect("key must exist")
            })
            .collect();
        db.flush().unwrap();
        for (i, expected) in before_flush.into_iter().enumerate() {
            let after = db
                .get(0, format!("shared_{}", i).as_bytes())
                .unwrap()
                .expect("key must exist after flush");
            assert_eq!(after, expected);
        }
    }

    #[test]
    fn write_ref_does_not_need_exclusive_locks_when_nothing_is_buffered() {
        use std::{
            sync::{mpsc, Arc},
            time::Duration,
        };
        let tempdir = tempdir().unwrap();
        let db = Arc::new(
            Database::open(
                &DatabaseConfig::default(),
                tempdir.path().to_str().unwrap(),
            )
            .unwrap(),
        );

        // Stand in for a reader that is in the middle of `get`.
        let overlay = db.overlay.read();
        let flushing = db.flushing.read();
        let (done_tx, done_rx) = mpsc::channel();
        let writer = {
            let db = db.clone();
            std::thread::spawn(move || {
                let mut tx = db.transaction();
                tx.put(0, b"k", b"v");
                db.write_ref(&tx).unwrap();
                done_tx.send(()).unwrap();
            })
        };
        let finished = done_rx.recv_timeout(Duration::from_secs(10));
        drop(flushing);
        drop(overlay);
        writer.join().unwrap();
        finished.expect("direct write must not wait for readers");
        assert_eq!(db.get(0, b"k").unwrap().as_deref(), Some(&b"v"[..]));
    }

    #[test]
    fn interleaved_direct_buffered_and_flush_keep_last_write() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            Arc,
        };
        let tempdir = tempdir().unwrap();
        let db = Arc::new(
            Database::open(
                &DatabaseConfig::default(),
                tempdir.path().to_str().unwrap(),
            )
            .unwrap(),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let flusher = {
            let (db, stop) = (db.clone(), stop.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    db.flush().unwrap();
                }
            })
        };
        // Each writer owns one key, so it must always read back its own last
        // write, whichever path that write took and wherever the flush is.
        let writers: Vec<_> = (0..3u8)
            .map(|id| {
                let db = db.clone();
                std::thread::spawn(move || {
                    for version in 0..3_000u32 {
                        let value = version.to_be_bytes();
                        let mut tx = db.transaction();
                        tx.put(0, &[id], &value);
                        if (version + id as u32) % 3 == 0 {
                            db.write_buffered(tx);
                        } else {
                            db.write_ref(&tx).unwrap();
                        }
                        assert_eq!(
                            db.get(0, &[id]).unwrap().as_deref(),
                            Some(&value[..])
                        );
                    }
                })
            })
            .collect();
        let results: Vec<_> = writers.into_iter().map(|w| w.join()).collect();
        stop.store(true, Ordering::Relaxed);
        flusher.join().unwrap();
        for result in results {
            result.unwrap();
        }
        db.flush().unwrap();
        for id in 0..3u8 {
            assert_eq!(
                db.get(0, &[id]).unwrap().as_deref(),
                Some(&2_999u32.to_be_bytes()[..])
            );
        }
    }
}
