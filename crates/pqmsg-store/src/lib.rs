//! The storage engine behind pqmsg: an ordered key-value store kept in
//! memory and made durable by an append-only log.
//!
//! * Every write is a batch of puts and deletes, applied atomically.
//! * Batches are framed as `len | crc32 | payload` records. On open, the log
//!   is replayed up to the last record whose checksum holds; a torn tail
//!   left by a crash is cut off.
//! * A single writer thread drains the queue, writes every waiting batch and
//!   calls `fsync` once for all of them (group commit), then reports back.
//! * When the log grows to several times the live data, the writer writes a
//!   fresh snapshot next to it and renames it into place.
//!
//! Puts and deletes are idempotent, so replaying a batch twice is harmless.
//! That is what lets compaction run while new batches keep arriving.
//!
//! There are no dependencies.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread;
use std::time::{Duration, Instant};

mod crc;

const MAGIC: &[u8; 8] = b"PQMSGDB1";
const MAX_RECORD: usize = 64 << 20;

/// When the writer flushes data to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sync {
    /// `fsync` after every group of batches. A confirmed write survives a
    /// power cut.
    Always,
    /// Leave flushing to the operating system. A confirmed write survives a
    /// process crash but maybe not a power cut.
    Never,
}

/// Options for [`Store::open`].
#[derive(Debug, Clone)]
pub struct Options {
    pub sync: Sync,
    /// Compact when the log is this many times bigger than the live data...
    pub compact_ratio: u64,
    /// ...and at least this big, in bytes.
    pub compact_min: u64,
}

impl Default for Options {
    fn default() -> Self {
        Self { sync: Sync::Always, compact_ratio: 4, compact_min: 8 << 20 }
    }
}

/// One change in a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Put(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

/// A set of changes that are applied together.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Batch {
    ops: Vec<Op>,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(Op::Put(key.into(), value.into()));
        self
    }

    pub fn delete(&mut self, key: impl Into<Vec<u8>>) -> &mut Self {
        self.ops.push(Op::Delete(key.into()));
        self
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    fn encode(&self, out: &mut Vec<u8>) {
        put_varint(out, self.ops.len() as u64);
        for op in &self.ops {
            match op {
                Op::Put(k, v) => {
                    out.push(1);
                    put_bytes(out, k);
                    put_bytes(out, v);
                }
                Op::Delete(k) => {
                    out.push(2);
                    put_bytes(out, k);
                }
            }
        }
    }

    fn decode(mut b: &[u8]) -> Option<Self> {
        let n = get_varint(&mut b)? as usize;
        let mut ops = Vec::with_capacity(n.min(b.len()));
        for _ in 0..n {
            let (&tag, rest) = b.split_first()?;
            b = rest;
            ops.push(match tag {
                1 => Op::Put(get_bytes(&mut b)?.to_vec(), get_bytes(&mut b)?.to_vec()),
                2 => Op::Delete(get_bytes(&mut b)?.to_vec()),
                _ => return None,
            });
        }
        b.is_empty().then_some(Self { ops })
    }
}

/// Called once a batch is on disk (or failed to get there).
pub type Done = Box<dyn FnOnce(io::Result<()>) + Send + 'static>;

/// Counters for monitoring.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub keys: u64,
    pub live_bytes: u64,
    pub log_bytes: u64,
    pub batches_written: u64,
    pub syncs: u64,
    pub compactions: u64,
}

struct Queue {
    pending: Vec<(Vec<u8>, Option<Done>)>,
    shutdown: bool,
}

struct Shared {
    map: RwLock<BTreeMap<Vec<u8>, Vec<u8>>>,
    /// Serializes writers so that read-modify-write transactions see a
    /// stable map and their batches enter the log in the order they apply.
    write_lock: Mutex<()>,
    queue: Mutex<Queue>,
    wake: Condvar,
    stats: Mutex<Stats>,
    path: PathBuf,
    opts: Options,
}

/// A handle to an open store. Cheap to clone.
#[derive(Clone)]
pub struct Store {
    shared: Arc<Shared>,
    writer: Arc<WriterHandle>,
}

struct WriterHandle {
    thread: Mutex<Option<thread::JoinHandle<()>>>,
    shared: Arc<Shared>,
}

impl Drop for WriterHandle {
    fn drop(&mut self) {
        lock(&self.shared.queue).shutdown = true;
        self.shared.wake.notify_all();
        if let Some(t) = lock(&self.thread).take() {
            let _ = t.join();
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Store {
    /// Opens or creates a store at `path` (a single file).
    pub fn open(path: impl AsRef<Path>, opts: Options) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(dir) = path.parent()
            && !dir.as_os_str().is_empty()
        {
            fs::create_dir_all(dir)?;
        }
        let (map, log_bytes) = recover(&path)?;
        let live_bytes = map.iter().map(|(k, v)| (k.len() + v.len()) as u64).sum();
        let stats = Stats { keys: map.len() as u64, live_bytes, log_bytes, ..Stats::default() };

        let file = OpenOptions::new().append(true).open(&path)?;
        let shared = Arc::new(Shared {
            map: RwLock::new(map),
            write_lock: Mutex::new(()),
            queue: Mutex::new(Queue { pending: Vec::new(), shutdown: false }),
            wake: Condvar::new(),
            stats: Mutex::new(stats),
            path,
            opts,
        });
        let s2 = shared.clone();
        let thread = thread::Builder::new().name("pqmsg-store-writer".into()).spawn(move || writer(s2, file))?;
        let writer = Arc::new(WriterHandle { thread: Mutex::new(Some(thread)), shared: shared.clone() });
        Ok(Self { shared, writer })
    }

    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.read().get(key).cloned()
    }

    /// Every key and value whose key starts with `prefix`, in key order.
    pub fn scan(&self, prefix: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
        scan_map(&self.read(), prefix, usize::MAX)
    }

    pub fn count(&self, prefix: &[u8]) -> usize {
        let map = self.read();
        range(&map, prefix).count()
    }

    pub fn stats(&self) -> Stats {
        *lock(&self.shared.stats)
    }

    /// Runs `f` with exclusive write access, then applies the batch it
    /// built. Readers see the change at once; `done` is called once the
    /// batch is durable. Returns what `f` returned.
    pub fn transact<R>(&self, f: impl FnOnce(&mut Tx<'_>) -> R, done: Option<Done>) -> R {
        let _w = lock(&self.shared.write_lock);
        let snapshot = self.read();
        let mut tx = Tx { map: &snapshot, batch: Batch::new(), overlay: BTreeMap::new() };
        let r = f(&mut tx);
        let batch = tx.batch;
        drop(snapshot);
        self.apply_locked(batch, done);
        r
    }

    /// Applies a batch; `done` is called once it is durable.
    pub fn apply(&self, batch: Batch, done: Option<Done>) {
        let _w = lock(&self.shared.write_lock);
        self.apply_locked(batch, done);
    }

    /// Applies a batch and waits until it is durable.
    pub fn commit(&self, batch: Batch) -> io::Result<()> {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        self.apply(
            batch,
            Some(Box::new(move |r| {
                let _ = tx.send(r);
            })),
        );
        rx.recv().unwrap_or_else(|_| Err(io::Error::other("store writer stopped")))
    }

    fn apply_locked(&self, batch: Batch, done: Option<Done>) {
        if batch.is_empty() {
            if let Some(d) = done {
                d(Ok(()));
            }
            return;
        }
        let mut payload = Vec::new();
        batch.encode(&mut payload);
        {
            let mut map = self.shared.map.write().unwrap_or_else(|e| e.into_inner());
            let mut stats = lock(&self.shared.stats);
            for op in batch.ops {
                apply_op(&mut map, &mut stats, op);
            }
        }
        lock(&self.shared.queue).pending.push((payload, done));
        self.shared.wake.notify_one();
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, BTreeMap<Vec<u8>, Vec<u8>>> {
        self.shared.map.read().unwrap_or_else(|e| e.into_inner())
    }

    /// The path of the log file.
    pub fn path(&self) -> &Path {
        &self.shared.path
    }

    /// Stops the writer after it has written everything queued.
    pub fn close(self) {
        drop(self.writer);
    }
}

/// A read-modify-write view used inside [`Store::transact`]. Reads see the
/// transaction's own writes.
pub struct Tx<'a> {
    map: &'a BTreeMap<Vec<u8>, Vec<u8>>,
    batch: Batch,
    overlay: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Tx<'_> {
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.overlay.get(key) {
            Some(v) => v.clone(),
            None => self.map.get(key).cloned(),
        }
    }

    /// Keys with `prefix`, in order, up to `limit`, including this
    /// transaction's own writes.
    pub fn scan(&self, prefix: &[u8], limit: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> =
            range(self.map, prefix).map(|(k, v)| (k.clone(), v.clone())).collect();
        for (k, v) in self.overlay.range::<Vec<u8>, _>((Bound::Included(prefix.to_vec()), Bound::Unbounded)) {
            if !k.starts_with(prefix) {
                break;
            }
            match v {
                Some(v) => merged.insert(k.clone(), v.clone()),
                None => merged.remove(k),
            };
        }
        merged.into_iter().take(limit).collect()
    }

    pub fn count(&self, prefix: &[u8]) -> usize {
        self.scan(prefix, usize::MAX).len()
    }

    pub fn put(&mut self, key: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) {
        let (k, v) = (key.into(), value.into());
        self.overlay.insert(k.clone(), Some(v.clone()));
        self.batch.put(k, v);
    }

    pub fn delete(&mut self, key: impl Into<Vec<u8>>) {
        let k = key.into();
        self.overlay.insert(k.clone(), None);
        self.batch.delete(k);
    }
}

fn range<'a>(
    map: &'a BTreeMap<Vec<u8>, Vec<u8>>,
    prefix: &'a [u8],
) -> impl Iterator<Item = (&'a Vec<u8>, &'a Vec<u8>)> + 'a {
    map.range::<[u8], _>((Bound::Included(prefix), Bound::Unbounded)).take_while(move |(k, _)| k.starts_with(prefix))
}

fn scan_map(map: &BTreeMap<Vec<u8>, Vec<u8>>, prefix: &[u8], limit: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    range(map, prefix).take(limit).map(|(k, v)| (k.clone(), v.clone())).collect()
}

fn apply_op(map: &mut BTreeMap<Vec<u8>, Vec<u8>>, stats: &mut Stats, op: Op) {
    match op {
        Op::Put(k, v) => {
            let add = (k.len() + v.len()) as u64;
            let klen = k.len() as u64;
            match map.insert(k, v) {
                Some(old) => stats.live_bytes = stats.live_bytes + add - klen - old.len() as u64,
                None => {
                    stats.live_bytes += add;
                    stats.keys += 1;
                }
            }
        }
        Op::Delete(k) => {
            if let Some(old) = map.remove(&k) {
                stats.live_bytes -= (k.len() + old.len()) as u64;
                stats.keys -= 1;
            }
        }
    }
}

// ---------------------------------------------------------------- log file

fn frame(payload: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc::crc32(payload).to_le_bytes());
    out.extend_from_slice(payload);
}

/// Replays the log. Returns the map and the length of the valid prefix;
/// anything after it is cut off.
type Map = BTreeMap<Vec<u8>, Vec<u8>>;

fn recover(path: &Path) -> io::Result<(Map, u64)> {
    let mut map = BTreeMap::new();
    let mut file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut f = OpenOptions::new().read(true).write(true).create_new(true).open(path)?;
            f.write_all(MAGIC)?;
            f.sync_all()?;
            sync_dir(path)?;
            return Ok((map, MAGIC.len() as u64));
        }
        Err(e) => return Err(e),
    };

    let mut data = Vec::new();
    file.read_to_end(&mut data)?;
    if data.len() < MAGIC.len() || &data[..MAGIC.len()] != MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a pqmsg store (bad magic)"));
    }

    let mut pos = MAGIC.len();
    let mut stats = Stats::default();
    while data.len() - pos >= 8 {
        let len = u32::from_le_bytes(data[pos..pos + 4].try_into().expect("4 bytes")) as usize;
        let crc = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().expect("4 bytes"));
        let end = pos + 8 + len;
        if len > MAX_RECORD || end > data.len() {
            break;
        }
        let payload = &data[pos + 8..end];
        if crc::crc32(payload) != crc {
            break;
        }
        let Some(batch) = Batch::decode(payload) else { break };
        for op in batch.ops {
            apply_op(&mut map, &mut stats, op);
        }
        pos = end;
    }

    if pos < data.len() {
        // A torn or corrupt tail: keep everything before it.
        file.set_len(pos as u64)?;
        file.sync_all()?;
    }
    file.seek(SeekFrom::End(0))?;
    Ok((map, pos as u64))
}

fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn writer(shared: Arc<Shared>, mut file: File) {
    let mut buf = Vec::with_capacity(1 << 16);
    loop {
        let batch = {
            let mut q = lock(&shared.queue);
            while q.pending.is_empty() && !q.shutdown {
                q = shared.wake.wait(q).unwrap_or_else(|e| e.into_inner());
            }
            if q.pending.is_empty() && q.shutdown {
                return;
            }
            std::mem::take(&mut q.pending)
        };

        buf.clear();
        for (payload, _) in &batch {
            frame(payload, &mut buf);
        }
        let mut result = file.write_all(&buf);
        let mut synced = false;
        if result.is_ok() && shared.opts.sync == Sync::Always {
            result = file.sync_data();
            synced = true;
        }
        {
            let mut s = lock(&shared.stats);
            s.log_bytes += buf.len() as u64;
            s.batches_written += batch.len() as u64;
            s.syncs += synced as u64;
        }
        let err = result.as_ref().err().map(|e| (e.kind(), e.to_string()));
        for (_, done) in batch {
            if let Some(d) = done {
                d(match &err {
                    None => Ok(()),
                    Some((k, m)) => Err(io::Error::new(*k, m.clone())),
                });
            }
        }

        let s = *lock(&shared.stats);
        if err.is_none()
            && s.log_bytes >= shared.opts.compact_min
            && s.log_bytes > s.live_bytes.saturating_mul(shared.opts.compact_ratio)
        {
            match compact(&shared) {
                Ok((f, bytes)) => {
                    file = f;
                    let mut st = lock(&shared.stats);
                    st.log_bytes = bytes;
                    st.compactions += 1;
                }
                Err(e) => eprintln!("pqmsg-store: compaction failed, keeping the old log: {e}"),
            }
        }
    }
}

/// Writes the current map as a fresh log and swaps it in. Batches applied
/// to the map after the snapshot are still in the queue and get appended
/// to the new file, so nothing is lost.
fn compact(shared: &Shared) -> io::Result<(File, u64)> {
    let started = Instant::now();
    let tmp = shared.path.with_extension("compact");
    let mut out = BufWriter::new(File::create(&tmp)?);
    out.write_all(MAGIC)?;
    let mut written = MAGIC.len() as u64;
    {
        let map = shared.map.read().unwrap_or_else(|e| e.into_inner());
        let mut batch = Batch::new();
        let mut size = 0usize;
        let mut rec = Vec::new();
        let mut flush = |batch: &mut Batch, out: &mut BufWriter<File>| -> io::Result<u64> {
            let mut payload = Vec::new();
            batch.encode(&mut payload);
            rec.clear();
            frame(&payload, &mut rec);
            out.write_all(&rec)?;
            *batch = Batch::new();
            Ok(rec.len() as u64)
        };
        for (k, v) in map.iter() {
            size += k.len() + v.len();
            batch.put(k.clone(), v.clone());
            if size > 1 << 20 {
                written += flush(&mut batch, &mut out)?;
                size = 0;
            }
        }
        if !batch.is_empty() {
            written += flush(&mut batch, &mut out)?;
        }
    }
    let f = out.into_inner().map_err(|e| e.into_error())?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, &shared.path)?;
    sync_dir(&shared.path)?;
    let file = OpenOptions::new().append(true).open(&shared.path)?;
    if started.elapsed() > Duration::from_secs(1) {
        eprintln!("pqmsg-store: compaction took {:?}", started.elapsed());
    }
    Ok((file, written))
}

// ---------------------------------------------------------------- varints

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return;
        }
        out.push(b | 0x80);
    }
}

fn get_varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let (&byte, rest) = b.split_first()?;
        *b = rest;
        v |= ((byte & 0x7f) as u64) << (7 * i);
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn put_bytes(out: &mut Vec<u8>, v: &[u8]) {
    put_varint(out, v.len() as u64);
    out.extend_from_slice(v);
}

fn get_bytes<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = usize::try_from(get_varint(b)?).ok()?;
    if n > b.len() {
        return None;
    }
    let (head, rest) = b.split_at(n);
    *b = rest;
    Some(head)
}

#[cfg(test)]
mod tests;
