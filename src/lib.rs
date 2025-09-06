#![forbid(unsafe_code)]

use thiserror::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
// using XChaCha20-Poly1305
use sodiumoxide::crypto::aead::xchacha20poly1305_ietf as aead;

pub type Result<T> = std::result::Result<T, KvsError>;

// error  types
#[derive(Debug, Error)]
pub enum KvsError {
    #[error("Key not found")]
    KeyNotFound,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serde error: {0}")]
    Serde(#[from] serde_json::Error),
}

// thiserror automatically implements From traits for the error variants

#[derive(Serialize, Deserialize)]
enum Command {
    Set { key: String, value: String }, // descrypted version
    SetEnc {key: String, n: String, c: String}, // nonce + ciphertext
    Rm { key: String },
}

// implment 3 different possibilites for sync - different durability levels
#[derive(Clone, Copy)]
pub enum Durability {
    /// never fsync (fastest; risk losing recent ops on crash
    Never,
    /// fsync every N writes (good throughput; bounded loss window)
    RelaxedEvery(usize),
    /// fsync after every write (safest; slowest)
    Always,
}

// use case?
#[derive(Clone, Copy, Debug)]
struct Entry {
    generation: u64, // which segment file
    pos: u64, // byte offset in file where line starts
    len: u64, // length of line - used during compaction and when rewriting live records; includes
              // new line deliminator
}

const COMPACT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024; // when accumulated garbage is greater than
                                                      // 4MiB rewrite only the latest Set per key
                                                      // into a brand new segment, atomically swp
                                                      // it in, then delete old segments. Reclaims
                                                      // disk space
// when active write(not synced) exceeds 8MiB with the next record, swtich to new segment; so fiels
// small and future compaction cheaper
const ROTATE_AFTER_BYTES: u64 = 8 * 1024 * 1024;
pub struct KvStore {
    dir: PathBuf, // holds all segments
    index: HashMap<String, Entry>, // key maps points to the Entry object that has location for value
    readers: HashMap<u64, BufReader<File>>, // once get Entry use gen to get the reader -> for
                                            // reads
    writer: BufWriter<File>, // append to active segment
    active_gen: u64, // active segments we are appending to
    durability: Durability, // for choosing flag

    since_last_sync_ops: usize, // counter that will trigger sync if in Relaxed Durability mode
    uncompacted_bytes: u64, // bytes of  -> if hits limit triggers compaction
    crypto: Crypto, // encryption key
}

struct Crypto {
    key: Option<aead::Key>,
}

impl Crypto {
    fn none() -> Self { Self { key: None } }
    fn from_key_bytes(bytes: &[u8]) -> Option<Self> {
        let k = aead::Key::from_slice(bytes)?;
        Some(Self { key: Some(k) })
    }
    fn encrypt_value(&self, plaintext: &str) -> Option<(String, String)> {
        let key = self.key.as_ref()?;
        let nonce = aead::gen_nonce(); // 24 random bytes
        let ct = aead::seal(plaintext.as_bytes(), None, &nonce, key); // ciphertext
        Some((B64.encode(nonce.as_ref()), B64.encode(ct)))
    }
    fn decrypt_value(&self, n_b64: &str, c_64: &str) -> Option<String> {
        let key = self.key.as_ref()?;
        let nonce_bytes = B64.decode(n_b64).ok()?;
        let nonce = aead::Nonce::from_slice(&nonce_bytes)?;
        let ct = B64.decode(c_64).ok()?;
        let pt = aead::open(&ct, None, &nonce, key).ok()?;
        String::from_utf8(pt).ok()
    }
}

impl KvStore {
    // is not currently used
    pub fn open(dir: impl AsRef<Path>) -> Result<KvStore> {
        Self::open_with_durability(dir, Durability::RelaxedEvery(100)) // syncs every 100 writes
    }
    
    // run at the start to load up state -> then run any cli command
    pub fn open_with_durability(dir: impl AsRef<Path>, durability: Durability) -> Result<KvStore> {
        // libsodium is idempodent so fine to call each time we start up
        sodiumoxide::init().map_err(|_| io_error("libsodium init failed"))?;

        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        // Discover existing segments (or create gen 0)
        let mut gens = list_segments(&dir)?;
        if gens.is_empty() {
            let p = segment_path(&dir, 0);
            let _ = OpenOptions::new().create(true).append(true).open(&p)?;
            gens.push(0);
        }
        gens.sort_unstable(); // this sorts so we are from reading from oldest -> newest when
                         // starting up
        // To set these values read all previous logs avaiablle from the segments
        let mut readers: HashMap<u64, BufReader<File>> = HashMap::new();
        let mut index: HashMap<String, Entry> = HashMap::new();
        let mut uncompacted: u64 = 0;

        for &generation in &gens {
            let mut r = BufReader::new(File::open(segment_path(&dir, generation))?);
            replay_segment(generation, &mut r, &mut index, &mut uncompacted)?;
            readers.insert(generation, r);
        }

        // all the values are populated in store; now set the current active writer to the last
        // segment we just read
        let active_gen = *gens.last().unwrap();
        let writer = BufWriter::new(OpenOptions::new().create(true).append(true).open(segment_path(&dir, active_gen))?);

        // base64 encoded 32 bytes encryption key generted for var KVS_KEY_B64
        let crypto = match std::env::var("KVS_KEY_B64") {
            Ok(b64) => {
                let bytes = B64.decode(b64)
                    .map_err(|e| io_error(format!("invalid KVS_KEY_B64: {e}")))?;
                Crypto::from_key_bytes(&bytes)
                    .ok_or_else(|| io_error("KVS_KEY_B64 must be 32 bytes when base64-decoded"))?
            }
            Err(_) => Crypto::none(),
        };
        Ok(KvStore {
            dir,
            index,
            readers,
            writer,
            active_gen,
            durability,
            since_last_sync_ops: 0, // set counter to 0 since just stored everything
            uncompacted_bytes: uncompacted, // also set to 0 above
            crypto, // encryption key
        })
    }
    /// Set the value for `key`.
    /// Appends a record, updates the index, maybe rotates/compacts/syncs.
    pub fn set(&mut self, key: String, value: String) -> Result<()> {
        // Build the line first so we know its length for rotation/accounting
        let line = if self.crypto.key.is_some() {
            let (n, c) = self.crypto
                .encrypt_value(&value)
                .ok_or_else(|| io_error("encryption failed"))?;
            serde_json::to_string(&Command::SetEnc { key: key.clone(), n, c })?
        } else {
            serde_json::to_string(&Command::Set { key: key.clone(), value })?
        };
        let rec_len = (line.as_bytes().len() + 1) as u64;

        self.rotate_if_needed(rec_len)?;
        self.writer.flush()?; // ensure accurate file length
        let offset = self.writer.get_ref().metadata()?.len();

        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?; // to kernel

        if let Some(old) = self.index.insert(
            key,
            Entry { generation: self.active_gen, pos: offset, len: rec_len },
        ) {
            // old Set is now garbage
            self.uncompacted_bytes = self.uncompacted_bytes.saturating_add(old.len);
        }

        self.bump_sync()?;
        self.maybe_compact()?;
        Ok(())
    }

    /// Get the value for `key`. Returns Ok(None) if the key is absent.
    pub fn get(&mut self, key: String) -> Result<Option<String>> {
        let Some(entry) = self.index.get(&key).copied() else { return Ok(None) };
        let r = self.ensure_reader(entry.generation)?;
        r.get_mut().seek(SeekFrom::Start(entry.pos))?;
        let mut line = String::new();
        r.read_line(&mut line)?;
        let cmd: Command = serde_json::from_str(&line)?;
        match cmd {
            Command::Set { value, .. } => Ok(Some(value)),
            Command::SetEnc { n, c, .. } => {
                let v = self.crypto
                    .decrypt_value(&n, &c)
                    .ok_or_else(|| io_error("decryption failed"))?;
                Ok(Some(v))
            }
            Command::Rm { .. } => Ok(None),
        }
    }

    /// Remove `key`. Returns KeyNotFound if absent.
    pub fn remove(&mut self, key: String) -> Result<()> {
        let Some(old) = self.index.get(&key).copied() else {
            return Err(KvsError::KeyNotFound);
        };

        let line = serde_json::to_string(&Command::Rm { key: key.clone() })?;
        let rec_len = (line.as_bytes().len() + 1) as u64;

        self.rotate_if_needed(rec_len)?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;

        self.index.remove(&key);
        // old Set is garbage; this Rm will be dropped by compaction too
        self.uncompacted_bytes = self.uncompacted_bytes.saturating_add(old.len + rec_len);

        self.bump_sync()?;
        self.maybe_compact()?;
        Ok(())
    }
fn ensure_reader(&mut self, generation: u64) -> Result<&mut BufReader<File>> {
        if !self.readers.contains_key(&generation) {
            let r = BufReader::new(File::open(segment_path(&self.dir, generation))?);
            self.readers.insert(generation, r);
        }
        Ok(self.readers.get_mut(&generation).unwrap())
    }

    fn bump_sync(&mut self) -> Result<()> {
        self.since_last_sync_ops += 1;
        let do_sync = match self.durability {
            Durability::Never => false,
            Durability::Always => true,
            Durability::RelaxedEvery(n) => self.since_last_sync_ops >= n,
        };
        if do_sync {
            self.writer.get_ref().sync_all()?;
            self.since_last_sync_ops = 0;
        }
        Ok(())
    }

    /// Rotate the active segment if adding `next_rec_len` would exceed 8 MiB.
    fn rotate_if_needed(&mut self, next_rec_len: u64) -> Result<()> {
        self.writer.flush()?;
        let current_len = self.writer.get_ref().metadata()?.len() as u64;
        if current_len + next_rec_len <= ROTATE_AFTER_BYTES {
            return Ok(());
        }
        let new_gen = self.active_gen + 1;
        let new_path = segment_path(&self.dir, new_gen);
        let writer = BufWriter::new(OpenOptions::new().create(true).append(true).open(&new_path)?);
        self.readers.insert(new_gen, BufReader::new(File::open(&new_path)?));
        self.writer = writer;
        self.active_gen = new_gen;
        Ok(())
    }

    /// Compact when enough garbage has accumulated: keep only latest `Set` per key.
    fn maybe_compact(&mut self) -> Result<()> {
        if self.uncompacted_bytes < COMPACT_THRESHOLD_BYTES {
            return Ok(());
        }

        let new_gen = self.active_gen + 1;
        let tmp = self.dir.join(format!("kvs.data.{}.tmp", new_gen));
        let mut out = BufWriter::new(File::create(&tmp)?);
        let mut new_index: HashMap<String, Entry> = HashMap::new();
        let mut written: u64 = 0;

        // Copy only live Set/SetEnc lines into the new segment; recompute pointers
        let index_entries: Vec<(String, Entry)> = self.index.iter().map(|(k, v)| (k.clone(), *v)).collect();
        for (k, entry) in index_entries {
            let r = self.ensure_reader(entry.generation)?;
            r.get_mut().seek(SeekFrom::Start(entry.pos))?;
            let mut line = String::new();
            r.read_line(&mut line)?;
            if line.is_empty() { continue; }
            out.write_all(line.as_bytes())?;
            let len = line.as_bytes().len() as u64;
            new_index.insert(k, Entry { generation: new_gen, pos: written, len });
            written += len;
        }
        out.flush()?; // optional: out.get_ref().sync_all()?;

        // Atomic swap-in
        let new_path = segment_path(&self.dir, new_gen);
        fs::rename(&tmp, &new_path)?;

        // Switch writer/reader to the compacted segment
        self.writer = BufWriter::new(OpenOptions::new().create(true).append(true).open(&new_path)?);
        self.readers.insert(new_gen, BufReader::new(File::open(&new_path)?));
        self.active_gen = new_gen;
        self.index = new_index;

        // Garbage-collect older segments
        let gens = list_segments(&self.dir)?;
        for g in gens.into_iter().filter(|g| *g < new_gen) {
            let _ = fs::remove_file(segment_path(&self.dir, g));
            self.readers.remove(&g);
        }

        self.uncompacted_bytes = 0;
        self.since_last_sync_ops = 0;
        Ok(())
    }
}

fn replay_segment(
    generation: u64,
    reader: &mut BufReader<File>,
    index: &mut HashMap<String, Entry>,
    uncompacted: &mut u64,
) -> Result<()> {
    let mut pos: u64 = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let bytes = reader.read_line(&mut line)?;
        if bytes == 0 { break; }
        let start = pos;
        pos += bytes as u64;

        if line.trim().is_empty() { continue; }
        let cmd: Command = serde_json::from_str(&line)?;
        match cmd {
            Command::Set { key, .. } | Command::SetEnc { key, .. } => {
                if let Some(old) = index.insert(key, Entry { generation, pos: start, len: bytes as u64 }) {
                    *uncompacted = uncompacted.saturating_add(old.len);
                }
            }
            Command::Rm { key } => {
                if let Some(old) = index.remove(&key) {
                    *uncompacted = uncompacted.saturating_add(old.len + bytes as u64);
                } else {
                    *uncompacted = uncompacted.saturating_add(bytes as u64);
                }
            }
        }
    }
    Ok(())
}

fn list_segments(dir: &Path) -> Result<Vec<u64>> {
    let mut gens = vec![];
    for e in fs::read_dir(dir)? {
        let e = e?;
        if !e.file_type()?.is_file() { continue; }
        let name = match e.file_name().into_string() { Ok(s) => s, Err(_) => continue };
        if let Some(suf) = name.strip_prefix("kvs.data.") {
            if suf.ends_with(".tmp") { continue; }
            if let Ok(generation) = suf.parse::<u64>() { gens.push(generation); }
        }
    }
    gens.sort_unstable();
    Ok(gens)
}
fn segment_path(dir: &Path, generation: u64) -> PathBuf {
    dir.join(format!("kvs.data.{}", generation))
}

fn io_error(msg: impl Into<String>) -> KvsError {
    KvsError::Io(std::io::Error::new(std::io::ErrorKind::Other, msg.into()))
}


