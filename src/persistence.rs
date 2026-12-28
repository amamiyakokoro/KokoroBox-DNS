//! A snapshot is consumed once. A crash leaves no published state to replay.
mod dump;

use crate::console::{private_file, random};
use prost::Message;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Message)]
struct Snapshot {
    #[prost(int64, tag = "1")]
    saved: i64,
    // Order is fixed by the exact verified configuration in the checksum.
    #[prost(bytes, repeated, tag = "2")]
    routes: Vec<Vec<u8>>,
}

fn now() -> io::Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs() as i64)
}

fn read_private(path: &Path) -> io::Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    // SAFETY: geteuid takes no arguments.
    if !meta.is_file()
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(io::Error::other("unsafe cache file"));
    }
    if meta.len() > dump::LIMIT as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::read(path)
}

#[derive(serde::Serialize)]
pub struct Report {
    state: &'static str,
    #[serde(flatten)]
    stats: Option<dump::Stats>,
}

impl Report {
    fn cold(state: &'static str) -> Self {
        Self { state, stats: None }
    }

    pub fn valid(&self) -> bool {
        self.stats.is_some()
    }
}

type Decoded = (Report, Vec<Vec<u8>>);

// Opening the store takes the same nonblocking lock for inspection and startup.
// Only Cache creates a runtime directory or consumes the previous snapshot.
struct Store {
    lock: File,
    snapshot: PathBuf,
    binding: Sha256,
    routes: usize,
}

impl Store {
    fn open(dir: &Path, core: &Path, verified: &[u8], plugins: &[Value]) -> io::Result<Self> {
        let routes = plugins.iter().filter(|p| p["type"] == "cache").count();
        if routes == 0 {
            return Err(io::Error::other(
                "--cache-dir requires cache_entries > 0 on at least one route",
            ));
        }
        let meta = dir.symlink_metadata()?;
        // SAFETY: geteuid takes no arguments.
        if !dir.is_absolute()
            || dir.canonicalize()? != dir
            || !meta.is_dir()
            || meta.mode() & 0o777 != 0o700
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(io::Error::other(
                "expected absolute private cache directory (0700)",
            ));
        }
        // No untrusted ancestor may swap the directory below us.
        for parent in dir.ancestors().skip(1) {
            let m = parent.symlink_metadata()?;
            if (m.uid() != 0 && m.uid() != meta.uid())
                || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
            {
                return Err(io::Error::other("unsafe cache directory ancestor"));
            }
        }
        let lock = File::open(dir)?;
        // SAFETY: the descriptor stays open for the entire child lifetime.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::other("cannot lock cache directory"));
        }
        for item in fs::read_dir(dir)? {
            let item = item?;
            let name = item.file_name();
            if name != "kokorobox-cache-v1"
                && !name
                    .to_string_lossy()
                    .strip_prefix("runtime-")
                    .is_some_and(|id| id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(io::Error::other("use a dedicated cache directory"));
            }
        }
        let mut core_hash = Sha256::new();
        io::copy(&mut File::open(core)?, &mut core_hash)?;
        let binding = Sha256::new()
            .chain_update(b"kokorobox-v1")
            .chain_update(core_hash.finalize())
            .chain_update(Sha256::digest(verified));
        Ok(Self {
            lock,
            snapshot: dir.join("kokorobox-cache-v1"),
            binding,
            routes,
        })
    }

    fn checksum(&self, data: &[u8]) -> [u8; 32] {
        self.binding.clone().chain_update(data).finalize().into()
    }

    fn decode(&self, bytes: &[u8], clock: i64) -> Option<Decoded> {
        let (digest, data) = bytes.split_at_checked(32)?;
        if self.checksum(data) != digest {
            return None;
        }
        let snap = Snapshot::decode(data).ok()?;
        if snap.saved <= 0 || snap.routes.len() != self.routes {
            return None;
        }
        if snap.saved > clock {
            return Some((Report::cold("future"), Vec::new()));
        }
        let mut stats = dump::Stats::default();
        let routes = snap
            .routes
            .iter()
            .map(|v| dump::filter(v, clock, &mut stats).ok())
            .collect::<Option<Vec<_>>>()?;
        let state = if stats.eligible == 0 {
            "empty"
        } else {
            "ready"
        };
        Some((
            Report {
                state,
                stats: Some(stats),
            },
            routes,
        ))
    }

    fn read(&self, force: bool) -> io::Result<Option<Decoded>> {
        let data = match read_private(&self.snapshot) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::InvalidData => Vec::new(),
            Err(e) => return Err(e),
        };
        if force {
            return Ok(Some((Report::cold("forced"), Vec::new())));
        }
        Ok(Some(
            self.decode(&data, now()?)
                .unwrap_or_else(|| (Report::cold("invalid"), Vec::new())),
        ))
    }
}

pub fn inspect(dir: &Path, core: &Path, verified: &[u8]) -> io::Result<Report> {
    let config: Value = serde_json::from_slice(verified)?;
    let plugins = config["plugins"]
        .as_array()
        .ok_or(io::ErrorKind::InvalidData)?;
    let store = Store::open(dir, core, verified, plugins)?;
    Ok(store
        .read(false)?
        .map_or_else(|| Report::cold("missing"), |(report, _)| report))
}

pub struct Cache {
    pub report: Report,
    store: Store,
    work: PathBuf,
    pub config: PathBuf,
    routes: Vec<PathBuf>,
}

impl Cache {
    pub fn open(dir: &Path, core: &Path, verified: &[u8], cold_start: bool) -> io::Result<Self> {
        let invalid = io::ErrorKind::InvalidData;
        let mut config: Value = serde_json::from_slice(verified)?;
        let plugins = config["plugins"].as_array_mut().ok_or(invalid)?;
        let store = Store::open(dir, core, verified, plugins)?;
        let work = dir.join(format!("runtime-{}", random()?));
        fs::DirBuilder::new().mode(0o700).create(&work)?;
        let mut cache = Self {
            store,
            report: Report::cold("missing"),
            config: work.join("runtime.json"),
            work,
            routes: Vec::new(),
        };
        for p in plugins.iter_mut().filter(|p| p["type"] == "cache") {
            let path = cache.work.join(format!("route-{}.gz", cache.routes.len()));
            p["args"]["dump_file"] = json!(path.to_str().ok_or(invalid)?);
            cache.routes.push(path);
        }
        private_file(&cache.config, &serde_json::to_vec(&config)?)?;
        cache.restore(cold_start)?;
        Ok(cache)
    }

    // MosDNS logs a missing dump as an error even on first launch.
    fn cold(&self) -> io::Result<()> {
        let empty = dump::empty()?;
        for path in &self.routes {
            private_file(path, &empty)?;
        }
        Ok(())
    }

    fn restore(&mut self, cold_start: bool) -> io::Result<()> {
        let Some((report, routes)) = self.store.read(cold_start)? else {
            return self.cold();
        };
        fs::remove_file(&self.store.snapshot)?;
        self.store.lock.sync_all()?;
        self.report = report;
        if !self.report.valid() {
            if !cold_start {
                eprintln!("cache snapshot unusable or incompatible, starting cold");
            }
            return self.cold();
        }
        for (path, bytes) in self.routes.iter().zip(routes) {
            private_file(path, &bytes)?;
        }
        Ok(())
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_with(private_file)
    }

    fn save_with(&self, write: impl FnOnce(&Path, &[u8]) -> io::Result<()>) -> io::Result<()> {
        let mut snapshot = Snapshot {
            saved: now()?,
            routes: Vec::new(),
        };
        for path in &self.routes {
            snapshot
                .routes
                .push(dump::fresh(&read_private(path)?, snapshot.saved)?);
            if snapshot.encoded_len() + 32 > dump::LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let bytes = snapshot.encode_to_vec();
        let tmp = self.work.join("next");
        write(
            &tmp,
            &[self.store.checksum(&bytes).as_slice(), &bytes].concat(),
        )?;
        fs::rename(tmp, &self.store.snapshot)?;
        self.store.lock.sync_all()
    }
}

impl Drop for Cache {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.work).is_err() {
            eprintln!("could not clean private cache runtime directory");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn setup() -> (Temp, PathBuf, PathBuf) {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(random().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let core = root.join("core");
        let dir = root.join("state");
        private_file(&core, b"fixture").unwrap();
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        (Temp(root), core, dir)
    }
    const CONFIG: &[u8] = br#"{"plugins":[{"type":"cache","args":{}},{"type":"cache","args":{}}]}"#;

    #[test]
    fn safe_paths_lock_and_consumption() {
        let (root, core, dir) = setup();
        let link = root.0.join("link");
        symlink(&dir, &link).unwrap();
        assert!(Cache::open(&link, &core, CONFIG, false).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Cache::open(&dir, &core, CONFIG, false).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Cache::open(&dir, &core, br#"{"plugins":[]}"#, false).is_err());
        let cache = Cache::open(&dir, &core, CONFIG, false).unwrap();
        assert_ne!(cache.routes[0], cache.routes[1]);
        assert!(Cache::open(&dir, &core, CONFIG, false).is_err());
        let path = cache.store.snapshot.clone();
        cache.save().unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(cache.store.decode(&bytes, now().unwrap()).is_some());
        assert_eq!(cache.store.decode(&bytes, 1).unwrap().0.state, "future");
        drop(cache);
        fs::write(&core, b"other core").unwrap();
        let cache = Cache::open(&dir, &core, CONFIG, false).unwrap();
        assert!(cache.store.decode(&bytes, now().unwrap()).is_none());
        assert!(!path.exists());
        drop(cache); // abnormal shutdown, no save
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        for hard in [true, false] {
            if hard {
                fs::hard_link(&core, &path).unwrap();
            } else {
                symlink(&core, &path).unwrap();
            }
            assert!(Cache::open(&dir, &core, CONFIG, false).is_err());
            assert!(Cache::open(&dir, &core, CONFIG, true).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"other core");
            fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn cold_start_consumes_snapshot_once() {
        let (_root, core, dir) = setup();
        for (forced, expected) in [(false, false), (false, true), (true, false), (false, true)] {
            let cache = Cache::open(&dir, &core, CONFIG, forced).unwrap();
            assert_eq!(cache.report.valid(), expected);
            assert!(!cache.store.snapshot.exists());
            cache.save().unwrap();
        }
    }

    #[test]
    fn partial_write_does_not_republish_consumed_state() {
        let (_root, core, dir) = setup();
        Cache::open(&dir, &core, CONFIG, false)
            .unwrap()
            .save()
            .unwrap();
        let cache = Cache::open(&dir, &core, CONFIG, false).unwrap();
        assert!(cache.report.valid());
        let err = cache
            .save_with(|tmp, bytes| {
                private_file(tmp, &bytes[..bytes.len() / 2])?;
                Err(io::Error::from_raw_os_error(libc::ENOSPC))
            })
            .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOSPC));
        assert!(!cache.store.snapshot.exists());
        drop(cache);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let cold = Cache::open(&dir, &core, CONFIG, false).unwrap();
        assert_eq!(cold.report.state, "missing");
        cold.save().unwrap();
        drop(cold);
        assert!(inspect(&dir, &core, CONFIG).unwrap().valid());
    }

    #[test]
    fn incomplete_route_never_publishes_partial_state() {
        let (_root, core, dir) = setup();
        let cache = Cache::open(&dir, &core, CONFIG, false).unwrap();
        fs::write(&cache.routes[1], b"partial").unwrap();
        assert!(cache.save().is_err());
        assert!(!cache.store.snapshot.exists());
    }
}
