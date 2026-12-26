//! The supervisor owns only its child, private session file and loopback listener.
use crate::{console_http, editor::Editor, RemotePath};
use serde_json::json;
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    net::TcpListener,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

static STOP: AtomicBool = AtomicBool::new(false);
extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn random() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

pub fn private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

struct Session(PathBuf);
impl Drop for Session {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn workspace(dir: &Path) -> Result<(), String> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(format!("create web directory: {e}")),
    }
    check_workspace(dir)
}
pub fn check_workspace(dir: &Path) -> Result<(), String> {
    let meta = dir.symlink_metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid takes no arguments and never fails.
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(
            "web directory must be private (0700), owned by this user and not a symlink".into(),
        );
    }
    Ok(())
}

pub fn launch(
    policy: &str,
    dns: Option<(&str, &Path)>,
    via: Option<RemotePath>,
    options: &[String],
) -> Result<(), String> {
    let (mut port, mut dir, mut log, mut cache_dir) = (None, None, None, None);
    let mut no_web = false;
    let mut cold_start = false;
    let mut args = options.iter();
    while let Some(flag) = args.next() {
        if flag == "--no-web" && dns.is_some() && !no_web {
            no_web = true;
            continue;
        }
        if flag == "--cold-start" && dns.is_some() && !cold_start {
            cold_start = true;
            continue;
        }
        let value = args.next().ok_or("missing option value")?;
        match flag.as_str() {
            "--cache-dir" if dns.is_some() && cache_dir.is_none() => {
                cache_dir = Some(Path::new(value))
            }
            "--web-port" if port.is_none() => {
                port = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|n| {
                            (*n == 0 || *n >= 1024) && value.bytes().all(|c| c.is_ascii_digit())
                        })
                        .ok_or("expected --web-port 0 or 1024..65535")?,
                );
            }
            "--web-dir" if dir.is_none() => dir = Some(PathBuf::from(value)),
            "--web-log" if log.is_none() => log = Some(PathBuf::from(value)),
            _ => return Err("invalid or duplicate web option".into()),
        }
    }
    if cold_start && cache_dir.is_none() {
        return Err("--cold-start requires --cache-dir".into());
    }
    if no_web {
        if port.is_some() || dir.is_some() || log.is_some() {
            return Err("--no-web conflicts with web options".into());
        }
        let (config, core) = dns.ok_or("expected run")?;
        let verified = crate::compile(policy, via)?;
        crate::verify_output(config, &verified)?;
        if let Some(dir) = cache_dir {
            signals()?;
            let cache = crate::persistence::Cache::open(dir, core, &verified, cold_start)
                .map_err(|e| format!("cache: {e}"))?;
            return supervise(config, core, None, Some(cache));
        }
        return Err(format!(
            "exec MosDNS: {}",
            Command::new(core).args(["start", "-c", config]).exec()
        ));
    }
    let dir = dir.unwrap_or_else(|| Path::new(policy).with_extension("web"));
    let listener = TcpListener::bind(("127.0.0.1", port.unwrap_or(0)))
        .map_err(|e| format!("web bind failed: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let (editor, verified) = Editor::open(
        policy,
        via,
        dir.clone(),
        log,
        addr.port(),
        dns.map(|(config, _)| config),
    )?;
    workspace(&dir)?;
    let token = random().map_err(|e| e.to_string())?;
    let session_path = dir.join("session.json");
    let url = format!("http://{addr}/");
    signals()?;
    private_file(
        &session_path,
        json!({"url":url,"token":token}).to_string().as_bytes(),
    )
    .map_err(|e| {
        format!("create web session (check for another run or stale session.json): {e}")
    })?;
    let _session = Session(session_path);
    if io::stderr().is_terminal() {
        let _ = writeln!(
            io::stderr(),
            "Web: {url}  Session: {}",
            dir.join("session.json").display()
        );
    }
    let site = console_http::Site::new(editor, addr, token);
    let web = Some((listener, site));
    let Some((config, core)) = dns else {
        return serve(web, None);
    };
    let cache = cache_dir
        .map(|d| crate::persistence::Cache::open(d, core, &verified, cold_start))
        .transpose()
        .map_err(|e| format!("cache: {e}"))?;
    supervise(config, core, web, cache)
}

type Web = (TcpListener, console_http::Site);

fn signals() -> Result<(), String> {
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only sets a lock-free atomic flag.
        if unsafe { libc::signal(sig, stop as *const () as libc::sighandler_t) } == libc::SIG_ERR {
            return Err("cannot register termination handler".into());
        }
    }
    Ok(())
}

fn supervise(
    config: &str,
    core: &Path,
    mut web: Option<Web>,
    cache: Option<crate::persistence::Cache>,
) -> Result<(), String> {
    let mut command = Command::new(core);
    command.args(["start", "-c"]);
    if let Some(state) = &cache {
        command.arg(&state.config);
        // SAFETY: umask is async-signal-safe and affects only this child.
        unsafe {
            command.pre_exec(|| {
                libc::umask(0o077);
                Ok(())
            });
        }
    } else {
        command.arg(config);
    }
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id();
        // SAFETY: only async-signal-safe syscalls between fork and exec.
        unsafe {
            command.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
    }
    let mut child = command.spawn().map_err(|e| format!("exec MosDNS: {e}"))?;
    let skip_save = Arc::new(AtomicBool::new(false));
    if let Some((_, site)) = &mut web {
        site.started(
            child.id(),
            cache
                .as_ref()
                .map(|state| (&state.report, skip_save.clone())),
        );
    }
    let result = serve(web, Some(&mut child));
    if child.try_wait().ok().flatten().is_none() {
        // SAFETY: this is our own unreaped child, never a PID from a request.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(if cache.is_some() { 8 } else { 2 });
        while Instant::now() < deadline && matches!(child.try_wait(), Ok(None)) {
            thread::sleep(Duration::from_millis(25));
        }
        if matches!(child.try_wait(), Ok(None)) {
            let _ = child.kill();
        }
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    result?;
    if let Some(state) = cache {
        if !status.success() {
            return Err(format!("MosDNS exited: {status}"));
        }
        if STOP.load(Ordering::Relaxed)
            && !skip_save.load(Ordering::SeqCst)
            && state.save().is_err()
        {
            eprintln!("cache snapshot save or sync failed, use cache-check before startup");
        }
    }
    Ok(())
}

fn serve(web: Option<Web>, mut child: Option<&mut Child>) -> Result<(), String> {
    let web = web.map(|(listener, site)| (listener, Arc::new(site)));
    while !STOP.load(Ordering::Relaxed) {
        if let Some(status) = child
            .as_deref_mut()
            .map(Child::try_wait)
            .transpose()
            .map_err(|e| e.to_string())?
            .flatten()
        {
            return if status.success() {
                Ok(())
            } else {
                Err(format!("MosDNS exited: {status}"))
            };
        }
        let Some((listener, site)) = &web else {
            thread::sleep(Duration::from_millis(25));
            continue;
        };
        match listener.accept() {
            Ok((stream, _)) => {
                if Arc::strong_count(site) > 16 {
                    continue;
                }
                let shared = site.clone();
                let _ = thread::Builder::new()
                    .name("local-admin".into())
                    .spawn(move || shared.handle(stream));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("web listener: {e}")),
        }
    }
    Ok(())
}
