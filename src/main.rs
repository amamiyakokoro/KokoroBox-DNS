mod client_tls;
mod doctor;
mod explain;
mod filter;
mod networks;
mod policy;
mod proxy;
mod records;
mod resolution;

use policy::{Policy, RemotePath};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::{
    fs::{OpenOptionsExt, PermissionsExt},
    process::CommandExt,
};
use std::path::Path;
use std::process::{Command, ExitCode};

const USAGE: &str = "kokorobox-dns check POLICY.json [CONFIG.json]
kokorobox-dns doctor POLICY.json
kokorobox-dns explain POLICY.json NAME QTYPE
kokorobox-dns render POLICY.json CONFIG.json
kokorobox-dns run POLICY.json CONFIG.json /absolute/path/to/trusted/mosdns

explain predicts an IN query offline. It does not send a query or observe a live route.
For check, explain, render and run, append --proxy on|off|IP:PORT to override the remote route only.
on reads kokorobox status --json from stdin. off selects direct TLS.
Use the same override when rendering, checking and running.

render creates a new file. check is offline. run checks both files, then
replaces this process with the explicitly supplied MosDNS v5 executable.";

fn load_policy(policy: &str, via: Option<RemotePath>) -> Result<Policy, String> {
    let bytes = fs::read(policy).map_err(|e| format!("read policy: {e}"))?;
    let mut policy: Policy = serde_json::from_slice(&bytes).map_err(|e| format!("policy: {e}"))?;
    if let Some(path) = via {
        policy.remote_path = path;
    }
    Ok(policy)
}

fn compile(policy: &str, via: Option<RemotePath>) -> Result<Vec<u8>, String> {
    let policy = load_policy(policy, via)?;
    let output = policy.compile()?;
    if let Some(tls) = &policy.client_tls {
        tls.check_files()?;
    }
    let mut config = serde_json::to_vec_pretty(&output).map_err(|e| e.to_string())?;
    config.push(b'\n');
    Ok(config)
}

fn config_path(path: &str) -> Result<&Path, String> {
    let path = Path::new(path);
    // Viper selects the configuration decoder from the filename.
    if path.extension().is_some_and(|ext| ext == "json") {
        Ok(path)
    } else {
        Err("MosDNS configuration filename must end in .json".into())
    }
}

fn verify(policy: &str, config: &str, via: Option<RemotePath>) -> Result<(), String> {
    let expected = compile(policy, via)?;
    let path = config_path(config)?;
    let meta = path
        .symlink_metadata()
        .map_err(|e| format!("inspect config: {e}"))?;
    if !meta.is_file() {
        return Err("expected an existing regular config file (no symlinks)".into());
    }
    if meta.permissions().mode() & 0o022 != 0 {
        return Err("config must not be writable by group or others".into());
    }
    if fs::read(path).map_err(|e| format!("read config: {e}"))? != expected {
        return Err("config differs from policy output; render a fresh file".into());
    }
    Ok(())
}

fn render(policy: &str, config: &str, via: Option<RemotePath>) -> Result<(), String> {
    let bytes = compile(policy, via)?;
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(config_path(config)?)
        .map_err(|e| format!("create config: {e}"))?;
    write_config(file, &bytes).map_err(|e| format!("write config: {e}"))
}

fn write_config(mut file: fs::File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

fn execute(args: &[String]) -> Result<(), String> {
    let (args, via) = match args {
        [rest @ .., flag, value]
            if flag == "--proxy"
                && matches!(
                    rest.first().map(String::as_str),
                    Some("check" | "explain" | "render" | "run")
                ) =>
        {
            (rest, Some(proxy::parse(value)?))
        }
        _ => (args, None),
    };
    match args {
        [flag] if flag == "--help" || flag == "-h" => println!("{USAGE}"),
        [cmd, policy] if cmd == "doctor" && via.is_none() => {
            let policy = load_policy(policy, None)?;
            policy.compile()?;
            println!("{}", doctor::probe(policy.listen_port)?);
        }
        [cmd, policy, name, kind] if cmd == "explain" => {
            let policy = load_policy(policy, via).map_err(|_| "cannot load policy, run check")?;
            println!("{}", explain::predict(&policy, name, kind)?);
        }
        [cmd, policy] if cmd == "check" => {
            compile(policy, via)?;
            println!("OK: policy (offline)");
        }
        [cmd, policy, config] if cmd == "check" => {
            verify(policy, config, via)?;
            println!("OK: policy and generated config match (offline)");
        }
        [cmd, policy, config] if cmd == "render" => render(policy, config, via)?,
        [cmd, policy, config, core] if cmd == "run" => {
            verify(policy, config, via)?;
            let core = Path::new(core);
            if !core.is_absolute() || !core.is_file() {
                return Err("supply an absolute path to a trusted MosDNS v5 executable".into());
            }
            let error = Command::new(core).args(["start", "-c", config]).exec();
            return Err(format!("exec MosDNS: {error}"));
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match execute(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
