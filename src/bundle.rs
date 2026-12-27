//! Resolve only the reviewed payload adjacent to the real CLI executable.
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io;
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const INVALID: &str = "bundled core missing or invalid; verify and restore the complete package";

fn checked(root: &Path, name: &str, digest: &str) -> io::Result<PathBuf> {
    let dir = root.join("cores");
    let file = dir.join(name);
    let d = dir.symlink_metadata()?;
    let m = file.symlink_metadata()?;
    if !d.is_dir()
        || !m.is_file()
        || (d.permissions().mode() | m.permissions().mode()) & 0o022 != 0
        || m.permissions().mode() & 0o111 == 0
        || m.len() > 64 * 1024 * 1024
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut hash = Sha256::new();
    io::copy(&mut File::open(&file)?, &mut hash)?;
    if format!("{:x}", hash.finalize()) != digest {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn bundled(key: &str, name: &str) -> Result<PathBuf, &'static str> {
    let target = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        _ => return Err(INVALID),
    };
    let pins: serde_json::Value =
        serde_json::from_str(include_str!("../packaging/cores.lock.json")).map_err(|_| INVALID)?;
    let digest = pins[key]["assets"][target]["binary_sha256"]
        .as_str()
        .ok_or(INVALID)?;
    let exe = std::env::current_exe().map_err(|_| INVALID)?;
    checked(exe.parent().ok_or(INVALID)?, name, digest).map_err(|_| INVALID)
}

pub fn mosdns(path: Option<&String>) -> Result<PathBuf, &'static str> {
    if let Some(path) = path {
        let core = PathBuf::from(path);
        if !core.is_absolute() || !core.is_file() {
            return Err("supply an absolute path to a trusted MosDNS v5 executable");
        }
        Ok(core)
    } else {
        bundled("mosdns", "mosdns")
    }
}

// AGH has its own configuration and lifecycle. Never enter its first-run wizard
// implicitly, install services, or start a second DNS listener as a side effect.
pub fn agh(config: &str, work: &str, check: bool) -> Result<(), String> {
    let (config, work) = (Path::new(config), Path::new(work));
    if !config.is_absolute() || !config.is_file() || !work.is_absolute() || !work.is_dir() {
        return Err("supply absolute paths to an existing AGH config and work directory".into());
    }
    let mut cmd = Command::new(bundled("adguardhome", "AdGuardHome")?);
    cmd.arg("-c")
        .arg(config)
        .arg("-w")
        .arg(work)
        .arg("--no-check-update");
    if check {
        cmd.arg("--check-config");
    }
    Err(format!("exec AdGuard Home: {}", cmd.exec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn reject_wrong_missing_linked_and_writable_payloads() {
        let tmp = std::env::temp_dir().join(format!("kbox-core-{}", std::process::id()));
        fs::create_dir(&tmp).unwrap();
        let dir = tmp.join("cores");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        let core = dir.join("mosdns");
        let digest = format!("{:x}", Sha256::digest(b"fixture"));
        let check = || checked(&tmp, "mosdns", &digest);
        assert!(check().is_err());
        fs::write(&core, b"fixture").unwrap();
        for mode in [0o644, 0o777, 0o775] {
            fs::set_permissions(&core, fs::Permissions::from_mode(mode)).unwrap();
            assert!(check().is_err());
        }
        fs::set_permissions(&core, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(check().unwrap(), core);
        fs::write(&core, b"changed").unwrap();
        assert!(check().is_err());
        fs::write(&core, b"fixture").unwrap();
        fs::rename(&core, tmp.join("real")).unwrap();
        symlink(tmp.join("real"), &core).unwrap();
        assert!(check().is_err());
        fs::remove_dir_all(tmp).unwrap();
    }
}
