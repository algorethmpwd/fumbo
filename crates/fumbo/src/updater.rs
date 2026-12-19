//! Silent in-place updater. One explicit click downloads the portable
//! asset (Windows zip, Linux tarball/deb, macOS dmg), verifies SHA-256,
//! extracts to a temp staging dir, then a hidden helper copy of Fumbo
//! waits for the core, kills core+desktop, renames any locked exe out
//! of the way, replaces the installed files in place and relaunches.
//! No NSIS wizard, no folder prompt, no terminal.

use anyhow::{anyhow, Context, Result};
use fumbo_core::v06;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize)]
pub struct UpdateProgress {
    pub phase: String,
    pub percent: u8,
    pub message: String,
    pub error: String,
    pub done: bool,
    pub restarting: bool,
}

impl Default for UpdateProgress {
    fn default() -> Self {
        Self {
            phase: "idle".into(),
            percent: 0,
            message: String::new(),
            error: String::new(),
            done: false,
            restarting: false,
        }
    }
}

fn progress_slot() -> &'static Mutex<UpdateProgress> {
    static SLOT: OnceLock<Mutex<UpdateProgress>> = OnceLock::new();
    SLOT.get_or_init(|| Mutex::new(UpdateProgress::default()))
}

pub fn set_progress(phase: &str, percent: u8, message: &str) {
    if let Ok(mut p) = progress_slot().lock() {
        p.phase = phase.to_string();
        p.percent = percent.min(100);
        p.message = message.to_string();
        p.error.clear();
        p.done = percent >= 100;
        p.restarting = phase == "restarting";
    }
}

pub fn set_progress_error(message: &str) {
    if let Ok(mut p) = progress_slot().lock() {
        p.phase = "error".into();
        p.error = message.to_string();
        p.message = message.to_string();
        p.done = true;
        p.restarting = false;
    }
}

pub fn progress() -> UpdateProgress {
    progress_slot()
        .lock()
        .map(|p| p.clone())
        .unwrap_or_default()
}

#[derive(Clone, Debug, Serialize)]
pub struct UpdateInstallOutcome {
    pub latest: String,
    pub installer_name: String,
    pub saved_to: String,
    pub sha256: String,
    pub launched: bool,
    pub note: String,
}

fn run(cmd: &mut Command, what: &str) -> Result<()> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .with_context(|| format!("{what}: could not run {:?}", cmd.get_program()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(anyhow!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Reject archive entries that would escape the staging dir.
fn check_archive_entries(listing: &str) -> Result<()> {
    for line in listing.lines() {
        let e = line.trim().replace('\\', "/");
        if e.starts_with('/')
            || e.split('/').any(|p| p == "..")
            || e.contains(':') && e.len() > 1 && e.as_bytes()[1] == b':'
        {
            return Err(anyhow!("unsafe path in update archive: {e}"));
        }
    }
    Ok(())
}

fn extract_with_tar(archive: &Path, staging: &Path) -> Result<()> {
    // Windows 10+ ships bsdtar as tar.exe; Linux/macOS have tar too.
    // It reads both .zip and .tar.gz.
    let list = Command::new("tar")
        .arg("-tf")
        .arg(archive)
        .stdin(Stdio::null())
        .output()
        .context("tar not found to extract the update")?;
    if !list.status.success() {
        return Err(anyhow!(
            "could not list update archive: {}",
            String::from_utf8_lossy(&list.stderr).trim()
        ));
    }
    check_archive_entries(&String::from_utf8_lossy(&list.stdout))?;
    run(
        Command::new("tar")
            .arg("-xf")
            .arg(archive)
            .arg("-C")
            .arg(staging),
        "extract update archive",
    )
}

fn extract_deb(archive: &Path, staging: &Path) -> Result<()> {
    if run(
        Command::new("dpkg-deb").arg("-x").arg(archive).arg(staging),
        "extract .deb payload",
    )
    .is_ok()
    {
        return Ok(());
    }
    // Fallback: a .deb is an ar archive holding data.tar.*.
    let work = staging.join(".deb-work");
    std::fs::create_dir_all(&work)?;
    run(
        Command::new("ar").arg("x").arg(archive).current_dir(&work),
        "unpack .deb",
    )?;
    let data = std::fs::read_dir(&work)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .find(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().starts_with("data.tar"))
                .unwrap_or(false)
        })
        .ok_or_else(|| anyhow!(".deb has no data.tar payload"))?;
    extract_with_tar(&data, staging)?;
    let _ = std::fs::remove_dir_all(&work);
    Ok(())
}

fn extract_dmg(archive: &Path, staging: &Path) -> Result<()> {
    let mount = staging.join(".dmg-mount");
    std::fs::create_dir_all(&mount)?;
    run(
        Command::new("hdiutil")
            .args(["attach", "-nobrowse", "-readonly", "-mountpoint"])
            .arg(&mount)
            .arg(archive),
        "mount update dmg",
    )?;
    let result = copy_tree(&mount, staging);
    let _ = Command::new("hdiutil")
        .args(["detach", "-force"])
        .arg(&mount)
        .stdin(Stdio::null())
        .output();
    let _ = std::fs::remove_dir_all(&mount);
    result
}

pub fn copy_tree(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &target)?;
        } else if path.is_file() {
            std::fs::copy(&path, &target)?;
            copy_permissions(&path, &target);
        }
    }
    Ok(())
}

fn copy_permissions(src: &Path, dst: &Path) {
    if let Ok(meta) = std::fs::metadata(src) {
        let _ = std::fs::set_permissions(dst, meta.permissions());
    }
}

/// Extract a downloaded update asset into `staging`.
pub fn extract_asset(archive: &Path, staging: &Path) -> Result<()> {
    std::fs::create_dir_all(staging)?;
    let name = archive
        .file_name()
        .map(|n| n.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if name.ends_with(".zip") || name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        extract_with_tar(archive, staging)
    } else if name.ends_with(".deb") {
        extract_deb(archive, staging)
    } else if name.ends_with(".dmg") {
        extract_dmg(archive, staging)
    } else if name.ends_with(".appimage") {
        std::fs::copy(archive, staging.join("fumbo"))?;
        Ok(())
    } else {
        Err(anyhow!(
            "unsupported silent-update asset {name}; refusing to launch an installer wizard"
        ))
    }
}

fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// Find the payload dir inside staging: the dir holding the fumbo
/// binary (zip root, tar root, deb usr/bin, dmg root). A macOS
/// Fumbo.app bundle is returned as-is with `is_app` true.
pub fn find_payload(staging: &Path) -> Result<(PathBuf, bool)> {
    fn walk(dir: &Path, depth: usize) -> Option<(PathBuf, bool)> {
        if depth > 5 {
            return None;
        }
        let mut subdirs = Vec::new();
        for entry in std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok()) {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if path.is_dir() {
                if name.ends_with(".app") {
                    return Some((path, true));
                }
                subdirs.push(path);
            }
        }
        if dir.join(exe_name("fumbo")).is_file() {
            return Some((dir.to_path_buf(), false));
        }
        for sub in subdirs {
            if let Some(found) = walk(&sub, depth + 1) {
                return Some(found);
            }
        }
        None
    }
    walk(staging, 0).ok_or_else(|| anyhow!("update payload has no fumbo binary"))
}

fn unique_old_path(dest: &Path) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut candidate = dest.with_extension(format!("old-{}-{stamp}", std::process::id()));
    let mut n = 0;
    while candidate.exists() {
        n += 1;
        candidate = dest.with_extension(format!("old-{}-{stamp}-{n}", std::process::id()));
    }
    candidate
}

/// Replace one installed file with the staged one. A running exe is
/// locked for writing on Windows but can be renamed, so on any
/// failure the old file is renamed aside first, then the new file
/// moves in. Returns the renamed-aside old path, if any.
pub fn replace_file(staged: &Path, dest: &Path) -> Result<Option<PathBuf>> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("new-{}", std::process::id()));
    std::fs::copy(staged, &tmp)
        .with_context(|| format!("stage {} next to install", staged.display()))?;
    copy_permissions(staged, &tmp);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(&tmp) {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o755);
            let _ = std::fs::set_permissions(&tmp, perms);
        }
    }
    let mut old_aside = None;
    if dest.exists() {
        // Rename first: works even while the exe is running/locked.
        let aside = unique_old_path(dest);
        match std::fs::rename(dest, &aside) {
            Ok(()) => old_aside = Some(aside),
            Err(_) => {
                // Rename refused too; try removing (unlocked case).
                let _ = std::fs::remove_file(dest);
            }
        }
    }
    match std::fs::rename(&tmp, dest) {
        Ok(()) => Ok(old_aside),
        Err(e) => {
            // Roll back so the install is never left without a binary.
            if let Some(aside) = &old_aside {
                let _ = std::fs::rename(aside, dest);
            }
            let _ = std::fs::remove_file(&tmp);
            Err(anyhow!("replace {}: {e}", dest.display()))
        }
    }
}

/// Replace the installed Fumbo files in `install_dir` from the staged
/// payload. Only known Fumbo files are touched; project data, CA and
/// config live elsewhere and are never overwritten.
pub fn replace_install(payload: &Path, install_dir: &Path) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(install_dir)?;
    let mut olds = Vec::new();
    let mut replaced = 0;
    for base in ["fumbo", "fumbo-desktop"] {
        let staged = payload.join(exe_name(base));
        if staged.is_file() {
            if let Some(old) = replace_file(&staged, &install_dir.join(exe_name(base)))? {
                olds.push(old);
            }
            replaced += 1;
        }
    }
    let icon = payload.join("fumbo.ico");
    if icon.is_file() {
        if let Some(old) = replace_file(&icon, &install_dir.join("fumbo.ico"))? {
            olds.push(old);
        }
    }
    if replaced == 0 {
        return Err(anyhow!("update payload had no fumbo binary to install"));
    }
    Ok(olds)
}

fn dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".fumbo-update-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Where the update lands: the current install dir when writable,
/// else a per-user install (~/.local/bin on Linux, ~/Applications on
/// macOS) so no admin/dpkg prompt is needed.
pub fn target_install_dir(current_exe: &Path) -> PathBuf {
    let dir = current_exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    if dir_writable(&dir) {
        return dir;
    }
    let home = std::env::home_dir().unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        home.join("Applications")
    } else if cfg!(windows) {
        home.join("AppData").join("Local").join("Fumbo")
    } else {
        home.join(".local").join("bin")
    }
}

fn write_linux_desktop_entry(install_dir: &Path) {
    if cfg!(windows) || cfg!(target_os = "macos") {
        return;
    }
    if let Some(home) = std::env::home_dir() {
        let apps = home.join(".local/share/applications");
        if std::fs::create_dir_all(&apps).is_ok() {
            let entry = format!(
                "[Desktop Entry]\nType=Application\nName=Fumbo\nExec={}\nIcon=fumbo\nCategories=Network;Security;\nTerminal=false\n",
                install_dir.join("fumbo-desktop").display()
            );
            let _ = std::fs::write(apps.join("fumbo.desktop"), entry);
        }
    }
}

fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .stdin(Stdio::null())
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&pid.to_string()))
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Kill running Fumbo core + desktop so their exes unlock. The helper
/// runs under a different image name (fumbo-update-helper), so it
/// never kills itself.
pub fn kill_fumbo_processes() {
    #[cfg(windows)]
    {
        for image in ["fumbo-desktop.exe", "fumbo.exe"] {
            let _ = no_window(Command::new("taskkill").args(["/F", "/IM", image]))
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(windows))]
    {
        for name in ["fumbo-desktop", "fumbo"] {
            let _ = Command::new("pkill")
                .args(["-x", name])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

fn log_update(msg: &str) {
    if let Some(home) = std::env::home_dir() {
        let dir = home.join(".fumbo");
        let _ = std::fs::create_dir_all(&dir);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("fumbo.log"))
        {
            use std::io::Write as _;
            let _ = writeln!(f, "fumbo-update: {msg}");
        }
    }
}

/// Helper mode (`fumbo update apply ...`, hidden): wait for the old
/// core to exit, kill any remaining core/desktop, replace the install
/// in place (renaming locked exes aside), clean old files, relaunch.
pub fn apply_update(
    staging: &Path,
    install_dir: &Path,
    wait_pid: u32,
    relaunch: bool,
) -> Result<()> {
    apply_update_inner(staging, install_dir, wait_pid, relaunch, true)
}

pub fn apply_update_inner(
    staging: &Path,
    install_dir: &Path,
    wait_pid: u32,
    relaunch: bool,
    kill_processes: bool,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    while process_alive(wait_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    if kill_processes {
        kill_fumbo_processes();
        std::thread::sleep(Duration::from_millis(600));
    }

    let (payload, is_app) = find_payload(staging)?;
    let olds = if is_app {
        // macOS app bundle: swap the whole .app, renaming the old one.
        let app_name = payload
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "Fumbo.app".into());
        let dest = install_dir.join(&app_name);
        let mut olds = Vec::new();
        if dest.exists() {
            let aside = unique_old_path(&dest);
            std::fs::rename(&dest, &aside)
                .with_context(|| format!("rename old {}", dest.display()))?;
            olds.push(aside);
        }
        copy_tree(&payload, &dest)?;
        olds
    } else {
        replace_install(&payload, install_dir)?
    };
    write_linux_desktop_entry(install_dir);
    // Old renamed exes are unlocked now that the processes are dead.
    for old in &olds {
        if old.is_dir() {
            let _ = std::fs::remove_dir_all(old);
        } else {
            let _ = std::fs::remove_file(old);
        }
    }
    log_update(&format!(
        "silent update applied into {} ({} old file(s) cleaned)",
        install_dir.display(),
        olds.len()
    ));
    if relaunch {
        let desktop = install_dir.join(exe_name("fumbo-desktop"));
        let target = if desktop.is_file() {
            desktop
        } else if is_app {
            install_dir.join("Fumbo.app")
        } else {
            install_dir.join(exe_name("fumbo"))
        };
        let mut cmd = if cfg!(target_os = "macos")
            && target.extension().map(|e| e == "app").unwrap_or(false)
        {
            let mut c = Command::new("open");
            c.arg(&target).args(["--args", "--whatsnew"]);
            c
        } else {
            let mut c = Command::new(&target);
            if target
                .file_name()
                .map(|n| n.to_string_lossy().contains("desktop"))
                .unwrap_or(false)
            {
                c.arg("--whatsnew");
            }
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        no_window(&mut cmd);
        cmd.spawn()
            .with_context(|| format!("relaunch {}", target.display()))?;
        log_update(&format!("relaunched {}", target.display()));
    }
    Ok(())
}

/// Unique work dir per update attempt. A fixed temp/fumbo-update
/// staging dir races with itself: parallel installs (and the parallel
/// updater tests) delete, rewrite and extract the same archive and
/// staging files, which is a sharing violation on Windows.
pub fn unique_update_dir() -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("fumbo-update-{}-{nanos}-{n}", std::process::id()))
}

fn spawn_helper(staging: &Path, payload: &Path, install_dir: &Path) -> Result<()> {
    // Helper is a copy of the NEW fumbo binary under a different name,
    // in temp, so replacing/killing the installed exes cannot lock it.
    // It lives beside this attempt's staging dir, never at a fixed
    // path another attempt could replace while it runs.
    let helper_name = exe_name("fumbo-update-helper");
    let helper = staging
        .parent()
        .map(|p| p.join(&helper_name))
        .unwrap_or_else(|| std::env::temp_dir().join(&helper_name));
    if let Some(parent) = helper.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let source = {
        let staged = payload.join(exe_name("fumbo"));
        if staged.is_file() {
            staged
        } else {
            std::env::current_exe()?
        }
    };
    // Replace any stale helper (rename aside if it is somehow running).
    let _ = replace_file(&source, &helper);
    if !helper.is_file() {
        std::fs::copy(&source, &helper)?;
    }
    let mut cmd = Command::new(&helper);
    cmd.args([
        "update",
        "apply",
        "--staging",
        &staging.display().to_string(),
        "--install-dir",
        &install_dir.display().to_string(),
        "--wait-pid",
        &std::process::id().to_string(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    no_window(&mut cmd);
    cmd.spawn().context("start silent update helper")?;
    Ok(())
}

/// Download the silent-update asset, verify SHA-256 (release digest or
/// SHA256SUMS; refuses unverified), extract to temp staging. When
/// `launch` is true the hidden helper replaces the install in place
/// and relaunches; the caller then exits so files unlock. When false,
/// staging only (tests / CLI --no-launch). Explicit user action only.
pub async fn update_install(repo: &str, feed: &str, launch: bool) -> Result<UpdateInstallOutcome> {
    let result = update_install_inner(repo, feed, launch).await;
    if let Err(e) = &result {
        set_progress_error(&format!("{e:#}"));
    }
    result
}

async fn update_install_inner(
    repo: &str,
    feed: &str,
    launch: bool,
) -> Result<UpdateInstallOutcome> {
    set_progress("checking", 5, "Checking for the update...");
    let info = crate::gaps::update_check_feed(repo, feed).await?;
    if info.installer_url.is_empty() {
        return Err(anyhow!(
            "release {} has no silent-update asset for this OS. See {}",
            info.latest,
            info.download_url
        ));
    }
    set_progress(
        "downloading",
        20,
        &format!("Downloading {}...", info.installer_name),
    );
    let (status, bytes) = crate::gaps::http_get(&info.installer_url).await?;
    if status != 200 {
        return Err(anyhow!(
            "update download returned {status} from {}",
            info.installer_url
        ));
    }
    set_progress("verifying", 55, "Verifying SHA-256...");
    let mut expected = info.installer_sha256.clone();
    if expected.is_empty() && !info.checksums_url.is_empty() {
        let (s2, sums) = crate::gaps::http_get(&info.checksums_url).await?;
        if s2 == 200 {
            expected = v06::checksum_for(&String::from_utf8_lossy(&sums), &info.installer_name)
                .unwrap_or_default();
        }
    }
    if expected.is_empty() {
        return Err(anyhow!(
            "no SHA-256 published for {} (no digest, no SHA256SUMS entry). Refusing to install unverified bytes.",
            info.installer_name
        ));
    }
    if !v06::verify_checksum(&bytes, &expected) {
        return Err(anyhow!(
            "checksum MISMATCH for {}. Do not run it.",
            info.installer_name
        ));
    }
    let dir = unique_update_dir();
    let staging = dir.join("staging");
    std::fs::create_dir_all(&staging)?;
    let archive = dir.join(&info.installer_name);
    std::fs::write(&archive, &bytes)?;
    set_progress("extracting", 75, "Extracting update...");
    extract_asset(&archive, &staging)?;
    let (payload, _is_app) = find_payload(&staging)?;
    if !launch {
        set_progress("staged", 100, "Update downloaded, verified and staged.");
        return Ok(UpdateInstallOutcome {
            latest: info.latest,
            installer_name: info.installer_name,
            saved_to: archive.display().to_string(),
            sha256: expected.to_lowercase(),
            launched: false,
            note: format!(
                "verified and staged in {}; nothing replaced (--no-launch)",
                staging.display()
            ),
        });
    }
    let current = std::env::current_exe().unwrap_or_else(|_| PathBuf::from(exe_name("fumbo")));
    let install_dir = target_install_dir(&current);
    set_progress(
        "restarting",
        90,
        "Installing silently and restarting Fumbo...",
    );
    spawn_helper(&staging, &payload, &install_dir)?;
    // Give the API response a moment to reach the UI, then exit so the
    // helper can replace the (now unlocked) installed files.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        std::process::exit(0);
    });
    Ok(UpdateInstallOutcome {
        latest: info.latest.clone(),
        installer_name: info.installer_name,
        saved_to: archive.display().to_string(),
        sha256: expected.to_lowercase(),
        launched: true,
        note: format!(
            "silent update to {} installing in place; Fumbo will restart itself. No installer wizard.",
            info.latest
        ),
    })
}
