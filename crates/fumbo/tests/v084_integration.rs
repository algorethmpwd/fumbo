//! v0.8.4: silent in-place updater. No NSIS wizard, locked exe
//! renamed aside, helper replaces install and relaunches.
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fumbo-v084-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn exe(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

#[test]
fn silent_asset_never_picks_setup_wizard() {
    let release = serde_json::json!({
        "tag_name": "v9.9.9",
        "html_url": "https://example.invalid/r",
        "assets": [
            {"name": "fumbo-9.9.9-setup.exe", "browser_download_url": "https://example.invalid/setup", "digest": "sha256:aa"},
            {"name": "fumbo-9.9.9-windows-portable.zip", "browser_download_url": "https://example.invalid/win.zip", "digest": "sha256:bb"},
            {"name": "fumbo_9.9.9_amd64.deb", "browser_download_url": "https://example.invalid/f.deb", "digest": "sha256:cc"},
            {"name": "fumbo-9.9.9-linux-x86_64.tar.gz", "browser_download_url": "https://example.invalid/linux.tar.gz", "digest": "sha256:dd"},
            {"name": "fumbo-9.9.9-macos.dmg", "browser_download_url": "https://example.invalid/mac.dmg", "digest": "sha256:ee"},
            {"name": "SHA256SUMS", "browser_download_url": "https://example.invalid/SHA256SUMS"}
        ]
    });
    let (name, _url, _digest, sums) = fumbo_core::v06::pick_installer_asset(&release);
    assert!(
        !name.contains("setup"),
        "silent updater picked wizard: {name}"
    );
    if cfg!(windows) {
        assert_eq!(name, "fumbo-9.9.9-windows-portable.zip");
    } else if cfg!(target_os = "macos") {
        assert_eq!(name, "fumbo-9.9.9-macos.dmg");
    } else {
        assert_eq!(name, "fumbo-9.9.9-linux-x86_64.tar.gz");
    }
    assert!(sums.ends_with("SHA256SUMS"));
}

#[test]
fn replace_install_renames_locked_old_exe_aside() {
    let root = temp_dir("replace");
    let payload = root.join("payload");
    let install = root.join("install");
    std::fs::create_dir_all(&payload).unwrap();
    std::fs::create_dir_all(&install).unwrap();
    std::fs::write(payload.join(exe("fumbo")), b"NEW-CORE").unwrap();
    std::fs::write(payload.join(exe("fumbo-desktop")), b"NEW-DESKTOP").unwrap();
    std::fs::write(payload.join("fumbo.ico"), b"NEW-ICON").unwrap();
    std::fs::write(install.join(exe("fumbo")), b"OLD-CORE").unwrap();
    std::fs::write(install.join(exe("fumbo-desktop")), b"OLD-DESKTOP").unwrap();
    std::fs::write(install.join("project.fumbo"), b"USER-DATA").unwrap();

    let olds = fumbo::updater::replace_install(&payload, &install).unwrap();
    assert_eq!(
        std::fs::read(install.join(exe("fumbo"))).unwrap(),
        b"NEW-CORE"
    );
    assert_eq!(
        std::fs::read(install.join(exe("fumbo-desktop"))).unwrap(),
        b"NEW-DESKTOP"
    );
    assert_eq!(
        std::fs::read(install.join("fumbo.ico")).unwrap(),
        b"NEW-ICON"
    );
    // User data untouched, old binaries renamed aside for cleanup.
    assert_eq!(
        std::fs::read(install.join("project.fumbo")).unwrap(),
        b"USER-DATA"
    );
    assert_eq!(olds.len(), 2);
    assert!(olds.iter().all(|p| p.exists()));
}

#[test]
fn apply_update_replaces_install_without_relaunch() {
    let root = temp_dir("apply");
    let staging = root.join("staging");
    let payload = staging.join("usr/bin");
    let install = root.join("install");
    std::fs::create_dir_all(&payload).unwrap();
    std::fs::create_dir_all(&install).unwrap();
    std::fs::write(payload.join(exe("fumbo")), b"NEW-CORE").unwrap();
    std::fs::write(payload.join(exe("fumbo-desktop")), b"NEW-DESKTOP").unwrap();
    std::fs::write(install.join(exe("fumbo")), b"OLD-CORE").unwrap();

    // wait_pid 0, no relaunch, no process kill: mock of the helper
    // replace step (real helper kills core+desktop first).
    fumbo::updater::apply_update_inner(&staging, &install, 0, false, false).unwrap();
    assert_eq!(
        std::fs::read(install.join(exe("fumbo"))).unwrap(),
        b"NEW-CORE"
    );
    assert_eq!(
        std::fs::read(install.join(exe("fumbo-desktop"))).unwrap(),
        b"NEW-DESKTOP"
    );
    // Old renamed files cleaned up by the helper.
    let leftovers: Vec<_> = std::fs::read_dir(&install)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".old-"))
        .collect();
    assert!(leftovers.is_empty(), "old files left: {leftovers:?}");
}

#[test]
fn extract_tarball_and_find_payload() {
    let root = temp_dir("extract");
    let payload = root.join("payload");
    std::fs::create_dir_all(&payload).unwrap();
    std::fs::write(payload.join(exe("fumbo")), b"NEW").unwrap();
    let archive = root.join("fumbo-9.9.9-linux-x86_64.tar.gz");
    let status = std::process::Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("-C")
        .arg(&payload)
        .arg(exe("fumbo"))
        .status()
        .unwrap();
    assert!(status.success());
    let staging = root.join("staging");
    fumbo::updater::extract_asset(&archive, &staging).unwrap();
    let (found, is_app) = fumbo::updater::find_payload(&staging).unwrap();
    assert!(!is_app);
    assert!(found.join(exe("fumbo")).is_file());
}

#[test]
fn ui_has_progress_bar_and_silent_wording() {
    let html = fumbo::ui::INDEX_HTML;
    assert!(html.contains("updatebar"), "progress bar missing");
    assert!(html.contains("/api/update/progress"));
    assert!(html.contains("Update now (silent, restarts itself)"));
    assert!(!html.contains("launch it?"), "old wizard wording left");
}

fn _unused(_: &Path) {}
