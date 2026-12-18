// Fumbo desktop: native window wrapping the embedded localhost UI.
// On launch it starts the fumbo server sidecar if nothing is already
// listening on 127.0.0.1:8090, and stops the sidecar it started when
// the window closes. A server the user started themselves is left
// alone. Binary lookup order: FUMBO_BIN env, fumbo(.exe) next to the
// desktop executable, then PATH.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Mutex;
use std::time::Duration;

struct Sidecar(Mutex<Option<Child>>);

fn server_up() -> bool {
    TcpStream::connect_timeout(
        &"127.0.0.1:8090".parse().expect("static addr"),
        Duration::from_millis(300),
    )
    .is_ok()
}

fn fumbo_binary() -> PathBuf {
    if let Ok(path) = std::env::var("FUMBO_BIN") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    let exe_name = if cfg!(windows) { "fumbo.exe" } else { "fumbo" };
    if let Ok(current) = std::env::current_exe() {
        if let Some(dir) = current.parent() {
            let sibling = dir.join(exe_name);
            if sibling.exists() {
                return sibling;
            }
            let dev = dir.join("../../../target/release").join(exe_name);
            if dev.exists() {
                return dev;
            }
        }
    }
    PathBuf::from(exe_name)
}

fn start_sidecar() -> Option<Child> {
    if server_up() {
        return None;
    }
    let scope = std::env::var("FUMBO_SCOPE").unwrap_or_else(|_| "127.0.0.1".to_string());
    let child = Command::new(fumbo_binary())
        .args(["serve", "--scope", &scope])
        .spawn()
        .ok()?;
    for _ in 0..50 {
        if server_up() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Some(child)
}

fn main() {
    let sidecar = Sidecar(Mutex::new(start_sidecar()));
    let app = tauri::Builder::default()
        .manage(sidecar)
        .build(tauri::generate_context!())
        .expect("error while building Fumbo desktop");
    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            use tauri::Manager;
            if let Some(state) = app_handle.try_state::<Sidecar>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Some(mut child) = guard.take() {
                        let _ = child.kill();
                        let _ = child.wait();
                    }
                }
            }
        }
    });
}
