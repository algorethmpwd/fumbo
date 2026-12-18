// Fumbo desktop scaffold: a native window wrapping the embedded
// localhost UI served by `fumbo serve` on 127.0.0.1:8090.
// Start the server first; see ../README.md. Not shipped yet.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error while running Fumbo desktop");
}
