//! Fumbo desktop launcher: double-click entry point. Starts the Fumbo
//! core (sibling `fumbo` binary) if the API is not already up, waits
//! for it, then opens the UI in a chromeless browser app window
//! (Chrome/Edge/Chromium --app mode) or the default browser.
//! No terminal needed. Free, no Electron, no download.
// GUI subsystem on Windows: double-clicking the shortcut opens the
// app window only, never a console. The CLI `fumbo serve` stays a
// terminal tool for developers.
#![cfg_attr(windows, windows_subsystem = "windows")]
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn api_up(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(800)));
    if s.write_all(b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 256];
    matches!(s.read(&mut buf), Ok(n) if n > 0 && String::from_utf8_lossy(&buf[..n]).contains("200"))
}

fn log_file() -> std::fs::File {
    let mut dir = std::env::home_dir().unwrap_or_else(|| PathBuf::from("."));
    dir.push(".fumbo");
    let _ = std::fs::create_dir_all(&dir);
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("fumbo.log"))
        .unwrap_or_else(|_| std::fs::File::create("/dev/null").unwrap())
}

fn log_line(msg: &str) {
    use std::io::Write as _;
    let _ = writeln!(log_file(), "fumbo-desktop: {msg}");
}

/// Hide the console window for child processes on Windows
/// (CREATE_NO_WINDOW). No-op elsewhere.
fn no_window(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

fn sibling_fumbo() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["fumbo", "fumbo.exe"] {
                let p = dir.join(name);
                if p.exists() {
                    return p;
                }
            }
        }
    }
    PathBuf::from(if cfg!(windows) { "fumbo.exe" } else { "fumbo" })
}

fn find_browser() -> Option<PathBuf> {
    let names = [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "msedge",
        "brave-browser",
        "brave",
    ];
    if let Some(p) = std::env::var_os("FUMBO_CHROME") {
        return Some(PathBuf::from(p));
    }
    for name in names {
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let p = dir.join(name);
                if p.is_file() {
                    return Some(p);
                }
                let e = dir.join(format!("{name}.exe"));
                if e.is_file() {
                    return Some(e);
                }
            }
        }
    }
    for p in [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    ] {
        let p = PathBuf::from(p);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

/// Native frameless window (Windows): tao window with NO native
/// decorations, so there is exactly ONE title bar - Fumbo's own dark
/// menu bar with lime icon, drag, minimize/maximize/close and edge
/// resize, all wired over wry IPC. No white native bar, no terminal.
/// Returns Err if WebView2/tao cannot start, caller falls back to the
/// chromeless browser app window (native bar only, in-page controls
/// hidden, still one bar).
#[cfg(windows)]
fn run_frameless(url: &str) -> Result<(), String> {
    // url may already carry ?whatsnew=1 after a silent update.
    use tao::dpi::{LogicalPosition, LogicalSize};
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder};
    use tao::window::{Icon, ResizeDirection, WindowBuilder};
    use wry::{Rect, WebViewBuilder};

    let event_loop = EventLoopBuilder::<String>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    let icon = Icon::from_rgba(
        include_bytes!("../../assets/fumbo-64.rgba").to_vec(),
        64,
        64,
    )
    .ok();
    let window = WindowBuilder::new()
        .with_title("Fumbo")
        .with_decorations(false)
        .with_inner_size(LogicalSize::new(1440.0, 900.0))
        .with_min_inner_size(LogicalSize::new(900.0, 560.0))
        .with_window_icon(icon)
        .build(&event_loop)
        .map_err(|e| format!("tao window: {e}"))?;
    let frameless_url = if url.contains('?') {
        format!("{url}&frameless=1")
    } else {
        format!("{url}?frameless=1")
    };
    let webview = WebViewBuilder::new()
        .with_url(&frameless_url)
        .with_ipc_handler(move |req| {
            let _ = proxy.send_event(req.body().clone());
        })
        .build(&window)
        .map_err(|e| format!("wry webview (WebView2 missing?): {e}"))?;
    log_line("frameless native window opened (one dark title bar)");
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(msg) => match msg.as_str() {
                "drag" => {
                    let _ = window.drag_window();
                }
                "min" => window.set_minimized(true),
                "max" => window.set_maximized(!window.is_maximized()),
                "close" => *control_flow = ControlFlow::Exit,
                "resize:e" => {
                    let _ = window.drag_resize_window(ResizeDirection::East);
                }
                "resize:w" => {
                    let _ = window.drag_resize_window(ResizeDirection::West);
                }
                "resize:s" => {
                    let _ = window.drag_resize_window(ResizeDirection::South);
                }
                "resize:se" => {
                    let _ = window.drag_resize_window(ResizeDirection::SouthEast);
                }
                _ => {}
            },
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *control_flow = ControlFlow::Exit,
            Event::WindowEvent {
                event: WindowEvent::Resized(size),
                ..
            } => {
                let scale = window.scale_factor();
                let _ = webview.set_bounds(Rect {
                    position: LogicalPosition::new(0.0, 0.0).into(),
                    size: LogicalSize::new(size.width as f64 / scale, size.height as f64 / scale)
                        .into(),
                });
            }
            _ => {}
        }
    });
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let check_only = args.iter().any(|a| a == "--check");
    let whatsnew = args.iter().any(|a| a == "--whatsnew");
    // Project open/save: --project PATH picks the .fumbo file
    // (created if missing); --scope HOST is repeatable and passed to
    // the core. Default project lives in ~/.fumbo/project.fumbo.
    let mut project_arg: Option<String> = None;
    let mut scope_args: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--project" => project_arg = it.next().cloned(),
            "--scope" => {
                if let Some(v) = it.next() {
                    scope_args.push(v.clone());
                }
            }
            _ => {}
        }
    }
    let api_port: u16 = std::env::var("FUMBO_API_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8090);
    let url = if whatsnew {
        format!("http://127.0.0.1:{api_port}/?whatsnew=1")
    } else {
        format!("http://127.0.0.1:{api_port}/")
    };
    let mut child: Option<Child> = None;
    if !api_up(api_port) {
        let core = sibling_fumbo();
        let project = project_arg
            .clone()
            .or_else(|| std::env::var("FUMBO_PROJECT").ok())
            .unwrap_or_else(|| {
                let mut p = std::env::home_dir().unwrap_or_else(|| PathBuf::from("."));
                p.push(".fumbo");
                let _ = std::fs::create_dir_all(&p);
                p.join("project.fumbo").display().to_string()
            });
        let mut cmd = Command::new(&core);
        cmd.args([
            "--project",
            &project,
            "serve",
            "--api-addr",
            &format!("127.0.0.1:{api_port}"),
        ]);
        for scope in &scope_args {
            cmd.args(["--scope", scope]);
        }
        // Server runs hidden in the background, output to
        // ~/.fumbo/fumbo.log - no terminal window, ever.
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(log_file()))
            .stderr(Stdio::from(log_file()));
        no_window(&mut cmd);
        match cmd.spawn() {
            Ok(c) => child = Some(c),
            Err(e) => {
                log_line(&format!("could not start {}: {e}", core.display()));
                std::process::exit(1);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while !api_up(api_port) {
            if Instant::now() > deadline {
                log_line(&format!("core did not come up on {url}"));
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
    log_line(&format!("core up at {url}"));
    if check_only {
        println!("fumbo-desktop check ok (core running, UI {url})");
        if let Some(mut c) = child {
            let _ = c.kill();
        }
        return;
    }
    // Preferred (Windows): native frameless window, one dark title
    // bar. FUMBO_NO_FRAMELESS=1 forces the browser app window.
    #[cfg(windows)]
    {
        if std::env::var_os("FUMBO_NO_FRAMELESS").is_none() {
            match run_frameless(&url) {
                Ok(()) => {
                    if let Some(mut c) = child {
                        let _ = c.kill();
                    }
                    return;
                }
                Err(e) => log_line(&format!("frameless failed, browser fallback: {e}")),
            }
        }
    }
    // Chromeless app window when a Chromium-family browser exists.
    let profile = std::env::temp_dir().join("fumbo-desktop-profile");
    let mut browser_child: Option<Child> = None;
    if let Some(browser) = find_browser() {
        let mut cmd = Command::new(&browser);
        cmd.args([
            format!("--app={url}"),
            format!("--user-data-dir={}", profile.display()),
            "--no-first-run".into(),
            "--window-size=1440,900".into(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        no_window(&mut cmd);
        browser_child = cmd.spawn().ok();
    }
    let opened = browser_child.is_some();
    if !opened {
        // Default browser fallback per OS.
        let mut cmd = if cfg!(target_os = "windows") {
            let mut c = Command::new("rundll32");
            c.args(["url.dll,FileProtocolHandler", &url]);
            c
        } else if cfg!(target_os = "macos") {
            let mut c = Command::new("open");
            c.arg(&url);
            c
        } else {
            let mut c = Command::new("xdg-open");
            c.arg(&url);
            c
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        no_window(&mut cmd);
        let _ = cmd.spawn();
    }
    log_line("desktop window opened");
    // Close handling: when the app window closes, stop the hidden
    // core we started. If the core was already running, leave it.
    if let Some(mut b) = browser_child {
        let _ = b.wait();
        if let Some(mut c) = child {
            let _ = c.kill();
        }
    } else if let Some(mut c) = child {
        let _ = c.wait();
    }
}
