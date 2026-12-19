// Embed the Fumbo icon (lime F + magnifier on dark) into the Windows
// binaries so Explorer, Start Menu and shortcuts show it instead of
// the generic placeholder. No-op for non-Windows targets. Checks the
// TARGET os (not host) so Linux cross-builds embed it too.
fn main() {
    println!("cargo:rerun-if-changed=assets/fumbo.ico");
    println!("cargo:rerun-if-changed=assets/fumbo.rc");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let _ = embed_resource::compile("assets/fumbo.rc", embed_resource::NONE);
    }
}
