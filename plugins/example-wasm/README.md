# Example WASM plugin skeleton

Build Fumbo with the sandboxed WASM host:

```bash
cargo build --release --features wasm-plugins
```

A WASM plugin is a `cdylib` for `wasm32-unknown-unknown` exporting
`memory`, `alloc` and `fumbo_hook`. The JSON protocol is identical to
subprocess plugins (see ../README.md). Skeleton:

```rust
use std::alloc::{alloc as sys_alloc, Layout};

#[no_mangle]
pub extern "C" fn alloc(len: i32) -> i32 {
    let layout = Layout::from_size_align(len as usize, 1).unwrap();
    unsafe { sys_alloc(layout) as i32 }
}

#[no_mangle]
pub extern "C" fn fumbo_hook(ptr: i32, len: i32) -> i64 {
    let input = unsafe {
        std::slice::from_raw_parts(ptr as *const u8, len as usize)
    };
    let _text = String::from_utf8_lossy(input);
    let out = br#"{"findings":[]}"#;
    let out_ptr = alloc(out.len() as i32);
    unsafe {
        std::ptr::copy_nonoverlapping(out.as_ptr(), out_ptr as *mut u8, out.len());
    }
    ((out_ptr as i64) << 32) | out.len() as i64
}
```

Manifest:

```json
{
  "name": "my-wasm-plugin",
  "hooks": ["passive"],
  "wasm": "plugin.wasm"
}
```

Honest status: the host compiles and the ABI is implemented and
sandboxed (no imports). No example .wasm binary is shipped yet, so
the end-to-end WASM path is not covered by CI tests.
