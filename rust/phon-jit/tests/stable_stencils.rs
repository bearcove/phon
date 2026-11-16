//! The stencils must compile with a stable rustc, on every host.
//!
//! `build.rs` only compiles `stencils/stencils.rs` on aarch64 macOS, and prefers
//! nightly there, so a stencil that only nightly can parse goes unnoticed until
//! a stable-only macOS build fails. These tests compile the stencils the way
//! `build.rs` does (`copypatch::extract::compile_object`'s flags) for the host,
//! with the toolchain running the tests: without `--cfg tailcall` (the stable
//! fallback) always, and with it on nightly when `rustc +nightly` exists.

use std::{path::Path, process::Command};

fn compile(pre_args: &[&str], tailcall: bool) -> Result<(), String> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("stencils/stencils.rs");
    let obj = Path::new(env!("CARGO_TARGET_TMPDIR")).join(if tailcall {
        "stencils-tailcall.o"
    } else {
        "stencils-stable.o"
    });
    let mut cmd = Command::new("rustc");
    cmd.args(pre_args);
    cmd.args([
        "--edition",
        "2021",
        "--emit=obj",
        "--crate-type=lib",
        "-O",
        "-C",
        "panic=abort",
        "-C",
        "relocation-model=static",
    ]);
    if tailcall {
        cmd.args(["--cfg", "tailcall"]);
    }
    cmd.arg("-o").arg(&obj).arg(&src);
    let out = cmd.output().map_err(|e| format!("running rustc: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

#[test]
fn stencils_compile_without_tailcall() {
    if let Err(stderr) = compile(&[], false) {
        panic!("stencils/stencils.rs does not compile without --cfg tailcall:\n{stderr}");
    }
}

#[test]
fn stencils_compile_with_tailcall_on_nightly() {
    let nightly = Command::new("rustc")
        .args(["+nightly", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !nightly {
        eprintln!("no `rustc +nightly`; skipping the tail-call compile");
        return;
    }
    if let Err(stderr) = compile(&["+nightly"], true) {
        panic!("stencils/stencils.rs does not compile with --cfg tailcall on nightly:\n{stderr}");
    }
}
