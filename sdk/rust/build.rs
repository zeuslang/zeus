use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lib_name = if env::var("CARGO_FEATURE_VM_ONLY").is_ok() {
        "zeus_vm"
    } else {
        "zeus_interp"
    };

    let lib_dir = if let Ok(dir) = env::var("ZEUS_LIB_DIR") {
        PathBuf::from(dir)
    } else {
        let candidates = [
            manifest_dir.join("../../build/sdk/lib"),
            manifest_dir.join("../../build/release"),
            manifest_dir.join("../../build/debug"),
        ];
        candidates
            .into_iter()
            .find(|p| p.join(format!("lib{lib_name}.a")).exists())
            .unwrap_or_else(|| manifest_dir.join("../../build/release"))
    };

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static={lib_name}");
    if cfg!(not(target_os = "windows")) {
        println!("cargo:rustc-link-lib=m");
    }
    println!("cargo:rerun-if-env-changed=ZEUS_LIB_DIR");
    println!("cargo:rerun-if-changed={}/lib{lib_name}.a", lib_dir.display());
}
