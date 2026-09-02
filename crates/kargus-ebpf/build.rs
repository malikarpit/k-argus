fn main() {
    println!("cargo:rerun-if-changed=src/c/bpf_shim.c");
    println!("cargo:rerun-if-changed=src/c/bpf_shim.h");

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    let mut build = cc::Build::new();
    build
        .file("src/c/bpf_shim.c")
        .include("src/c")
        .flag_if_supported("-Wall")
        .flag_if_supported("-Wextra");

    build.compile("kargus_bpf_shim");

    if target_os == "linux" {
        println!("cargo:rustc-link-lib=bpf");
        println!("cargo:rustc-link-lib=elf");
        println!("cargo:rustc-link-lib=z");
    }
}
