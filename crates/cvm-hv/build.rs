//! Build script for `cvm-hv` checking `HV30_GUEST_ELF` when `hv30-conformance` is enabled.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(hv30_has_guest_elf)");
    println!("cargo:rerun-if-env-changed=HV30_GUEST_ELF");
    if std::env::var_os("CARGO_FEATURE_HV30_CONFORMANCE").is_some()
        && std::env::var_os("HV30_GUEST_ELF").is_some()
    {
        println!("cargo:rustc-cfg=hv30_has_guest_elf");
    }
}
