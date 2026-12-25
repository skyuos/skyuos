//! Build script for `cvm-hv` checking conformance/first-boot embedded image env vars.

fn main() {
    println!("cargo:rustc-check-cfg=cfg(hv30_has_guest_elf)");
    println!("cargo:rerun-if-env-changed=HV30_GUEST_ELF");
    if std::env::var_os("CARGO_FEATURE_HV30_CONFORMANCE").is_some()
        && std::env::var_os("HV30_GUEST_ELF").is_some()
    {
        println!("cargo:rustc-cfg=hv30_has_guest_elf");
    }

    println!("cargo:rustc-check-cfg=cfg(it02_has_images)");
    println!("cargo:rerun-if-env-changed=IT02_P0_ELF");
    println!("cargo:rerun-if-env-changed=IT02_AGENT_ELF");
    println!("cargo:rerun-if-env-changed=IT02_DEK_HEX");
    if std::env::var_os("CARGO_FEATURE_IT02_FIRST_BOOT").is_some()
        && std::env::var_os("IT02_P0_ELF").is_some()
        && std::env::var_os("IT02_AGENT_ELF").is_some()
        && std::env::var_os("IT02_DEK_HEX").is_some()
    {
        println!("cargo:rustc-cfg=it02_has_images");
    }
}
