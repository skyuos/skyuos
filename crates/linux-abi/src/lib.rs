//! Pruned Linux syscall ABI, task/FD tables, VMA management, and ELF loading.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
mod tests {
    #[test]
    fn crate_smoke() {}
}
