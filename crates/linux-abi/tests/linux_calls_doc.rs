//! Checks that `docs/linux-calls.md` names the calls that the kernel implements, and no others.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

const DOC: &str = include_str!("../../../docs/linux-calls.md");
const SOURCES: [&str; 2] = [
    include_str!("../src/syscall.rs"),
    include_str!("../src/futex_rseq.rs"),
];

/// Returns the names in the first column of the tables in the section `title`.
fn calls_in(title: &str) -> BTreeSet<String> {
    let sections = DOC.split("\n## ");
    let mut found = sections.filter_map(|section| section.strip_prefix(title));
    let section = found.next().expect(title);
    let rows = section.lines().filter(|line| line.starts_with("| `"));
    let columns = rows.map(|row| row.split('|').nth(1).unwrap());
    let names = columns.flat_map(|column| column.split('`').skip(1).step_by(2));
    names.map(String::from).collect()
}

#[test]
fn the_document_names_the_calls_that_the_kernel_implements() {
    let lines = SOURCES.iter().flat_map(|source| source.lines());
    let implemented: BTreeSet<String> = lines
        .filter_map(|line| line.strip_prefix("pub const SYS_"))
        .map(|rest| rest.split(':').next().unwrap().to_ascii_lowercase())
        .collect();
    assert_eq!(calls_in("Supported calls"), implemented);

    let unsupported = calls_in("Unsupported calls");
    let both: Vec<_> = unsupported.intersection(&implemented).collect();
    assert!(both.is_empty(), "listed as unsupported: {both:?}");

    let count = format!("implements {} of the", implemented.len());
    assert!(DOC.contains(&count), "the document should say: {count}");
}
