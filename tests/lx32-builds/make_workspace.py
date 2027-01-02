#!/usr/bin/env python3
"""Writes a Cargo workspace for the parallel build of run-qemu-lx32.sh.

Eight libraries that don't depend on each other, and a program that uses all of them. The code is
generated, so that the build takes long enough without any download. The output is always the same.
"""

import argparse
from pathlib import Path

CRATES = 8
MODULES = 12

MODULE = """
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Item{n} {{
    pub id: u64,
    pub name: String,
    pub tags: Vec<String>,
    pub parent: Option<Box<Item{n}>>,
}}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change{n} {{
    Add(Item{n}),
    Remove {{ id: u64 }},
    Rename {{ id: u64, name: String }},
    Tag {{ id: u64, tags: Vec<String> }},
    Many(Vec<Change{n}>),
}}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error{n} {{
    Missing(u64),
    Duplicate(u64),
}}

impl fmt::Display for Error{n} {{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {{
        match self {{
            Self::Missing(id) => write!(f, "item {{id}} is missing"),
            Self::Duplicate(id) => write!(f, "item {{id}} exists"),
        }}
    }}
}}

impl std::error::Error for Error{n} {{}}

#[derive(Clone, Debug, Default)]
pub struct Store{n} {{
    items: BTreeMap<u64, Item{n}>,
    log: Vec<Change{n}>,
}}

impl Store{n} {{
    pub fn apply(&mut self, change: Change{n}) -> Result<usize, Error{n}> {{
        let count = match &change {{
            Change{n}::Add(item) => {{
                if self.items.contains_key(&item.id) {{
                    return Err(Error{n}::Duplicate(item.id));
                }}
                self.items.insert(item.id, item.clone());
                1
            }}
            Change{n}::Remove {{ id }} => {{
                self.items.remove(id).ok_or(Error{n}::Missing(*id))?;
                1
            }}
            Change{n}::Rename {{ id, name }} => {{
                self.item(*id)?.name.clone_from(name);
                1
            }}
            Change{n}::Tag {{ id, tags }} => {{
                let item = self.item(*id)?;
                item.tags.extend(tags.iter().cloned());
                item.tags.sort();
                item.tags.dedup();
                item.tags.len()
            }}
            Change{n}::Many(changes) => {{
                let mut count = 0;
                for change in changes {{
                    count += self.apply(change.clone())?;
                }}
                return Ok(count);
            }}
        }};
        self.log.push(change);
        Ok(count)
    }}

    fn item(&mut self, id: u64) -> Result<&mut Item{n}, Error{n}> {{
        self.items.get_mut(&id).ok_or(Error{n}::Missing(id))
    }}

    pub fn sum(&self) -> u64 {{
        let ids: Vec<u64> = self.items.values().map(|item| item.id * {n} + 1).collect();
        let names = self.items.values().flat_map(|item| item.name.bytes()).map(u64::from);
        ids.iter().zip(names.chain(std::iter::repeat(3))).map(|(a, b)| a ^ b).sum()
    }}
}}

pub fn run(seed: u64) -> Result<u64, Box<dyn std::error::Error>> {{
    let mut store = Store{n}::default();
    for id in 0..16 {{
        let name = format!("item {{}}", id * seed);
        store.apply(Change{n}::Add(Item{n} {{ id, name, ..Item{n}::default() }}))?;
    }}
    store.apply(Change{n}::Many(vec![
        Change{n}::Remove {{ id: seed % 16 }},
        Change{n}::Rename {{ id: (seed + 1) % 16, name: "{n}".parse()? }},
        Change{n}::Tag {{ id: (seed + 2) % 16, tags: vec!["b".into(), "a".into(), "b".into()] }},
    ]))?;
    Ok(store.sum() + store.log.len() as u64)
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    root = parser.parse_args().directory
    names = [f"part{i}" for i in range(CRATES)]

    def write(path, text):
        path = root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def manifest(name, dependencies=""):
        head = f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n'
        write(f"{name}/Cargo.toml", f"{head}\n[dependencies]\n{dependencies}")

    members = ", ".join(f'"{name}"' for name in [*names, "app"])
    # Debug information and the cache for the next build would be most of the output.
    write(
        "Cargo.toml",
        f'[workspace]\nmembers = [{members}]\nresolver = "2"\n\n'
        + "[profile.dev]\ndebug = false\nincremental = false\n",
    )
    for i, name in enumerate(names):
        manifest(name)
        modules = range(i * MODULES, (i + 1) * MODULES)
        for n in modules:
            write(f"{name}/src/m{n}.rs", MODULE.format(n=n).lstrip())
        calls = "".join(f"    sum += m{n}::run(seed + {n})?;\n" for n in modules)
        write(
            f"{name}/src/lib.rs",
            "".join(f"pub mod m{n};\n" for n in modules)
            + "\npub fn run(seed: u64) -> Result<u64, Box<dyn std::error::Error>> {\n"
            + f"    let mut sum = 0;\n{calls}    Ok(sum)\n}}\n",
        )
    manifest("app", "".join(f'{name} = {{ path = "../{name}" }}\n' for name in names))
    write(
        "app/src/main.rs",
        "fn main() -> Result<(), Box<dyn std::error::Error>> {\n"
        + f"    let sums = [{', '.join(f'{name}::run({i})?' for i, name in enumerate(names))}];\n"
        + f"    assert!(sums.iter().all(|&sum| sum > {MODULES}));\n"
        + '    println!("LX32_PARALLEL_RESULT={}", sums.len());\n    Ok(())\n}\n',
    )


if __name__ == "__main__":
    main()
