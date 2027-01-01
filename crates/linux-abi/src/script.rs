//! Programs that are scripts: files whose first line names the program to run them.
//!
//! The rules are those of Linux's `binfmt_script`.

use alloc::vec::Vec;

use snapfs_core::{FsOps, ObjHandle};

use crate::errno::Errno;
use crate::execve::EXEC_STRING_COST;

/// Bytes at the start of a file that are searched for the line. The rest of a longer line is lost.
pub const SCRIPT_HEAD_LEN: usize = 256;

/// The start of a program file. It is filled up with zeros if the file is shorter.
pub type ScriptHead = [u8; SCRIPT_HEAD_LEN];

/// Number of scripts that can have another script as their interpreter, one after another.
pub const MAX_NESTED_SCRIPTS: usize = 5;

/// The line at the start of a script: `#!interpreter argument`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ScriptLine<'a> {
    interpreter: &'a [u8],
    /// Everything behind the name, with spaces in it if there are any.
    argument: Option<&'a [u8]>,
}

const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn trim_start(line: &[u8]) -> &[u8] {
    let blanks = line.iter().take_while(|&&byte| is_blank(byte)).count();
    &line[blanks..]
}

fn trim_end(line: &[u8]) -> &[u8] {
    let blanks = line.iter().rev().take_while(|&&byte| is_blank(byte));
    &line[..line.len() - blanks.count()]
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    let nul = bytes.iter().position(|&byte| byte == 0);
    &bytes[..nul.unwrap_or(bytes.len())]
}

/// Returns the first line of a script, or `None` if the file is something else.
fn parse_script_line(head: &ScriptHead) -> Result<Option<ScriptLine<'_>>, Errno> {
    let Some(text) = head.strip_prefix(b"#!") else {
        return Ok(None);
    };
    let ends_name = |&byte: &u8| is_blank(byte) || byte == 0;
    let line = match text.iter().position(|&byte| byte == b'\n') {
        Some(end) => &text[..end],
        // Without the end of its name, the interpreter could be the wrong one.
        None if !trim_start(text).iter().any(ends_name) => return Err(Errno::ENOEXEC),
        None => &text[..text.len() - 1],
    };
    let line = trim_start(trim_end(line));
    if line.is_empty() {
        return Err(Errno::ENOEXEC);
    }
    let name_len = line.iter().position(ends_name);
    let (interpreter, rest) = line.split_at(name_len.unwrap_or(line.len()));
    if interpreter.is_empty() {
        return Err(Errno::EACCES);
    }
    let has_argument = rest.first().is_some_and(|&byte| byte != 0);
    Ok(Some(ScriptLine {
        interpreter,
        argument: has_argument.then(|| until_nul(trim_start(rest))),
    }))
}

/// Reads the start of `file`.
pub fn read_script_head<F: FsOps>(fs: &mut F, file: ObjHandle) -> Result<ScriptHead, Errno> {
    let mut head = [0; SCRIPT_HEAD_LEN];
    let mut len = 0;
    while len < head.len() {
        let read = fs.read(file, len as u64, &mut head[len..]);
        match read.map_err(Errno::from)? {
            0 => break,
            read => len += read,
        }
    }
    Ok(head)
}

/// Finds the program that has to be loaded to run the file at `path`: that file, or the
/// interpreter if it is a script. Then `argv` becomes the arguments of the interpreter.
///
/// `left` is what the arguments can still take of [`MAX_EXEC_MEMORY`](crate::execve::MAX_EXEC_MEMORY).
/// What the new ones take is subtracted from it.
///
/// `find` looks up a path, checks that the caller may execute the file, and reads its start.
pub fn find_program<T>(
    path: &[u8],
    argv: &mut Vec<Vec<u8>>,
    left: &mut usize,
    mut find: impl FnMut(&[u8]) -> Result<(T, ScriptHead), Errno>,
) -> Result<T, Errno> {
    let mut path = path.to_vec();
    for _ in 0..=MAX_NESTED_SCRIPTS {
        let (file, head) = find(&path)?;
        let Some(line) = parse_script_line(&head)? else {
            return Ok(file);
        };
        // The script takes the place of its own name in `argv[0]`.
        let interpreter = line.interpreter.to_vec();
        let argument = line.argument.map(<[u8]>::to_vec);
        let args = [Some(interpreter.clone()), argument, Some(path)];
        let replaced = argv.len().min(1);
        for arg in &argv[..replaced] {
            *left += EXEC_STRING_COST + arg.len();
        }
        for arg in args.iter().flatten() {
            let rest = left.checked_sub(EXEC_STRING_COST + arg.len());
            *left = rest.ok_or(Errno::E2BIG)?;
        }
        // `argv` can be so long that it must not double its size here.
        let added = args.iter().flatten().count() - replaced;
        let reserved = argv.try_reserve_exact(added);
        reserved.map_err(|_| Errno::ENOMEM)?;
        argv.splice(..replaced, args.into_iter().flatten());
        path = interpreter;
    }
    Err(Errno::ELOOP)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn head(text: &[u8]) -> ScriptHead {
        let mut head = [0; SCRIPT_HEAD_LEN];
        let len = text.len().min(head.len());
        head[..len].copy_from_slice(&text[..len]);
        head
    }

    #[test]
    fn script_lines_are_split_as_on_linux() {
        let sh = |argument| {
            Ok(Some(ScriptLine {
                interpreter: &b"/bin/sh"[..],
                argument,
            }))
        };
        for (text, want) in [
            (&b"#!/bin/sh\necho"[..], sh(None)),
            (b"#! \t/bin/sh \t\n", sh(None)),
            (b"#!/bin/sh -e\n", sh(Some(&b"-e"[..]))),
            (b"#!/bin/sh \t-e  -x \t\n", sh(Some(b"-e  -x"))),
            (b"#!/bin/sh -e\r\n", sh(Some(b"-e\r"))),
            // The end of the file ends the line, too.
            (b"#!/bin/sh", sh(None)),
            (b"#!/bin/sh -e", sh(Some(b"-e"))),
            (b"#!/bin/sh\0-e\n", sh(None)),
            (b"#!/bin/sh -e\0x\n", sh(Some(b"-e"))),
            (b"", Ok(None)),
            (b"#", Ok(None)),
            (b" #!/bin/sh\n", Ok(None)),
            (b"#!\n", Err(Errno::ENOEXEC)),
            (b"#! \t \n", Err(Errno::ENOEXEC)),
            (b"#!", Err(Errno::EACCES)),
        ] {
            assert_eq!(parse_script_line(&head(text)), want, "{text:?}");
        }
    }

    #[test]
    fn long_script_lines_lose_their_end_but_not_the_name() {
        let mut line = b"#!/bin/sh ".to_vec();
        line.resize(300, b'x');
        let long = head(&line);
        let argument = parse_script_line(&long).unwrap().unwrap().argument;
        assert_eq!(argument.unwrap().len(), SCRIPT_HEAD_LEN - 1 - 10);

        for blank_at in [2, 254, 255] {
            let mut line = [b'x'; 300];
            line[..2].copy_from_slice(b"#!");
            line[blank_at] = b' ';
            let result = parse_script_line(&head(&line)).map(|line| line.is_some());
            let want = if blank_at == 2 {
                Err(Errno::ENOEXEC)
            } else {
                Ok(true)
            };
            assert_eq!(result, want, "blank at {blank_at}");
        }
        assert_eq!(
            parse_script_line(&head(&[b"#!".to_vec(), vec![b' '; 300]].concat())),
            Err(Errno::ENOEXEC)
        );
    }

    #[test]
    fn the_arguments_from_scripts_are_limited() {
        // `s` adds "/bin/sh", "-e" and "s", and `t` adds "s" and "t".
        let find = |path: &[u8]| match path {
            b"/bin/sh" => Ok(((), head(b"\x7fELF"))),
            b"s" => Ok(((), head(b"#!/bin/sh -e\n"))),
            _ => Ok(((), head(b"#!s\n"))),
        };
        let cost = |args: &[&[u8]]| args.iter().map(|arg| EXEC_STRING_COST + arg.len()).sum();
        for (path, name, added) in [
            (
                &b"s"[..],
                Some(b"name".to_vec()),
                &[&b"/bin/sh"[..], b"-e", b"s"][..],
            ),
            (b"s", None, &[b"/bin/sh", b"-e", b"s"]),
            (b"t", Some(vec![]), &[b"/bin/sh", b"-e", b"s", b"t"]),
        ] {
            let mut argv = Vec::with_capacity(1000);
            argv.extend(name);
            let removed = argv
                .iter()
                .map(|arg: &Vec<u8>| EXEC_STRING_COST + arg.len());
            let need: usize = cost(added);
            let need = need - removed.sum::<usize>();
            let (argc, count) = (argv.len(), if argv.is_empty() { 0 } else { 1000 });
            argv.resize(count, vec![]);

            let mut left = need + 10;
            let mut full = argv.clone();
            assert_eq!(find_program(path, &mut full, &mut left, find), Ok(()));
            assert_eq!(left, 10);
            assert_eq!(full[..added.len()], *added);
            assert_eq!(full.len(), count - argc + added.len());
            assert!(full.capacity() < 1010, "{}", full.capacity());

            let found = find_program(path, &mut argv, &mut (need - 1), find);
            assert_eq!(found, Err(Errno::E2BIG));
        }
    }

    #[test]
    fn interpreters_get_the_path_of_the_script() {
        // `s<n>` is run by `s<n-1>`, and `s0` by a program.
        let run = |path: &[u8], argv: &[&[u8]]| {
            let mut argv = argv.iter().map(|arg| arg.to_vec()).collect();
            let found = find_program(path, &mut argv, &mut 10_000, |path| match path {
                b"/bin/sh" => Ok(("sh", head(b"\x7fELF"))),
                b"s0" => Ok(("s0", head(b"#!/bin/sh -e\n"))),
                [b's', n] => Ok(("s", head(&[b"#!s", &[n - 1][..], b"\n"].concat()))),
                _ => Err(Errno::ENOENT),
            });
            found.map(|found| (found, argv.join(&b' ')))
        };
        let want = |argv: &[u8]| Ok(("sh", argv.to_vec()));
        assert_eq!(run(b"/bin/sh", &[b"-sh", b"a"]), want(b"-sh a"));
        assert_eq!(run(b"s0", &[b"name", b"a"]), want(b"/bin/sh -e s0 a"));
        assert_eq!(run(b"s0", &[]), want(b"/bin/sh -e s0"));
        assert_eq!(run(b"s2", &[b"x", b"a"]), want(b"/bin/sh -e s0 s1 s2 a"));
        assert!(run(b"s4", &[]).is_ok());
        assert_eq!(run(b"s5", &[]), Err(Errno::ELOOP));
        assert_eq!(run(b"none", &[]), Err(Errno::ENOENT));
    }
}
