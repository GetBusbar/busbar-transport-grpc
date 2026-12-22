// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Ensures plugin source files do not reference internal `busbar_plugin_sdk` wire paths.

const ROOT: &str = "busbar_plugin_sdk";

const MODULES: &[&str] = &[
    "__wire", "records", "ffi", "types", "call", "wire", "bridge", "kinds",
];

const PAIRS: &[(&str, &str)] = &[
    ("need", "need"),
    ("need", "ChainBytes"),
    ("host", "Host"),
    ("host", "HostFns"),
    ("secret", "tag"),
    ("auth", "tag"),
    ("hook", "tag"),
    ("export", "tag"),
    ("store", "tag"),
    ("plane", "tag"),
    ("transport", "tag"),
];

const ITEMS: &[&str] = &["Call", "RawOut", "Status", "HostFns"];

#[derive(PartialEq)]
enum Tok {
    Word(String),
    Path,
    Open,
    Close,
    Comma,
}

fn scan(src: &str) -> Vec<(usize, String)> {
    let toks = tokens(src);
    let mut found = Vec::new();
    for i in 0..toks.len() {
        if toks[i].1 == Tok::Word(ROOT.into()) && toks.get(i + 1).is_some_and(|t| t.1 == Tok::Path)
        {
            walk_tree(&toks, i + 2, &mut vec![ROOT.to_owned()], &mut found);
        } else if toks[i].1 == Tok::Word(ROOT.into())
            && toks
                .get(i + 1)
                .is_some_and(|t| t.1 == Tok::Word("as".into()))
        {
            // Paths through a renamed root are not followed, so the rename itself is refused.
            found.push((toks[i].0, format!("{ROOT} as")));
        }
    }
    found
}

fn walk_tree(
    toks: &[(usize, Tok)],
    at: usize,
    prefix: &mut Vec<String>,
    found: &mut Vec<(usize, String)>,
) -> usize {
    match toks.get(at) {
        Some((line, Tok::Word(seg))) => {
            prefix.push(seg.clone());
            if banned(&prefix[1..]) {
                found.push((*line, prefix.join("::")));
            }
            if prefix.len() == 2
                && seg == "self"
                && toks
                    .get(at + 1)
                    .is_some_and(|t| t.1 == Tok::Word("as".into()))
            {
                found.push((*line, format!("{ROOT}::self as")));
            }
            let end = if toks.get(at + 1).is_some_and(|t| t.1 == Tok::Path) {
                walk_tree(toks, at + 2, prefix, found)
            } else {
                at + 1
            };
            prefix.pop();
            end
        }
        Some((_, Tok::Open)) => {
            let mut i = at + 1;
            while let Some((_, t)) = toks.get(i) {
                match t {
                    Tok::Close => return i + 1,
                    Tok::Comma => i += 1,
                    _ => {
                        let next = walk_tree(toks, i, prefix, found);
                        i = next.max(i + 1);
                    }
                }
            }
            i
        }
        _ => at,
    }
}

fn banned(path: &[String]) -> bool {
    match path {
        [first] => MODULES.contains(&first.as_str()) || ITEMS.contains(&first.as_str()),
        [first, second] => PAIRS.contains(&(first.as_str(), second.as_str())),
        _ => false,
    }
}

fn tokens(src: &str) -> Vec<(usize, Tok)> {
    let mut out = Vec::new();
    let (mut line, mut chars) = (1, src.chars().peekable());
    while let Some(c) = chars.next() {
        let mut look = chars.clone();
        match (c, look.next(), look.next()) {
            ('\n', _, _) => line += 1,
            ('/', Some('/'), _) => skip_to(&mut chars, &mut line, "\n"),
            ('/', Some('*'), _) => skip_to(&mut chars, &mut line, "*/"),
            ('"', _, _) => skip_string(&mut chars, &mut line, 0),
            ('\'', Some('\\'), _) => skip_to(&mut chars, &mut line, "'"),
            ('\'', Some(_), Some('\'')) => {
                chars.nth(1);
            }
            (':', Some(':'), _) => {
                chars.next();
                out.push((line, Tok::Path));
            }
            ('{', _, _) => out.push((line, Tok::Open)),
            ('}', _, _) => out.push((line, Tok::Close)),
            (',', _, _) => out.push((line, Tok::Comma)),
            (c, _, _) if c.is_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(c) = chars.next_if(|c| c.is_alphanumeric() || *c == '_') {
                    word.push(c);
                }
                if matches!(word.as_str(), "r" | "br") {
                    let mut ahead = chars.clone();
                    let mut hashes = 0;
                    while ahead.next_if_eq(&'#').is_some() {
                        hashes += 1;
                    }
                    if ahead.next_if_eq(&'"').is_some() {
                        chars = ahead;
                        skip_string(&mut chars, &mut line, hashes);
                        continue;
                    }
                    if word == "r" && hashes == 1 {
                        // A raw identifier: drop the prefix and lex the name as an ordinary word.
                        chars = ahead;
                        continue;
                    }
                }
                out.push((line, Tok::Word(word)));
            }
            _ => {}
        }
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

fn skip_to(chars: &mut Chars<'_>, line: &mut usize, end: &str) {
    let mut tail = String::new();
    for c in chars.by_ref() {
        if c == '\n' {
            *line += 1;
        }
        tail.push(c);
        if tail.ends_with(end) {
            return;
        }
    }
}

fn skip_string(chars: &mut Chars<'_>, line: &mut usize, hashes: usize) {
    while let Some(c) = chars.next() {
        match c {
            '\\' if hashes == 0 => {
                chars.next();
            }
            '\n' => *line += 1,
            '"' if (0..hashes).all(|_| chars.next_if_eq(&'#').is_some()) => return,
            _ => {}
        }
    }
}

fn scan_dir(dir: &std::path::Path, found: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("an entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        if path.is_dir() {
            if name != "tests" {
                scan_dir(&path, found);
            }
        } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
            for (line, sdk_path) in scan(&std::fs::read_to_string(&path).expect("a source file")) {
                found.push(format!("{}:{line}: names `{sdk_path}`", path.display()));
            }
        }
    }
}

#[test]
fn a_renamed_sdk_root_is_found() {
    for src in [
        "use busbar_plugin_sdk as sdk;\nfn f(_: sdk::ffi::X) {}",
        "use busbar_plugin_sdk::{self as sdk};\nfn f(_: sdk::__wire::Y) {}",
        "extern crate busbar_plugin_sdk as sdk;",
    ] {
        assert!(!scan(src).is_empty(), "{src}");
    }
    assert!(scan("use busbar_plugin_sdk::{self, json};").is_empty());
}

#[test]
fn a_raw_identifier_does_not_hide_the_source_after_it() {
    let found = scan("fn f(r#type: u8) {}\nuse busbar_plugin_sdk::ffi::X;");
    assert_eq!(found, [(2, "busbar_plugin_sdk::ffi".to_owned())]);
    let found = scan("use busbar_plugin_sdk::r#ffi::X;");
    assert_eq!(found, [(1, "busbar_plugin_sdk::ffi".to_owned())]);
    assert!(scan("const S: &str = r#\"busbar_plugin_sdk::ffi\"#;").is_empty());
}

#[test]
fn the_source_names_no_sdk_wire_path() {
    let mut found = Vec::new();
    for krate in [
        env!("CARGO_MANIFEST_DIR"),
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin"),
    ] {
        scan_dir(&std::path::Path::new(krate).join("src"), &mut found);
    }
    assert!(
        found.is_empty(),
        "the typed interface hides the wire:\n{}",
        found.join("\n")
    );
}
