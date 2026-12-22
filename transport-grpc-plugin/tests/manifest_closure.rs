// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies no workspace manifest depends on another `busbar-*` plugin repository (only core `busbar.git`).

use std::fs;
use std::path::Path;

fn git_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for line in text.lines() {
        let mut rest = line;
        while let Some(at) = rest.find("git") {
            let starts_key = !rest[..at]
                .ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
            rest = &rest[at + "git".len()..];
            if !starts_key {
                continue;
            }
            // A quoted key closes its quote before the `=`.
            let key_end = rest.strip_prefix(['"', '\'']).unwrap_or(rest);
            let Some(value) = key_end.trim_start().strip_prefix('=') else {
                continue;
            };
            let value = value.trim_start();
            let Some(quote) = value.chars().next().filter(|c| matches!(c, '"' | '\'')) else {
                continue;
            };
            let Some((url, after)) = value[1..].split_once(quote) else {
                break;
            };
            urls.push(url.to_owned());
            rest = after;
        }
    }
    urls
}

fn repo_name(url: &str) -> &str {
    let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or(url);
    last.strip_suffix(".git").unwrap_or(last)
}

#[test]
fn no_manifest_depends_on_another_plugin_repository() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut manifests = vec![root.join("Cargo.toml")];
    for entry in fs::read_dir(&root).expect("read the workspace root") {
        let member = entry.expect("entry").path().join("Cargo.toml");
        if member.is_file() {
            manifests.push(member);
        }
    }
    assert!(
        manifests.len() >= 3,
        "the workspace root and its members are read"
    );
    let mut offending = Vec::new();
    for manifest in &manifests {
        let text = fs::read_to_string(manifest).expect("read a manifest");
        for url in git_urls(&text) {
            let name = repo_name(&url);
            if name.starts_with("busbar-") {
                offending.push(format!("{}: {url}", manifest.display()));
            }
        }
    }
    assert!(
        offending.is_empty(),
        "a manifest depends on another plugin's repository (the SDK is core's `busbar.git`):\n{}",
        offending.join("\n")
    );
}

#[test]
fn every_toml_spelling_of_a_git_dependency_is_read() {
    let url = "https://github.com/GetBusbar/busbar-transport-http.git";
    for line in [
        format!("x = {{ git=\"{url}\" }}"),
        format!("x = {{ git  =  \"{url}\" }}"),
        format!("x = {{ git = '{url}' }}"),
        format!("x = {{ \"git\" = \"{url}\" }}"),
        format!("git = \"{url}\""),
    ] {
        assert_eq!(git_urls(&line), [url], "{line}");
    }
}

#[test]
fn a_repository_name_is_its_last_segment() {
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar.git"),
        "busbar"
    );
    assert_eq!(
        repo_name("https://github.com/GetBusbar/busbar-transport-http.git"),
        "busbar-transport-http"
    );
}
