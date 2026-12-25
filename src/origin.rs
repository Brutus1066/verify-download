//! Where a file came from, as noted by the browser that downloaded it.
//!
//! Windows keeps the addresses in a second stream of the file, macOS and Linux in an extended
//! attribute. The note says what to check against, never that the file is genuine.

use crate::target::{self, Repo};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Origin {
    Release {
        project: Place,
        tag: Option<String>,
        /// The name it was published under.
        name: Option<String>,
    },
    /// An archive that GitHub made of the source code.
    SourceCode(String),
    /// Only that it came from GitHub.
    SomewhereOnGitHub,
    /// Another site.
    Elsewhere(String),
    /// Nothing was noted.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Named(Repo),
    /// GitHub's own number of the repository.
    Id(u64),
}

pub fn of(file: &Path) -> Origin {
    let noted = noted(file);
    let page = noted.page.as_deref().map(read);
    match (noted.address.as_deref().map(read), page) {
        // Some browsers shorten the address to the site. The page with the link says more.
        (None | Some(Origin::SomewhereOnGitHub), Some(page @ Origin::Release { .. })) => page,
        (Some(address), _) => address,
        (None, Some(Origin::SomewhereOnGitHub)) => Origin::SomewhereOnGitHub,
        (None, _) => Origin::Unknown,
    }
}

/// What one address says.
pub fn read(address: &str) -> Origin {
    let Some((scheme, rest)) = address.trim().split_once("://") else {
        return Origin::Unknown;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.to_ascii_lowercase();
    if scheme != "https" {
        return Origin::Elsewhere(host);
    }
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let parts: Vec<&str> = path.split('/').collect();
    match host.as_str() {
        "github.com" | "www.github.com" => match parts[..] {
            [owner, name, "archive", ..] => Origin::SourceCode(format!("{owner}/{name}")),
            _ => match target::parse_source(address.trim()) {
                Ok(source) => {
                    let name = match parts[..] {
                        [_, _, "releases", "download", _, .., file] => Some(decode(file)),
                        _ => None,
                    };
                    Origin::Release { project: Place::Named(source.repo), tag: source.tag, name }
                }
                Err(_) => Origin::SomewhereOnGitHub,
            },
        },
        "codeload.github.com" => match parts[..] {
            [owner, name, ..] => Origin::SourceCode(format!("{owner}/{name}")),
            _ => Origin::SomewhereOnGitHub,
        },
        // Where github.com sends the browser for the file itself.
        "release-assets.githubusercontent.com" | "objects.githubusercontent.com" => match parts[..] {
            [kind, id, ..] if kind.starts_with("github-production-release-asset") => match id.parse() {
                Ok(id) => Origin::Release { project: Place::Id(id), tag: None, name: name_in(query) },
                Err(_) => Origin::SomewhereOnGitHub,
            },
            _ => Origin::SomewhereOnGitHub,
        },
        _ => Origin::Elsewhere(host),
    }
}

/// `...&response-content-disposition=attachment%3B%20filename%3Da.zip&...`
fn name_in(query: &str) -> Option<String> {
    let value = query.split('&').find_map(|part| part.strip_prefix("response-content-disposition=").or(part.strip_prefix("rscd=")))?;
    let value = decode(&value.replace('+', " "));
    let name = value.split_once("filename=")?.1.trim().trim_matches('"');
    (!name.is_empty() && !name.contains(['/', '\\', '"'])).then(|| name.into())
}

fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let hex = bytes.get(at + 1..at + 3).filter(|hex| bytes[at] == b'%' && hex.iter().all(u8::is_ascii_hexdigit));
        match hex.and_then(|hex| u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()) {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Default)]
struct Noted {
    /// Where the file itself came from.
    address: Option<String>,
    /// The page with the link.
    page: Option<String>,
}

#[cfg(windows)]
fn noted(file: &Path) -> Noted {
    use std::io::Read;
    let mut stream = file.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let mut text = Vec::new();
    let read = std::fs::File::open(stream).and_then(|file| file.take(64 * 1024).read_to_end(&mut text));
    if read.is_err() {
        return Noted::default();
    }
    let text = String::from_utf8_lossy(&text);
    let value = |key: &str| text.lines().find_map(|line| line.trim().strip_prefix(key)).map(Into::into);
    Noted { address: value("HostUrl="), page: value("ReferrerUrl=") }
}

#[cfg(target_os = "macos")]
fn noted(file: &Path) -> Noted {
    let list = xattr::get(file, "com.apple.metadata:kMDItemWhereFroms").ok().flatten();
    let list = list.and_then(|bytes| plist::Value::from_reader(std::io::Cursor::new(bytes)).ok()).and_then(plist::Value::into_array);
    let mut texts = list.unwrap_or_default().into_iter().filter_map(plist::Value::into_string);
    Noted { address: texts.next(), page: texts.next() }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn noted(file: &Path) -> Noted {
    let value = |name: &str| xattr::get(file, name).ok().flatten().and_then(|bytes| String::from_utf8(bytes).ok());
    Noted { address: value("user.xdg.origin.url"), page: value("user.xdg.referrer.url") }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(repo: &str, tag: Option<&str>, name: Option<&str>) -> Origin {
        Origin::Release { project: Place::Named(Repo::parse(repo).unwrap()), tag: tag.map(Into::into), name: name.map(Into::into) }
    }

    /// As Edge 143 noted it on 2026-12-25, without the signatures.
    const EDGE: &str = "https://release-assets.githubusercontent.com/github-production-release-asset/1490560765/38cbcb65-3327-4ace-8997-a7fd7eabcedc?sp=r&sv=2018-11-09&sr=b&rscd=attachment%3B+filename%3DSHA256SUMS.txt&rsct=application%2Foctet-stream&response-content-disposition=attachment%3B%20filename%3DSHA256SUMS.txt&response-content-type=application%2Foctet-stream";

    #[test]
    fn reads_addresses() {
        assert_eq!(read(EDGE), Origin::Release { project: Place::Id(1490560765), tag: None, name: Some("SHA256SUMS.txt".into()) });
        assert_eq!(
            read("https://objects.githubusercontent.com/github-production-release-asset-2e65be/7/x?a=b"),
            Origin::Release { project: Place::Id(7), tag: None, name: None }
        );
        assert_eq!(read("https://github.com/a/b/releases/download/v1/a%20b.zip"), named("a/b", Some("v1"), Some("a b.zip")));
        assert_eq!(read("https://github.com/a/b/releases/tag/v1"), named("a/b", Some("v1"), None));
        assert_eq!(read("https://github.com/a/b/releases"), named("a/b", None, None));
        assert_eq!(read("https://github.com/"), Origin::SomewhereOnGitHub);
        assert_eq!(read("https://codeload.github.com/a/b/zip/refs/tags/v1"), Origin::SourceCode("a/b".into()));
        assert_eq!(read("https://github.com/a/b/archive/refs/tags/v1.zip"), Origin::SourceCode("a/b".into()));
        assert_eq!(read("about:internet"), Origin::Unknown);
    }

    /// A site can choose its own address, so only GitHub's own may name a project.
    #[test]
    fn other_sites_cannot_name_a_project() {
        for address in [
            "https://github.com.evil.example/a/b/releases/download/v1/a.zip",
            "https://github.com@evil.example/a/b",
            "https://evil.example/github.com/a/b",
            "https://release-assets.githubusercontent.com.evil.example/github-production-release-asset/7/x",
            "https://raw.githubusercontent.com/github-production-release-asset/7/x",
            "http://github.com/a/b/releases/download/v1/a.zip",
        ] {
            assert!(matches!(read(address), Origin::Elsewhere(_)), "{address}");
        }
        for name in ["%2e%2e%2fa", "a%5Cb", "", "%22%22"] {
            let address = format!(
                "https://release-assets.githubusercontent.com/github-production-release-asset/7/x?rscd=attachment%3B+filename%3D{name}"
            );
            assert_eq!(read(&address), Origin::Release { project: Place::Id(7), tag: None, name: None }, "{name}");
        }
    }

    #[test]
    fn decodes() {
        assert_eq!(decode("a%20b%"), "a b%");
        assert_eq!(decode("%C3%A9%zz%4"), "é%zz%4");
    }

    #[cfg(windows)]
    fn note(file: &Path, address: &str, page: Option<&str>) {
        let page = page.map(|page| format!("ReferrerUrl={page}\r\n")).unwrap_or_default();
        std::fs::write(format!("{}:Zone.Identifier", file.display()), format!("[ZoneTransfer]\r\nZoneId=3\r\n{page}HostUrl={address}\r\n"))
            .unwrap();
    }

    #[cfg(target_os = "macos")]
    fn note(file: &Path, address: &str, page: Option<&str>) {
        let list = [Some(address), page].into_iter().flatten().map(|text| plist::Value::String(text.into())).collect();
        let mut bytes = Vec::new();
        plist::Value::Array(list).to_writer_binary(&mut bytes).unwrap();
        xattr::set(file, "com.apple.metadata:kMDItemWhereFroms", &bytes).unwrap();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    fn note(file: &Path, address: &str, page: Option<&str>) {
        xattr::set(file, "user.xdg.origin.url", address.as_bytes()).unwrap();
        if let Some(page) = page {
            xattr::set(file, "user.xdg.referrer.url", page.as_bytes()).unwrap();
        }
    }

    #[test]
    fn reads_the_note_of_a_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.zip");
        std::fs::write(&file, "x").unwrap();
        assert_eq!(of(&file), Origin::Unknown);
        note(&file, EDGE, Some("https://github.com/other/one"));
        assert!(matches!(of(&file), Origin::Release { project: Place::Id(1490560765), .. }));
        note(&file, "https://github.com/", None);
        assert!(!matches!(of(&file), Origin::Elsewhere(_)));
        note(&file, "https://github.com/", Some("https://github.com/a/b/releases/tag/v1"));
        assert_eq!(of(&file), named("a/b", Some("v1"), None));
        // The page is on GitHub, the file is not.
        note(&file, "https://evil.example/a.zip", Some("https://github.com/a/b/releases/tag/v1"));
        assert_eq!(of(&file), Origin::Elsewhere("evil.example".into()));
    }
}
