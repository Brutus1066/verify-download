//! What the user wants to check against: a repository, a tag, a digest.

use std::fmt;

/// A repository on github.com. The parts are safe to put in a URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repo {
    pub owner: String,
    pub name: String,
}

impl fmt::Display for Repo {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}/{}", self.owner, self.name)
    }
}

impl Repo {
    pub fn parse(text: &str) -> Result<Self, String> {
        let wrong = || format!("{text:?} is not a repository; write it as OWNER/NAME");
        let (owner, name) = text.split_once('/').ok_or_else(wrong)?;
        let name = name.strip_suffix(".git").unwrap_or(name);
        let owner_ok = (1..=100).contains(&owner.len())
            && !owner.starts_with('-')
            && owner
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        let name_ok = (1..=100).contains(&name.len())
            && name != "."
            && name != ".."
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !owner_ok || !name_ok {
            return Err(wrong());
        }
        Ok(Self {
            owner: owner.into(),
            name: name.into(),
        })
    }

    /// GitHub ignores case in names.
    pub fn is_same(&self, other: &Repo) -> bool {
        self.owner.eq_ignore_ascii_case(&other.owner) && self.name.eq_ignore_ascii_case(&other.name)
    }
}

/// `OWNER/NAME`, or any github.com page of the repository. The page of one
/// release also names its tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub repo: Repo,
    pub tag: Option<String>,
}

pub fn parse_source(text: &str) -> Result<Source, String> {
    let text = text.trim();
    let path = match text.split_once("://") {
        None => text.strip_prefix("github.com/").unwrap_or(text),
        Some(("https" | "http", rest)) => rest
            .strip_prefix("github.com/")
            .or_else(|| rest.strip_prefix("www.github.com/"))
            .ok_or("only repositories on github.com can be checked")?,
        Some(_) => return Err("only repositories on github.com can be checked".into()),
    };
    let is_page = path.len() != text.len();
    let path = path.split(['?', '#']).next().unwrap_or("");
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    if parts.len() > 2 && !is_page {
        return Err(format!(
            "{text:?} is not a repository; write it as OWNER/NAME"
        ));
    }
    let repo = Repo::parse(&parts[..parts.len().min(2)].join("/"))?;
    let tag = match parts.get(2..) {
        Some(["releases", "tag", tag @ ..]) if !tag.is_empty() => Some(tag.join("/")),
        Some(["releases", "download", tag @ .., _file]) if !tag.is_empty() => Some(tag.join("/")),
        _ => None,
    };
    if tag.as_ref().is_some_and(|tag| tag.contains('%')) {
        return Err("the tag in that address is encoded; use --repo OWNER/NAME --tag TAG".into());
    }
    let tag = tag.map(|tag| parse_tag(&tag)).transpose()?;
    Ok(Source { repo, tag })
}

/// Git's own rules for tag names, which also keep `..` out of URLs.
pub fn parse_tag(text: &str) -> Result<String, String> {
    let is_ok = !text.is_empty()
        && text.len() <= 255
        && !text.contains("..")
        && !text.contains("//")
        && !text.starts_with(['/', '-'])
        && !text.ends_with(['/', '.'])
        && !text.split('/').any(|part| part.starts_with('.'))
        && !text
            .chars()
            .any(|c| c.is_control() || " ~^:?*[\\".contains(c));
    if is_ok {
        Ok(text.into())
    } else {
        Err(format!("{text:?} is not a possible tag name"))
    }
}

pub fn parse_sha256(text: &str) -> Result<String, String> {
    parse_digest(text, "sha256:", 64)
}

pub fn parse_sha512(text: &str) -> Result<String, String> {
    parse_digest(text, "sha512:", 128)
}

fn parse_digest(text: &str, prefix: &str, length: usize) -> Result<String, String> {
    let text = text.trim().to_ascii_lowercase();
    let hex = text.strip_prefix(prefix).unwrap_or(&text);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("a digest has only the characters 0-9 and a-f".into());
    }
    if hex.len() != length {
        return Err(format!(
            "expected {length} characters, got {}; is it the whole digest, and the right kind?",
            hex.len()
        ));
    }
    Ok(hex.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(text: &str) -> (String, Option<String>) {
        let source = parse_source(text).unwrap();
        (source.repo.to_string(), source.tag)
    }

    #[test]
    fn reads_names_and_pages() {
        for text in [
            "a-b/c.d",
            "github.com/a-b/c.d",
            "https://github.com/a-b/c.d",
            "https://github.com/a-b/c.d.git",
            "https://www.github.com/a-b/c.d/releases?page=2#top",
        ] {
            assert_eq!(source(text), ("a-b/c.d".into(), None), "{text}");
        }
        for text in [
            "https://github.com/a/b/releases/tag/v1.0",
            "https://github.com/a/b/releases/download/v1.0/b.zip",
        ] {
            assert_eq!(source(text), ("a/b".into(), Some("v1.0".into())), "{text}");
        }
        assert_eq!(
            source("https://github.com/a/b/releases/tag/cli/v1").1,
            Some("cli/v1".into())
        );
    }

    #[test]
    fn refuses_what_could_point_elsewhere() {
        for text in [
            "",
            "a",
            "a/",
            "/b",
            "a/..",
            "../b",
            "a/b/c",
            "a/b%2f..",
            "-R/b",
            "a b/c",
            "https://github.com.evil.example/a/b",
            "https://evil.example/github.com/a/b",
            "https://github.com@evil.example/a/b",
            "https://gitlab.com/a/b",
            "https://github.com/a/b/releases/tag/v1%2F..",
            "https://github.com/a/b/releases/tag/../../x",
        ] {
            assert!(parse_source(text).is_err(), "{text}");
        }
    }

    #[test]
    fn checks_tags_and_digests() {
        assert!(parse_tag("cli/v1.0+x").is_ok());
        for tag in ["", "..", "a/../b", "a b", "/a", "a/", "a\n", ".a", "-x"] {
            assert!(parse_tag(tag).is_err(), "{tag:?}");
        }
        let hex = "aB".repeat(32);
        assert_eq!(
            parse_sha256(&format!(" SHA256:{hex}\n")).unwrap(),
            hex.to_lowercase()
        );
        assert!(parse_sha256(&hex[1..]).is_err());
        assert!(parse_sha256("").is_err());
        assert!(parse_sha512(&hex).is_err());
        assert!(parse_sha256(&"g".repeat(64)).is_err());
    }
}
