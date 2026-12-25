//! Checksum lists as projects publish them, such as SHA256SUMS.txt.

use crate::target::{parse_sha256, parse_sha512};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256(String),
    Sha512(String),
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sums {
    /// The name, without folders, and its digest.
    listed: Vec<(String, Digest)>,
    /// The only thing in the file is one digest.
    alone: Option<Digest>,
    /// Lines with MD5 or SHA-1, which can be forged.
    weak: usize,
}

/// Reads the lines of `sha256sum`, of BSD's `sha256`, and a digest on its own.
pub fn read(bytes: &[u8]) -> Result<Sums, String> {
    let text = to_text(bytes)?;
    let mut sums = Sums::default();
    let mut lines = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')) {
        lines += 1;
        if let Some((name, hex)) = bsd(line) {
            sums.add(hex, name);
        } else {
            // A backslash in front says that the name has escaped characters.
            let line = line.strip_prefix('\\').unwrap_or(line);
            match line.split_once([' ', '\t']) {
                Some((hex, name)) => sums.add(hex, name.trim_start().trim_start_matches('*')),
                None => sums.alone = digest(line),
            }
        }
    }
    if lines != 1 {
        sums.alone = None;
    }
    if sums.listed.is_empty() && sums.alone.is_none() {
        return Err(match sums.weak {
            0 => "there are no SHA-256 or SHA-512 checksums in it".into(),
            _ => "it has only MD5 or SHA-1 checksums, and those can be forged".to_string(),
        });
    }
    Ok(sums)
}

impl Sums {
    fn add(&mut self, hex: &str, name: &str) {
        let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        match digest(hex) {
            Some(digest) => self.listed.push((name.into(), digest)),
            None if matches!(hex.len(), 32 | 40) && hex.bytes().all(|b| b.is_ascii_hexdigit()) => self.weak += 1,
            None => {}
        }
    }

    /// The digest for a file of this name.
    pub fn find(&self, name: &str) -> Result<&Digest, String> {
        if let Some(digest) = &self.alone {
            return Ok(digest);
        }
        let mut found: Vec<&Digest> = self.listed.iter().filter(|(listed, _)| listed == name).map(|(_, digest)| digest).collect();
        found.dedup();
        let sha256: Vec<_> = found.iter().filter(|d| matches!(d, Digest::Sha256(_))).collect();
        let sha512: Vec<_> = found.iter().filter(|d| matches!(d, Digest::Sha512(_))).collect();
        let differ = |list: &[&&Digest]| list.windows(2).any(|pair| pair[0] != pair[1]);
        if differ(&sha256) || differ(&sha512) {
            return Err(format!("the list has several files called {name}"));
        }
        sha256.first().or(sha512.first()).map(|digest| **digest).ok_or_else(|| format!("the list has no file called {name}"))
    }
}

/// `SHA256 (a.zip) = 9f86d0...`
fn bsd(line: &str) -> Option<(&str, &str)> {
    let (kind, rest) = line.split_once(" (")?;
    let (name, hex) = rest.rsplit_once(") = ")?;
    kind.chars().all(|c| c.is_ascii_alphanumeric() || c == '-').then_some((name, hex))
}

fn digest(hex: &str) -> Option<Digest> {
    parse_sha256(hex).map(Digest::Sha256).or_else(|_| parse_sha512(hex).map(Digest::Sha512)).ok()
}

/// Windows PowerShell writes UTF-16 with `>`.
fn to_text(bytes: &[u8]) -> Result<String, String> {
    let wide = |from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].as_chunks().0.iter().map(|pair| from(*pair)).collect();
        String::from_utf16(&units).map_err(|e| e.to_string())
    };
    match bytes {
        [0xff, 0xfe, ..] => wide(u16::from_le_bytes),
        [0xfe, 0xff, ..] => wide(u16::from_be_bytes),
        _ => {
            let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
            String::from_utf8(bytes.into()).map_err(|_| "it is not a text file".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> String {
        "a1".repeat(32)
    }

    fn b() -> String {
        "B2".repeat(32)
    }

    #[test]
    fn reads_the_usual_forms() {
        let long = "c3".repeat(64);
        let text = format!(
            "# made by hand\n{}  a.zip\n{} *./dist/b.zip\r\nSHA256 (c (1).zip) = {}\nSHA512 (d.zip) = {long}\nd41d8cd98f00b204e9800998ecf8427e  a.zip\n\nnonsense line\n",
            a(),
            b(),
            a()
        );
        let sums = read(text.as_bytes()).unwrap();
        assert_eq!(sums.find("a.zip"), Ok(&Digest::Sha256(a())));
        assert_eq!(sums.find("b.zip"), Ok(&Digest::Sha256(b().to_lowercase())));
        assert_eq!(sums.find("c (1).zip"), Ok(&Digest::Sha256(a())));
        assert_eq!(sums.find("d.zip"), Ok(&Digest::Sha512(long)));
        assert!(sums.find("e.zip").is_err());
        assert!(sums.find("A.ZIP").is_err());
        let wide: Vec<u8> = [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(read(&wide).unwrap(), sums);
    }

    #[test]
    fn a_digest_on_its_own_is_for_any_name() {
        assert_eq!(read(format!("{}\n", a()).as_bytes()).unwrap().find("x"), Ok(&Digest::Sha256(a())));
        assert!(read(format!("{}\n{}\n", a(), b()).as_bytes()).is_err());
    }

    #[test]
    fn never_guesses() {
        let two = format!("{}  x/a.zip\n{}  y/a.zip\n", a(), b());
        assert!(read(two.as_bytes()).unwrap().find("a.zip").unwrap_err().contains("several"));
        let same = format!("{}  x/a.zip\n{}  y/a.zip\n", a(), a());
        assert!(read(same.as_bytes()).unwrap().find("a.zip").is_ok());
        assert!(read(b"d41d8cd98f00b204e9800998ecf8427e  a.zip").unwrap_err().contains("forged"));
        assert!(read(b"").is_err());
        assert!(read(b"\x00\xff\x12").is_err());
        assert!(read(b"\xff\xfe").is_err());
    }
}
