//! Fingerprints of a file, read once in small pieces.

use sha2::{Digest, Sha256, Sha512};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hashes {
    pub size: u64,
    pub sha256: String,
    pub sha512: String,
    pub blake3: String,
}

/// The one fingerprint GitHub publishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sha256Sum {
    pub size: u64,
    pub sha256: String,
}

pub fn all(path: &Path) -> io::Result<Hashes> {
    let (mut sha256, mut sha512) = (Sha256::new(), Sha512::new());
    let mut blake3 = blake3::Hasher::new();
    let size = read(open(path)?, |piece| {
        sha256.update(piece);
        sha512.update(piece);
        blake3.update(piece);
    })?;
    Ok(Hashes {
        size,
        sha256: hex(&sha256.finalize()),
        sha512: hex(&sha512.finalize()),
        blake3: hex(blake3.finalize().as_bytes()),
    })
}

pub fn sha256(path: &Path) -> io::Result<Sha256Sum> {
    sha256_of(open(path)?)
}

pub fn sha256_of(reader: impl Read) -> io::Result<Sha256Sum> {
    let mut sha256 = Sha256::new();
    let size = read(reader, |piece| sha256.update(piece))?;
    Ok(Sha256Sum {
        size,
        sha256: hex(&sha256.finalize()),
    })
}

fn open(path: &Path) -> io::Result<File> {
    // Asked first: opening a pipe would wait for a writer.
    let kind = std::fs::metadata(path)?;
    if kind.is_dir() {
        return Err(io::Error::other("this is a folder, not a file"));
    }
    if !kind.is_file() {
        return Err(io::Error::other("this is not a regular file"));
    }
    File::open(path)
}

fn read(mut reader: impl Read, mut each: impl FnMut(&[u8])) -> io::Result<u64> {
    let mut buffer = vec![0; 256 * 1024];
    let mut size = 0;
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => return Ok(size),
            Ok(n) => {
                each(&buffer[..n]);
                size += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_published_test_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("abc");
        std::fs::write(&path, "abc").unwrap();
        let hashes = all(&path).unwrap();
        assert_eq!(hashes.size, 3);
        assert_eq!(
            hashes.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hashes.sha512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
        assert_eq!(
            hashes.blake3,
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        assert_eq!(sha256(&path).unwrap().sha256, hashes.sha256);
        assert!(all(dir.path()).is_err());
    }
}
