//! Signature checks, with a real build record of sshlift 0.2.0 from GitHub.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::LazyLock;
use std::sync::mpsc::{Receiver, channel};
use verify_download::attest::{Attestation, check, verify};
use verify_download::github::{Api, ApiError, Attestations, Project};
use verify_download::keys::Keys;
use verify_download::target::Repo;

const REAL: &str = include_str!("data/sshlift.bundle.json");
const SHA256: &str = "29e6f777e10e23d56d4e700edf75e205ce2f5f2ae720e008adde9e66b6678046";
const SSHLIFT: u64 = 1488518000;
static KEYS: LazyLock<Keys> = LazyLock::new(Keys::built_in);

fn project(id: u64) -> Project {
    Project { id, repo: Repo::parse("Brutus1066/sshlift").unwrap(), created_at: String::new(), fork_of: None }
}

fn sshlift() -> Project {
    project(SSHLIFT)
}

fn listed(bundles: &[&str], problem: Option<&str>) -> Result<Attestations, ApiError> {
    Ok(Attestations { bundles: bundles.iter().map(|b| b.to_string()).collect(), problem: problem.map(Into::into) })
}

#[test]
fn a_real_record_holds() {
    let build = verify(REAL, SHA256, &sshlift(), &KEYS).unwrap();
    assert_eq!(build.source_ref, "refs/tags/v0.2.0");
    assert_eq!(build.commit, "3d539626142f708e45118204afd4cf46e2950a4e");
    assert_eq!(build.workflow, ".github/workflows/release.yml");
    assert_eq!((build.trigger.as_str(), build.runner.as_str()), ("push", "github-hosted"));
    assert!(build.run.starts_with("https://github.com/Brutus1066/sshlift/actions/runs/"));
}

#[test]
fn it_holds_only_for_its_file_and_its_repository() {
    assert!(verify(REAL, &"0".repeat(64), &sshlift(), &KEYS).is_err());
    // Somebody took the name of a deleted repository: the number gives it away.
    assert!(verify(REAL, SHA256, &project(SSHLIFT + 1), &KEYS).unwrap_err().contains("another repository"));
}

/// Every value in the record is changed in turn, and none may still pass. The one exception is the
/// name of the log in front of its signature: a label for people, while the key does the proving.
#[test]
fn no_changed_record_holds() {
    fn leaves(value: &serde_json::Value, path: String, out: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(map) => map.iter().for_each(|(k, v)| leaves(v, format!("{path}/{k}"), out)),
            serde_json::Value::Array(list) => list.iter().enumerate().for_each(|(i, v)| leaves(v, format!("{path}/{i}"), out)),
            _ => out.push(path),
        }
    }
    let real: serde_json::Value = serde_json::from_str(REAL).unwrap();
    let mut paths = Vec::new();
    leaves(&real, String::new(), &mut paths);
    assert!(paths.len() > 15, "{paths:?}");
    let mut held = Vec::new();
    for path in &paths {
        let text = real.pointer(path).unwrap().as_str().map(str::to_string);
        let mut changes = vec![serde_json::Value::Null, "".into(), "AAAA".into()];
        if let Some(text) = text {
            // One other letter at a few places.
            for at in [0, text.len() / 3, text.len() / 2, text.len().saturating_sub(5)] {
                let mut bytes = text.clone().into_bytes();
                if let Some(byte) = bytes.get_mut(at) {
                    *byte = if *byte == b'A' { b'B' } else { b'A' };
                }
                changes.push(String::from_utf8(bytes).unwrap().into());
            }
        }
        for change in changes {
            let mut changed = real.clone();
            *changed.pointer_mut(path).unwrap() = change.clone();
            let is_label =
                path.ends_with("/checkpoint/envelope") && change.as_str().is_some_and(|text| text.contains("— rekor.sigstAre.dev "));
            if changed != real && !is_label && verify(&changed.to_string(), SHA256, &sshlift(), &KEYS).is_ok() {
                held.push(format!("{path} = {change}"));
            }
        }
    }
    assert_eq!(held, Vec::<String>::new());
}

#[test]
fn what_the_list_from_github_means() {
    let run = |listed, project: &Project, keys: &Keys| check(listed, SHA256, project, None, || keys);
    let ours = sshlift();
    assert!(matches!(run(listed(&[REAL], None), &ours, &KEYS), Attestation::Verified(_)));
    // One that holds is enough, wherever it is in the list.
    assert!(matches!(run(listed(&["{}", REAL], Some("x")), &ours, &KEYS), Attestation::Verified(_)));
    assert_eq!(run(listed(&[], None), &ours, &KEYS), Attestation::Missing);
    assert!(matches!(run(listed(&["{}"], None), &ours, &KEYS), Attestation::Failed(_)));
    assert!(matches!(run(listed(&[REAL], None), &project(1), &KEYS), Attestation::Failed(_)));
    // What was not read could have held.
    assert_eq!(run(listed(&["{}"], Some("x")), &ours, &KEYS), Attestation::Unknown("x".into()));
    assert_eq!(run(listed(&[], Some("x")), &ours, &KEYS), Attestation::Unknown("x".into()));
    assert!(matches!(run(Err(ApiError::BadToken), &ours, &KEYS), Attestation::Unknown(_)));
    let old = Keys { outdated: Some("no connection".into()), ..Keys::built_in() };
    assert!(matches!(run(listed(&["{}"], None), &ours, &old), Attestation::Unknown(_)));
    assert!(matches!(run(listed(&[REAL], None), &ours, &old), Attestation::Verified(_)));
}

/// Answers every request with what `answer` says for its path, and reports the requests.
fn serve(answer: impl Fn(&str, &str) -> (u16, Vec<u8>) + Send + 'static) -> (String, Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (send, seen) = channel();
    let own = address.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let request: Vec<String> = lines.map_while(Result::ok).take_while(|line| !line.is_empty()).collect();
            let Some(path) = request.first().and_then(|line| line.split(' ').nth(1)) else { continue };
            let (status, body) = answer(path, &own);
            let _ = send.send(request.join("\n"));
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = stream.write_all(&body);
        }
    });
    (address, seen)
}

#[test]
fn reads_records_kept_elsewhere() {
    let (address, seen) = serve(|path, own| match path {
        "/stored" => (200, snap::raw::Encoder::new().compress_vec(REAL.as_bytes()).unwrap()),
        "/broken" => (200, b"not packed".to_vec()),
        // Says that it unpacks to 4 GB.
        "/bomb" => (200, vec![0xff, 0xff, 0xff, 0xff, 0x0f, 0]),
        path if path.contains("sha256:aa?") => {
            (200, format!(r#"{{"attestations":[{{"bundle":null,"bundle_url":"{own}/stored"}}]}}"#).into())
        }
        path if path.contains("sha256:bb?") => {
            (200, format!(r#"{{"attestations":[{{"bundle_url":"{own}/broken"}},{{"bundle":{{}}}}]}}"#).into())
        }
        path if path.contains("sha256:cc?") => (200, format!(r#"{{"attestations":[{{"bundle_url":"{own}/bomb"}}]}}"#).into()),
        path if path.contains("sha256:dd?") => (200, r#"{"attestations":[{}]}"#.into()),
        path if path.contains("sha256:ee?") => (500, vec![]),
        _ => (404, b"{}".to_vec()),
    });
    let api = Api::local_with_token(&address, "secret");
    let get = |sha256: &str| api.attestations(&sshlift().repo, sha256);
    let stored = get("aa").unwrap();
    assert_eq!(stored.problem, None);
    assert!(verify(&stored.bundles[0], SHA256, &sshlift(), &KEYS).is_ok());
    let requests: Vec<String> = seen.try_iter().collect();
    assert!(requests[0].contains("secret") && requests[0].contains("predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1"));
    assert!(requests[1].contains("/stored") && !requests[1].contains("secret"), "the token went to another server");
    let broken = get("bb").unwrap();
    assert_eq!((broken.bundles.len(), broken.problem.is_some()), (1, true));
    assert!(get("cc").unwrap().problem.unwrap().contains("too large"));
    assert!(get("dd").unwrap().problem.is_some());
    assert!(get("ee").is_err());
    let none = get("ff").unwrap();
    assert!(none.bundles.is_empty() && none.problem.is_none());
}

/// A server in between cannot hand out other keys: at worst the built-in ones are used.
#[test]
fn false_key_lists_are_refused() {
    let own_root: &[u8] = include_bytes!("../data/sigstore-root.json");
    for body in [&b"{}"[..], b"", own_root] {
        let (address, _seen) = serve(move |_, _| (200, body.to_vec()));
        let keys = Keys::from(&address, false);
        assert!(keys.outdated.is_some());
        assert!(verify(REAL, SHA256, &sshlift(), &keys).is_ok());
    }
    assert!(Keys::from("http://127.0.0.1:9", false).outdated.is_some());
}
