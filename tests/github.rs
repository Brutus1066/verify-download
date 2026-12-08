//! The GitHub side against a stand-in server.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use verify_download::gh::Attestation;
use verify_download::github::{Api, Search};
use verify_download::hash::{Sha256Sum, sha256_of};
use verify_download::target::Repo;
use verify_download::verdict::{Evidence, Verdict, decide};

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

fn ok(body: impl Into<String>) -> Reply {
    Reply {
        status: 200,
        headers: String::new(),
        body: body.into(),
    }
}

fn status(status: u16, headers: &str) -> Reply {
    Reply {
        status,
        headers: headers.into(),
        body: "{}".into(),
    }
}

fn serve(answer: impl Fn(&str) -> Reply + Send + 'static) -> Api {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
            let Some(Ok(first)) = lines.next() else {
                continue;
            };
            while lines.next().is_some_and(|l| l.is_ok_and(|l| !l.is_empty())) {}
            let path = first.split(' ').nth(1).unwrap();
            let Reply {
                status,
                headers,
                body,
            } = answer(path);
            let length = if headers.contains("Content-Length") {
                String::new()
            } else {
                format!("Content-Length: {}\r\n", body.len())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nConnection: close\r\n{length}{headers}\r\n{body}"
            );
        }
    });
    Api::local(&format!("http://{address}"))
}

fn repo() -> Repo {
    Repo::parse("a/b").unwrap()
}

fn file(contents: &str) -> Sha256Sum {
    sha256_of(contents.as_bytes()).unwrap()
}

fn asset(name: &str, contents: &str, has_digest: bool) -> String {
    let digest = match has_digest {
        true => format!("\"sha256:{}\"", file(contents).sha256),
        false => "null".into(),
    };
    let size = contents.len();
    format!(r#"{{"id":7,"name":"{name}","size":{size},"digest":{digest}}}"#)
}

fn release(tag: &str, draft: bool, assets: &str) -> String {
    format!(r#"{{"tag_name":"{tag}","html_url":"u","draft":{draft},"assets":[{assets}]}}"#)
}

fn verdict(search: &Search, ours: &str, tag: Option<&str>) -> Verdict {
    decide(&Evidence {
        repo: &repo(),
        tag,
        file: &file(ours),
        search,
        attestation: &Attestation::Missing,
        needs_attestation: false,
    })
    .verdict
}

#[test]
fn finds_a_renamed_file_on_a_later_page() {
    let api = serve(|path| {
        if path.ends_with("&page=1") {
            Reply {
                headers: "Link: <x>; rel=\"next\", <y>; rel=\"last\"\r\n".into(),
                ..ok(format!(
                    "[{}]",
                    release("v2", false, &asset("a.zip", "new", true))
                ))
            }
        } else {
            ok(format!(
                "[{}]",
                release("v1", false, &asset("a.zip", "old", true))
            ))
        }
    });
    let search = api.search(&repo(), None, &file("old"), "renamed.zip");
    assert_eq!(search.found.as_ref().unwrap().tag, "v1");
    assert_eq!(verdict(&search, "old", None), Verdict::MatchesRelease);

    let search = api.search(&repo(), None, &file("bad"), "a (1).zip");
    assert_eq!((search.releases, search.is_complete), (2, true));
    assert_eq!(verdict(&search, "bad", None), Verdict::DoesNotMatch);
}

#[test]
fn an_interrupted_search_is_not_a_mismatch() {
    let api = serve(|path| {
        if path.ends_with("&page=1") {
            Reply {
                headers: "Link: <x>; rel=\"next\"\r\n".into(),
                ..ok(format!(
                    "[{}]",
                    release("v2", false, &asset("a.zip", "new", true))
                ))
            }
        } else {
            status(
                403,
                "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 99999999999\r\n",
            )
        }
    });
    let search = api.search(&repo(), None, &file("old"), "a.zip");
    assert!(!search.is_complete);
    assert!(search.problem.as_ref().unwrap().contains("hourly"));
    assert_eq!(verdict(&search, "old", None), Verdict::CantTell);
}

#[test]
fn drafts_are_not_published() {
    let api = serve(|_| {
        ok(format!(
            "[{}]",
            release("v1", true, &asset("a.zip", "x", true))
        ))
    });
    let search = api.search(&repo(), None, &file("x"), "a.zip");
    assert_eq!(verdict(&search, "x", None), Verdict::CantTell);
}

#[test]
fn a_full_release_list_is_not_trusted_to_be_complete() {
    let api = serve(|_| {
        let many = vec![asset("a.zip", "x", true); 1000].join(",");
        ok(format!("[{}]", release("v1", false, &many)))
    });
    let search = api.search(&repo(), None, &file("y"), "a.zip");
    assert_eq!(verdict(&search, "y", None), Verdict::CantTell);
}

#[test]
fn a_missing_tag_is_not_a_mismatch() {
    let api = serve(|path| {
        assert_eq!(path, "/repos/a/b/releases/tags/v1%2B1");
        status(404, "")
    });
    let search = api.search(&repo(), Some("v1+1"), &file("x"), "a.zip");
    assert_eq!(search.problem.as_deref(), Some("a/b has no release v1+1"));
    assert_eq!(verdict(&search, "x", Some("v1+1")), Verdict::CantTell);
}

/// Releases from before GitHub recorded fingerprints.
#[test]
fn old_releases_need_fetch() {
    let run = |ours: &str, served: &'static str, headers: &'static str| {
        let api = serve(move |path| {
            if path == "/repos/a/b/releases/assets/7" {
                Reply {
                    headers: headers.into(),
                    ..ok(served)
                }
            } else {
                ok(format!(
                    "[{}]",
                    release("v1", false, &asset("a.zip", "good", false))
                ))
            }
        });
        let mut search = api.search(&repo(), None, &file(ours), "a.zip");
        let before = verdict(&search, ours, None);
        api.fetch_undecided(&repo(), &file(ours), &mut search);
        (before, verdict(&search, ours, None))
    };
    use Verdict::*;
    assert_eq!(run("good", "good", ""), (CantTell, MatchesRelease));
    assert_eq!(run("evil", "good", ""), (CantTell, DoesNotMatch));
    // Another size needs no fingerprint.
    assert_eq!(run("longer", "good", ""), (DoesNotMatch, DoesNotMatch));
    // The connection broke.
    assert_eq!(
        run("good", "go", "Content-Length: 4\r\n"),
        (CantTell, CantTell)
    );
    assert_eq!(run("good", "go", ""), (CantTell, CantTell));
}

#[test]
fn sees_attestations_without_trusting_them() {
    let api = serve(|path| {
        assert!(path.contains("predicate_type=https%3A%2F%2Fslsa.dev%2Fprovenance%2Fv1"));
        if path.contains("sha256:aa") {
            ok(r#"{"attestations":[{"bundle":{}}]}"#)
        } else if path.contains("sha256:bb") {
            ok(r#"{"attestations":[]}"#)
        } else {
            status(404, "")
        }
    });
    assert_eq!(api.has_attestation(&repo(), "aa"), Ok(true));
    assert_eq!(api.has_attestation(&repo(), "bb"), Ok(false));
    assert_eq!(api.has_attestation(&repo(), "cc"), Ok(false));
}

#[test]
fn follows_a_rename() {
    let api = serve(|path| match path {
        "/repos/a/b" => status(301, "Location: /repositories/1\r\n"),
        _ => ok(r#"{"full_name":"c/d"}"#),
    });
    assert_eq!(api.repo(&repo()).unwrap().to_string(), "c/d");
}
