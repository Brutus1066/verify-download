//! The GitHub side against a stand-in server.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use verify_download::attest::Attestation;
use verify_download::github::{Api, ApiError, Catalog, Search};
use verify_download::hash::{Sha256Sum, sha256_of};
use verify_download::target::Repo;
use verify_download::verdict::{Evidence, Verdict, decide};

struct Reply {
    status: u16,
    headers: String,
    body: String,
}

fn ok(body: impl Into<String>) -> Reply {
    Reply { status: 200, headers: String::new(), body: body.into() }
}

fn status(status: u16, headers: &str) -> Reply {
    Reply { status, headers: headers.into(), body: "{}".into() }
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
            let Reply { status, headers, body } = answer(path);
            let length = if headers.contains("Content-Length") { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
            let _ = write!(stream, "HTTP/1.1 {status} X\r\nConnection: close\r\n{length}{headers}\r\n{body}");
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
        name: "a.zip",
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
                ..ok(format!("[{}]", release("v2", false, &asset("a.zip", "new", true))))
            }
        } else {
            ok(format!("[{}]", release("v1", false, &asset("a.zip", "old", true))))
        }
    });
    let search = Catalog::new(&repo(), None).search(&api, &file("old"), "renamed.zip");
    assert_eq!(search.found.as_ref().unwrap().tag, "v1");
    assert_eq!(verdict(&search, "old", None), Verdict::MatchesRelease);

    let search = Catalog::new(&repo(), None).search(&api, &file("bad"), "a (1).zip");
    assert_eq!((search.releases, search.is_complete), (2, true));
    assert_eq!(verdict(&search, "bad", None), Verdict::DoesNotMatch);
}

#[test]
fn an_interrupted_search_is_not_a_mismatch() {
    let api = serve(|path| {
        if path.ends_with("&page=1") {
            Reply {
                headers: "Link: <x>; rel=\"next\"\r\n".into(),
                ..ok(format!("[{}]", release("v2", false, &asset("a.zip", "new", true))))
            }
        } else {
            status(403, "X-RateLimit-Remaining: 0\r\nX-RateLimit-Reset: 99999999999\r\n")
        }
    });
    let search = Catalog::new(&repo(), None).search(&api, &file("old"), "a.zip");
    assert!(!search.is_complete);
    assert!(search.problem.as_ref().unwrap().contains("hourly"));
    assert_eq!(verdict(&search, "old", None), Verdict::CantTell);
}

#[test]
fn drafts_are_not_published() {
    let api = serve(|_| ok(format!("[{}]", release("v1", true, &asset("a.zip", "x", true)))));
    let search = Catalog::new(&repo(), None).search(&api, &file("x"), "a.zip");
    assert_eq!(verdict(&search, "x", None), Verdict::CantTell);
}

#[test]
fn a_full_release_list_is_not_trusted_to_be_complete() {
    let api = serve(|_| {
        let many = vec![asset("a.zip", "x", true); 1000].join(",");
        ok(format!("[{}]", release("v1", false, &many)))
    });
    let search = Catalog::new(&repo(), None).search(&api, &file("y"), "a.zip");
    assert_eq!(verdict(&search, "y", None), Verdict::CantTell);
}

#[test]
fn a_missing_tag_is_not_a_mismatch() {
    let api = serve(|path| {
        assert_eq!(path, "/repos/a/b/releases/tags/v1%2B1");
        status(404, "")
    });
    let search = Catalog::new(&repo(), Some("v1+1")).search(&api, &file("x"), "a.zip");
    assert_eq!(search.problem.as_deref(), Some("a/b has no release v1+1"));
    assert_eq!(verdict(&search, "x", Some("v1+1")), Verdict::CantTell);
}

/// Releases from before GitHub recorded fingerprints.
#[test]
fn old_releases_need_fetch() {
    let run = |ours: &str, served: &'static str, headers: &'static str| {
        let api = serve(move |path| {
            if path == "/repos/a/b/releases/assets/7" {
                Reply { headers: headers.into(), ..ok(served) }
            } else {
                ok(format!("[{}]", release("v1", false, &asset("a.zip", "good", false))))
            }
        });
        let mut search = Catalog::new(&repo(), None).search(&api, &file(ours), "a.zip");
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
    assert_eq!(run("good", "go", "Content-Length: 4\r\n"), (CantTell, CantTell));
    assert_eq!(run("good", "go", ""), (CantTell, CantTell));
}

#[test]
fn knows_the_project_by_name_and_number() {
    let api = serve(|path| match path {
        "/repos/a/b" => status(301, "Location: /repositories/1\r\n"),
        "/repositories/1" => {
            ok(r#"{"id":1,"full_name":"c/d","created_at":"2026-01-01T00:00:00Z","fork":true,"parent":{"full_name":"e/f"}}"#)
        }
        "/repositories/2" => ok(r#"{"id":2,"full_name":"../../x"}"#),
        _ => status(404, ""),
    });
    let project = api.project(&repo()).unwrap();
    assert_eq!((project.id, project.repo.to_string(), project.fork_of.as_deref()), (1, "c/d".into(), Some("e/f")));
    assert_eq!(api.project_by_id(1), Ok(project));
    assert!(matches!(api.project_by_id(2), Err(ApiError::Other(_))));
    assert_eq!(api.project_by_id(3), Err(ApiError::NotFound));
}

/// Several files of one project must not cost the same requests again.
#[test]
fn reads_every_page_once() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    let api = serve(move |path| {
        seen.fetch_add(1, Ordering::SeqCst);
        let page = path.rsplit('=').next().unwrap().to_string();
        let headers = if page == "3" { String::new() } else { "Link: <x>; rel=\"next\"\r\n".into() };
        Reply { headers, ..ok(format!("[{}]", release(&format!("v{page}"), false, &asset("a.zip", &page, true)))) }
    });
    let mut catalog = Catalog::new(&repo(), None);
    let tag = |search: Search| search.found.map(|found| found.tag);
    assert_eq!(tag(catalog.search(&api, &file("2"), "x")).as_deref(), Some("v2"));
    assert_eq!(count.load(Ordering::SeqCst), 2);
    assert_eq!(tag(catalog.search(&api, &file("1"), "x")).as_deref(), Some("v1"));
    assert_eq!(count.load(Ordering::SeqCst), 2);
    let missing = catalog.search(&api, &file("9"), "a.zip");
    assert_eq!((missing.is_complete, missing.releases, missing.same_name.len()), (true, 3, 3));
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[test]
fn knows_a_newer_release() {
    let dated = |tag: &str, date: &str, before: bool| {
        format!(
            r#"{{"tag_name":"{tag}","published_at":"{date}T00:00:00Z","prerelease":{before},"assets":[{}]}}"#,
            asset("a.zip", tag, true)
        )
    };
    let api = serve(move |path| {
        if path.ends_with("/latest") {
            ok(dated("v2", "2026-02-01", false))
        } else if path.contains("/tags/") {
            ok(dated("v1", "2026-01-01", false))
        } else {
            let all = [
                dated("v3-beta", "2026-03-01", true),
                dated("v2", "2026-02-01", false),
                dated("v1.0.1", "2026-02-02", false),
                dated("v1", "2026-01-01", false),
            ];
            ok(format!("[{}]", all.join(",")))
        }
    });
    let newer = |tag: Option<&str>, contents: &str| {
        let mut catalog = Catalog::new(&repo(), tag);
        let found = catalog.search(&api, &file(contents), "a.zip").found.unwrap();
        catalog.newer(&api, &found)
    };
    assert_eq!(newer(None, "v1").as_deref(), Some("v2"));
    assert_eq!(newer(None, "v2"), None);
    // A later fix for an older line, and a preview: neither is behind.
    assert_eq!(newer(None, "v1.0.1"), None);
    assert_eq!(newer(None, "v3-beta"), None);
    assert_eq!(newer(Some("v1"), "v1").as_deref(), Some("v2"));
}

/// GitHub times out on long lists of releases with hundreds of files each.
#[test]
fn asks_for_less_when_github_is_too_slow() {
    let api = serve(|path| {
        let number = |key: &str| path.split(key).nth(1).unwrap().split('&').next().unwrap().parse::<usize>().unwrap();
        let (size, page) = (number("per_page="), number("&page="));
        // The first 50 go well, the next do not.
        if size == 50 && page > 1 {
            return status(504, "");
        }
        let first = (page - 1) * size;
        let releases: Vec<_> =
            (first..(first + size).min(63)).map(|i| release(&format!("v{i}"), false, &asset("a.zip", &i.to_string(), true))).collect();
        let headers = if first + size < 63 { "Link: <x>; rel=\"next\"\r\n".into() } else { String::new() };
        Reply { headers, ..ok(format!("[{}]", releases.join(","))) }
    });
    let search = Catalog::new(&repo(), None).search(&api, &file("62"), "a.zip");
    assert_eq!(search.found.unwrap().tag, "v62");
    let search = Catalog::new(&repo(), None).search(&api, &file("x"), "a.zip");
    assert_eq!((search.releases, search.is_complete), (63, true));
    let tags: std::collections::BTreeSet<_> = search.same_name.iter().map(|twin| &twin.tag).collect();
    assert_eq!(tags.len(), 63);

    let api = serve(|_| status(504, ""));
    let search = Catalog::new(&repo(), None).search(&api, &file("x"), "a.zip");
    assert!(!search.is_complete && search.problem.unwrap().contains("504"));
}
