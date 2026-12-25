//! Turns the evidence into one answer. No network, no files.

use crate::attest::Attestation;
use crate::github::{Found, Project, Search};
use crate::hash::Sha256Sum;
use crate::target::Repo;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// A signed attestation says that the repository built these bytes.
    BuiltByRepo,
    /// Equal to a release file. Says nothing about who built it.
    MatchesRelease,
    /// Equal to the digest the user gave.
    MatchesDigest,
    DoesNotMatch,
    CantTell,
}

impl Verdict {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::BuiltByRepo | Self::MatchesRelease | Self::MatchesDigest => 0,
            Self::DoesNotMatch => 1,
            Self::CantTell => 2,
        }
    }
}

pub struct Evidence<'a> {
    /// The repository's current name.
    pub repo: &'a Repo,
    /// The one release the user asked about.
    pub tag: Option<&'a str>,
    /// The name it was published under, as far as we know.
    pub name: &'a str,
    pub file: &'a Sha256Sum,
    pub search: &'a Search,
    pub attestation: &'a Attestation,
    pub needs_attestation: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    pub verdict: Verdict,
    /// Why, and what the verdict leaves open.
    pub notes: Vec<String>,
    /// What the user can do now.
    pub next: Vec<String>,
}

pub fn decide(evidence: &Evidence) -> Decision {
    let Evidence { repo, tag, file, search, attestation, .. } = *evidence;
    let mut notes = Vec::new();
    let mut next = Vec::new();
    let build = match attestation {
        Attestation::Verified(build) => Some(build),
        _ => None,
    };
    let undecided = search.same_name.iter().find(|twin| !twin.differs);
    let different = search.same_name.iter().find(|twin| twin.differs);

    if let Some(found) = &search.found {
        if found.was_fetched {
            notes.push(
                "GitHub has no fingerprint for this release file, so it was downloaded again and \
                 compared."
                    .into(),
            );
        }
        if build.is_some() {
            return Decision { verdict: Verdict::BuiltByRepo, notes, next };
        }
        let why = explain_missing(attestation);
        if evidence.needs_attestation {
            notes.insert(
                0,
                "It is the same as the file in the release, but you asked for a verified \
                 attestation."
                    .into(),
            );
            notes.push(why);
            return Decision { verdict: Verdict::CantTell, notes, next };
        }
        notes.push("This is the file the release offers. It does not prove who built it.".into());
        notes.push(why);
        return Decision { verdict: Verdict::MatchesRelease, notes, next };
    }

    // Genuine, but from a build that is not (or no longer) in a release. When
    // the user named a release, only a build of that tag will do.
    let is_wanted = |source_ref: &str| tag.is_none_or(|t| source_ref == format!("refs/tags/{t}"));
    let contradicts_tag = tag.is_some() && different.is_some();
    // Anybody can propose a change, and with a careless workflow gets it built.
    let is_proposal = |trigger: &str| trigger.starts_with("pull_request");
    if let Some(build) = build.filter(|b| is_wanted(&b.source_ref) && !contradicts_tag && !is_proposal(&b.trigger)) {
        notes.push(if search.is_complete {
            "This repository built it, but it is not one of its release files.".into()
        } else {
            "This repository built it. Whether it is in a release is not known.".to_string()
        });
        if !build.source_ref.starts_with("refs/tags/") {
            notes.push(
                "It was not built from a tag, so it may be a test build that was never meant to \
                 be released."
                    .into(),
            );
        }
        return Decision { verdict: Verdict::BuiltByRepo, notes, next };
    }

    if let Some(twin) = different
        && undecided.is_none()
        && search.is_complete
    {
        notes.push(if twin.size == file.size {
            format!("Release {} has a file called {}, and yours has different contents.", twin.tag, twin.asset)
        } else {
            format!(
                "Release {} has a file called {} with {} bytes. Yours has {} and different \
                 contents.",
                twin.tag, twin.asset, twin.size, file.size
            )
        });
        if let Some(build) = build {
            notes.push(format!("{repo} did build your file, from {}. It may be another version.", build.source_ref));
        }
        next.push("Do not run it. The download may be damaged or incomplete, or someone changed it.".into());
        next.push(format!("Download it again from {}", twin.url));
        return Decision { verdict: Verdict::DoesNotMatch, notes, next };
    }

    let place = match tag {
        Some(tag) => format!("release {tag}"),
        None => "its releases".into(),
    };
    if let Some(problem) = &search.problem {
        notes.push(format!("{problem}."));
    }
    if let Some(twin) = undecided {
        notes.push(format!(
            "Release {} has a file called {} of the same size, but GitHub has no fingerprint for \
             it.",
            twin.tag, twin.asset
        ));
        if let Some(twin) = different {
            notes.push(format!("It is not the {} of release {}.", twin.asset, twin.tag));
        }
        if tag.is_none() && different.is_some() {
            next.push("If you know the release it should be from, add --tag TAG to compare with only that one.".into());
        }
        if !search.fetch_failed {
            next.push("Add --fetch to download the published file again and compare. Nothing is saved.".into());
        }
    } else if search.is_complete && search.assets == 0 {
        notes.push(format!("{repo} has no files in {place}."));
    } else if search.is_complete {
        notes.push(format!("None of the {} files in {place} has this name or these contents.", search.assets));
        next.push(
            "Check the file exactly as you downloaded it, with its original name, not something \
             unpacked from it."
                .into(),
        );
        if [".zip", ".tar.gz"].iter().any(|end| evidence.name.ends_with(end)) {
            next.push("\"Source code\" archives cannot be checked: GitHub makes them on request and publishes no fingerprint.".into());
        }
    } else if tag.is_none() && search.releases > 0 {
        next.push("If you know the release, add --tag TAG to read only that one.".into());
    }
    match (build, tag) {
        (Some(build), _) if is_proposal(&build.trigger) => {
            notes.push(format!("{repo} built it to try out a proposed change, which anybody can send in. It is not in a release."))
        }
        (Some(build), Some(tag)) => notes.push(format!("{repo} built it from {}, not from refs/tags/{tag}.", build.source_ref)),
        _ => {
            notes.push(explain_missing(attestation));
        }
    }
    Decision { verdict: Verdict::CantTell, notes, next }
}

/// Why there is no verified attestation.
fn explain_missing(attestation: &Attestation) -> String {
    match attestation {
        Attestation::Verified(_) => String::new(),
        Attestation::Missing => "GitHub has no signed build record for these contents.".into(),
        Attestation::Failed(why) => format!("GitHub has a build record, but it does not hold: {why}."),
        Attestation::Unknown(why) => format!("The build record could not be checked: {why}."),
    }
}

const NEW_PROJECT_DAYS: i64 = 30;
/// Of 81,000 files in the releases of 100 well-known projects, 1 in 400 came later than this.
const LATE_DAYS: i64 = 7;

/// What is true about the project and the release, and good to know before running the file.
pub fn circumstances(project: &Project, found: Option<&Found>, is_built: bool, now: jiff::Timestamp) -> Vec<String> {
    let days = |from: &str, to: jiff::Timestamp| -> Option<i64> {
        Some((to.as_second() - from.parse::<jiff::Timestamp>().ok()?.as_second()) / 86_400)
    };
    let mut notes = Vec::new();
    if let Some(original) = &project.fork_of {
        notes.push(format!("Careful: {} is a copy (a fork) of {original}. Is it the one you wanted?", project.repo));
    }
    if let Some(age) = days(&project.created_at, now).filter(|days| (0..NEW_PROJECT_DAYS).contains(days)) {
        let age = match age {
            0 => "less than a day".into(),
            1 => "1 day".into(),
            _ => format!("{age} days"),
        };
        notes.push(format!("Careful: {} has existed for only {age}. That is normal for a new project, and for a fake one.", project.repo));
    }
    let Some(found) = found.filter(|_| !is_built) else {
        return notes;
    };
    if found.is_locked {
        notes.push("GitHub locked this release when it came out, so its files have not been swapped since.".into());
    } else if let (Some(published), Some(uploaded)) = (&found.published_at, &found.uploaded_at)
        && let Ok(uploaded) = uploaded.parse()
        && let Some(late) = days(published, uploaded).filter(|days| *days >= LATE_DAYS)
    {
        notes.push(format!("Careful: this file was put into the release {late} days after the release came out."));
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::Provenance;
    use crate::github::SameName;

    fn built(source_ref: &str) -> Attestation {
        Attestation::Verified(Provenance {
            source_ref: source_ref.into(),
            commit: "c".into(),
            workflow: "w".into(),
            trigger: "push".into(),
            runner: "github-hosted".into(),
            run: "r".into(),
        })
    }

    fn file(published: &str, uploaded: &str, is_locked: bool) -> Found {
        Found {
            tag: "v1".into(),
            asset: "a.zip".into(),
            url: "u".into(),
            was_fetched: false,
            published_at: Some(published.into()),
            uploaded_at: Some(uploaded.into()),
            is_locked,
        }
    }

    fn found() -> Search {
        Search {
            found: Some(file("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", false)),
            releases: 1,
            assets: 1,
            is_complete: true,
            ..Search::default()
        }
    }

    fn twins(differs: &[bool], is_complete: bool) -> Search {
        let twin = |&differs: &bool| SameName {
            tag: "v1".into(),
            asset: "a.zip".into(),
            url: "u".into(),
            id: 1,
            size: 5,
            differs,
            published_at: None,
            uploaded_at: None,
            is_locked: false,
        };
        Search { same_name: differs.iter().map(twin).collect(), releases: 1, assets: differs.len(), is_complete, ..Search::default() }
    }

    fn verdict(search: &Search, attestation: &Attestation, tag: Option<&str>, strict: bool) -> Verdict {
        decide(&Evidence {
            repo: &Repo::parse("a/b").unwrap(),
            tag,
            name: "a.zip",
            file: &Sha256Sum { size: 5, sha256: "0".repeat(64) },
            search,
            attestation,
            needs_attestation: strict,
        })
        .verdict
    }

    fn unverified() -> Vec<Attestation> {
        vec![Attestation::Missing, Attestation::Failed("x".into()), Attestation::Unknown("x".into())]
    }

    #[test]
    fn only_a_verified_attestation_means_built() {
        assert_eq!(verdict(&found(), &built("refs/tags/v1"), None, true), Verdict::BuiltByRepo);
        for attestation in unverified() {
            assert_eq!(verdict(&found(), &attestation, None, false), Verdict::MatchesRelease);
            assert_eq!(verdict(&found(), &attestation, None, true), Verdict::CantTell);
        }
    }

    /// Without a match or a signature, nothing may ever look fine.
    #[test]
    fn no_evidence_never_passes() {
        for attestation in unverified() {
            for differs in [&[][..], &[true], &[false], &[true, false]] {
                for complete in [true, false] {
                    for tag in [None, Some("v1")] {
                        for strict in [true, false] {
                            let search = twins(differs, complete);
                            let verdict = verdict(&search, &attestation, tag, strict);
                            let is_mismatch = complete && differs == [true];
                            let expected = if is_mismatch { Verdict::DoesNotMatch } else { Verdict::CantTell };
                            assert_eq!(verdict, expected, "{differs:?} {complete} {tag:?}");
                            assert_ne!(verdict.exit_code(), 0);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_build_outside_the_releases() {
        let nothing = twins(&[], true);
        let main = built("refs/heads/main");
        assert_eq!(verdict(&nothing, &main, None, false), Verdict::BuiltByRepo);
        // The user wanted v1, and a build of something else is not that.
        assert_eq!(verdict(&nothing, &main, Some("v1"), false), Verdict::CantTell);
        assert_eq!(verdict(&nothing, &built("refs/tags/v10"), Some("v1"), false), Verdict::CantTell);
        assert_eq!(verdict(&nothing, &built("refs/tags/v1"), Some("v1"), false), Verdict::BuiltByRepo);
        // An older genuine version passed off as v1.
        assert_eq!(verdict(&twins(&[true], true), &built("refs/tags/v0"), Some("v1"), false), Verdict::DoesNotMatch);
        assert_eq!(verdict(&twins(&[true], true), &built("refs/tags/v1"), Some("v1"), false), Verdict::DoesNotMatch);
    }

    /// Anybody can get their own code built by sending in a change.
    #[test]
    fn a_proposed_change_is_no_release() {
        for trigger in ["pull_request", "pull_request_target"] {
            let Attestation::Verified(build) = built("refs/heads/main") else { unreachable!() };
            let proposed = Attestation::Verified(Provenance { trigger: trigger.into(), ..build });
            assert_eq!(verdict(&twins(&[], true), &proposed, None, false), Verdict::CantTell);
            assert_eq!(verdict(&twins(&[true], true), &proposed, None, false), Verdict::DoesNotMatch);
            assert_eq!(verdict(&found(), &proposed, None, false), Verdict::BuiltByRepo);
        }
    }

    #[test]
    fn speaks_up_only_when_there_is_a_reason() {
        let now: jiff::Timestamp = "2026-12-25T00:00:00Z".parse().unwrap();
        let project = |created_at: &str, fork_of: Option<&str>| Project {
            id: 1,
            repo: Repo::parse("a/b").unwrap(),
            created_at: created_at.into(),
            fork_of: fork_of.map(Into::into),
        };
        let old = project("2020-01-01T00:00:00Z", None);
        let (day, later) = ("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z");
        let all = |project: &Project, found: &Found, built: bool| circumstances(project, Some(found), built, now).join(" ");
        assert_eq!(all(&old, &file(day, "2026-01-07T00:00:00Z", false), false), "");
        assert!(all(&old, &file(day, later, false), false).contains("59 days after"));
        assert_eq!(all(&old, &file(day, later, false), true), "");
        assert!(all(&old, &file(day, later, true), false).contains("locked"));
        assert_eq!(all(&old, &file("?", later, false), false), "");
        assert!(all(&project("2026-12-24T23:00:00Z", None), &file(day, day, false), true).contains("less than a day"));
        assert!(all(&project("2026-12-01T00:00:00Z", Some("c/d")), &file(day, day, false), true).contains("fork) of c/d"));
        assert_eq!(circumstances(&project("", None), None, false, now), Vec::<String>::new());
    }
}
