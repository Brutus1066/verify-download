//! Turns the evidence into one answer. No network, no files.

use crate::gh::Attestation;
use crate::github::Search;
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
            Self::CantTell => 3,
        }
    }
}

pub struct Evidence<'a> {
    /// The repository's current name.
    pub repo: &'a Repo,
    /// The one release the user asked about.
    pub tag: Option<&'a str>,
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
    let Evidence {
        repo,
        tag,
        file,
        search,
        attestation,
        ..
    } = *evidence;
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
            return Decision {
                verdict: Verdict::BuiltByRepo,
                notes,
                next,
            };
        }
        let (why, step) = explain_missing(attestation);
        next.extend(step);
        if evidence.needs_attestation {
            notes.insert(
                0,
                "It is the same as the file in the release, but you asked for a verified \
                 attestation."
                    .into(),
            );
            notes.push(why);
            return Decision {
                verdict: Verdict::CantTell,
                notes,
                next,
            };
        }
        notes.push("This is the file the release offers. It does not prove who built it.".into());
        notes.push(why);
        return Decision {
            verdict: Verdict::MatchesRelease,
            notes,
            next,
        };
    }

    // Genuine, but from a build that is not (or no longer) in a release. When
    // the user named a release, only a build of that tag will do.
    let is_wanted = |source_ref: &str| tag.is_none_or(|t| source_ref == format!("refs/tags/{t}"));
    let contradicts_tag = tag.is_some() && different.is_some();
    if let Some(build) = build.filter(|b| is_wanted(&b.source_ref) && !contradicts_tag) {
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
        return Decision {
            verdict: Verdict::BuiltByRepo,
            notes,
            next,
        };
    }

    if let Some(twin) = different
        && undecided.is_none()
        && search.is_complete
    {
        notes.push(if twin.size == file.size {
            format!(
                "Release {} has a file called {}, and yours has different contents.",
                twin.tag, twin.asset
            )
        } else {
            format!(
                "Release {} has a file called {} with {} bytes. Yours has {} and different \
                 contents.",
                twin.tag, twin.asset, twin.size, file.size
            )
        });
        if let Some(build) = build {
            notes.push(format!(
                "{repo} did build your file, from {}. It may be another version.",
                build.source_ref
            ));
        }
        next.push(
            "Do not run it. The download may be damaged or incomplete, or someone changed it."
                .into(),
        );
        next.push(format!("Download it again from {}", twin.url));
        return Decision {
            verdict: Verdict::DoesNotMatch,
            notes,
            next,
        };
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
        if !search.fetch_failed {
            next.push(
                "Add --fetch to download the published file again and compare. Nothing is saved."
                    .into(),
            );
        }
    } else if search.is_complete && search.assets == 0 {
        notes.push(format!("{repo} has no files in {place}."));
    } else if search.is_complete {
        notes.push(format!(
            "None of the {} files in {place} has this name or these contents.",
            search.assets
        ));
        next.push(
            "Check the file exactly as you downloaded it, with its original name, not something \
             unpacked from it."
                .into(),
        );
        next.push(
            "\"Source code\" archives cannot be checked: GitHub makes them on request and \
             publishes no fingerprint."
                .into(),
        );
    } else if tag.is_none() && search.releases > 0 {
        next.push("If you know the release, add --tag TAG to read only that one.".into());
    }
    match (build, tag) {
        (Some(build), Some(tag)) => notes.push(format!(
            "{repo} built it from {}, not from refs/tags/{tag}.",
            build.source_ref
        )),
        _ => {
            let (why, step) = explain_missing(attestation);
            notes.push(why);
            next.extend(step);
        }
    }
    Decision {
        verdict: Verdict::CantTell,
        notes,
        next,
    }
}

/// Why there is no verified attestation, and what would help.
fn explain_missing(attestation: &Attestation) -> (String, Option<String>) {
    match attestation {
        Attestation::Verified(_) => (String::new(), None),
        Attestation::Missing => (
            "GitHub has no build attestation for these contents.".into(),
            None,
        ),
        Attestation::Unchecked(how) => (
            "GitHub lists a build attestation, but its signature was not checked.".into(),
            Some(format!("To check the signature too: {how}.")),
        ),
        Attestation::Failed(why) => (
            format!("The build attestation could not be verified: {why}"),
            None,
        ),
        Attestation::Unknown(why) => (format!("Build attestations were not checked: {why}."), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gh::Provenance;
    use crate::github::{Found, SameName};

    fn built(source_ref: &str) -> Attestation {
        Attestation::Verified(Provenance {
            source_ref: source_ref.into(),
            commit: "c".into(),
            workflow: "w".into(),
            runner: "github-hosted".into(),
        })
    }

    fn found() -> Search {
        Search {
            found: Some(Found {
                tag: "v1".into(),
                asset: "a.zip".into(),
                url: "u".into(),
                was_fetched: false,
            }),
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
        };
        Search {
            same_name: differs.iter().map(twin).collect(),
            releases: 1,
            assets: differs.len(),
            is_complete,
            ..Search::default()
        }
    }

    fn verdict(
        search: &Search,
        attestation: &Attestation,
        tag: Option<&str>,
        strict: bool,
    ) -> Verdict {
        decide(&Evidence {
            repo: &Repo::parse("a/b").unwrap(),
            tag,
            file: &Sha256Sum {
                size: 5,
                sha256: "0".repeat(64),
            },
            search,
            attestation,
            needs_attestation: strict,
        })
        .verdict
    }

    fn unverified() -> Vec<Attestation> {
        vec![
            Attestation::Missing,
            Attestation::Unchecked("x".into()),
            Attestation::Failed("x".into()),
            Attestation::Unknown("x".into()),
        ]
    }

    #[test]
    fn only_a_verified_attestation_means_built() {
        assert_eq!(
            verdict(&found(), &built("refs/tags/v1"), None, true),
            Verdict::BuiltByRepo
        );
        for attestation in unverified() {
            assert_eq!(
                verdict(&found(), &attestation, None, false),
                Verdict::MatchesRelease
            );
            assert_eq!(
                verdict(&found(), &attestation, None, true),
                Verdict::CantTell
            );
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
                            let expected = if is_mismatch {
                                Verdict::DoesNotMatch
                            } else {
                                Verdict::CantTell
                            };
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
        assert_eq!(
            verdict(&nothing, &main, Some("v1"), false),
            Verdict::CantTell
        );
        assert_eq!(
            verdict(&nothing, &built("refs/tags/v10"), Some("v1"), false),
            Verdict::CantTell
        );
        assert_eq!(
            verdict(&nothing, &built("refs/tags/v1"), Some("v1"), false),
            Verdict::BuiltByRepo
        );
        // An older genuine version passed off as v1.
        assert_eq!(
            verdict(
                &twins(&[true], true),
                &built("refs/tags/v0"),
                Some("v1"),
                false
            ),
            Verdict::DoesNotMatch
        );
        assert_eq!(
            verdict(
                &twins(&[true], true),
                &built("refs/tags/v1"),
                Some("v1"),
                false
            ),
            Verdict::DoesNotMatch
        );
    }
}
