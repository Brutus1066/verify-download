//! What the user sees.

use crate::attest::{Attestation, Provenance};
use crate::github::Found;
use crate::hash::{Hashes, Sha256Sum};
use crate::target::Repo;
use crate::verdict::{Decision, Verdict};
use anstyle::{AnsiColor, Style};
use serde_json::{Value, json};
use std::fmt::Write;

const WIDTH: usize = 88;

pub struct Report<'a> {
    pub name: &'a str,
    pub file: &'a Sha256Sum,
    pub repo: &'a Repo,
    pub found: Option<&'a Found>,
    pub attestation: &'a Attestation,
    pub decision: &'a Decision,
}

impl Report<'_> {
    pub fn text(&self) -> String {
        let mut out = headline(self.decision.verdict, label(self.decision.verdict), self.name);
        match self.found {
            Some(found) => {
                row(&mut out, "release", &format!("{} {}", self.repo, found.tag));
                if found.asset != self.name {
                    row(&mut out, "named", &found.asset);
                }
            }
            None => row(&mut out, "repo", &self.repo.to_string()),
        }
        if let Attestation::Verified(build) = self.attestation {
            row(&mut out, "built by", &describe(build));
            row(&mut out, "commit", &build.commit);
        }
        row(&mut out, "sha256", &self.file.sha256);
        for text in self.decision.notes.iter().chain(&self.decision.next) {
            wrap(&mut out, text);
        }
        out
    }

    pub fn json(&self) -> Value {
        let (status, detail) = match self.attestation {
            Attestation::Verified(_) => ("verified", None),
            Attestation::Missing => ("missing", None),
            Attestation::Failed(why) => ("failed", Some(why)),
            Attestation::Unknown(why) => ("unknown", Some(why)),
        };
        let build = match self.attestation {
            Attestation::Verified(build) => Some(json!({
                "ref": build.source_ref,
                "commit": build.commit,
                "workflow": build.workflow,
                "trigger": build.trigger,
                "runner": build.runner,
                "run": build.run,
            })),
            _ => None,
        };
        let release = self.found.map(|found| {
            json!({
                "tag": found.tag,
                "asset": found.asset,
                "url": found.url,
                "published_at": found.published_at,
                "uploaded_at": found.uploaded_at,
                "locked": found.is_locked,
                "fetched": found.was_fetched,
            })
        });
        json!({
            "verdict": self.decision.verdict,
            "exit_code": self.decision.verdict.exit_code(),
            "file": self.name,
            "size": self.file.size,
            "sha256": self.file.sha256,
            "repo": self.repo.to_string(),
            "release": release,
            "attestation": { "status": status, "detail": detail, "build": build },
            "notes": self.decision.notes,
            "next": self.decision.next,
        })
    }
}

fn describe(build: &Provenance) -> String {
    let source = build
        .source_ref
        .strip_prefix("refs/tags/")
        .map(|tag| format!("tag {tag}"))
        .or_else(|| {
            let branch = build.source_ref.strip_prefix("refs/heads/")?;
            Some(format!("branch {branch}"))
        })
        .unwrap_or_else(|| build.source_ref.clone());
    let runner = match build.runner.as_str() {
        "self-hosted" => ", on the project's own machine",
        _ => "",
    };
    format!("{} from {source}{runner}", build.workflow)
}

/// The answer for a digest the user gave, or for one from a list, as text and as JSON.
pub fn digest(name: &str, kind: &str, ours: &str, given: &str, is_from_list: bool) -> (Verdict, String, Value) {
    let verdict = if ours == given { Verdict::MatchesDigest } else { Verdict::DoesNotMatch };
    let value = json!({
        "verdict": verdict, "exit_code": verdict.exit_code(), "file": name, "algorithm": kind, "actual": ours, "expected": given,
    });
    let (source, label) = match (is_from_list, verdict) {
        (true, Verdict::MatchesDigest) => ("the list", "MATCHES THE LIST"),
        (true, _) => ("the list", label(verdict)),
        (false, _) => ("the digest", label(verdict)),
    };
    let mut out = headline(verdict, label, name);
    if ours == given {
        row(&mut out, kind, ours);
        wrap(&mut out, &format!("That is only as good as the place {source} came from."));
    } else {
        row(&mut out, "yours", ours);
        row(&mut out, "expected", given);
        wrap(
            &mut out,
            &format!("Do not run it. The download may be damaged or incomplete, someone changed it, or {source} is for another file."),
        );
    }
    (verdict, out, value)
}

pub fn hashes(name: &str, hashes: &Hashes) -> (String, Value) {
    let value = json!({
        "file": name,
        "exit_code": 0,
        "size": hashes.size,
        "sha256": hashes.sha256,
        "sha512": hashes.sha512,
        "blake3": hashes.blake3,
    });
    let mut out = format!("{}  {} bytes\n", clean(name), hashes.size);
    row(&mut out, "sha256", &hashes.sha256);
    row(&mut out, "sha512", &hashes.sha512);
    row(&mut out, "blake3", &hashes.blake3);
    (out, value)
}

fn label(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::BuiltByRepo => "BUILT BY THIS REPO",
        Verdict::MatchesRelease => "MATCHES THE RELEASE",
        Verdict::MatchesDigest => "MATCHES YOUR DIGEST",
        Verdict::DoesNotMatch => "DOES NOT MATCH",
        Verdict::CantTell => "CAN'T TELL",
    }
}

fn headline(verdict: Verdict, label: &str, name: &str) -> String {
    let color = match verdict.exit_code() {
        0 => AnsiColor::Green,
        1 => AnsiColor::Red,
        _ => AnsiColor::Yellow,
    };
    let style = Style::new().bold().fg_color(Some(color.into()));
    format!("{style}{label}{style:#}  {}\n", clean(name))
}

fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "    {label:<9} {}", clean(value));
}

fn wrap(out: &mut String, text: &str) {
    let text = clean(text);
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + word.chars().count() + 5 > WIDTH {
            let _ = writeln!(out, "    {line}");
            line.clear();
            line.push_str("  ");
        } else if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    let _ = writeln!(out, "    {line}");
}

/// Names from outside must not move the cursor, change colours or reverse the
/// text around them.
pub fn clean(text: &str) -> String {
    let is_hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{061c}' | '\u{feff}')
    };
    text.chars().map(|c| if is_hidden(c) { '\u{fffd}' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_forge_output() {
        assert_eq!(clean("a\x1b[32m\r\nb\u{202e}c"), "a\u{fffd}[32m\u{fffd}\u{fffd}b\u{fffd}c");
        let text = digest("x\nMATCHES", "sha256", "a", "b", false).1;
        assert!(!text.contains("\nMATCHES"));
    }

    #[test]
    fn wraps() {
        let mut out = String::new();
        wrap(&mut out, &"word ".repeat(60));
        assert!(out.lines().all(|line| line.len() <= WIDTH));
        assert_eq!(out.matches("word").count(), 60);
    }
}
