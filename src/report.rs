//! What the user sees.

use crate::gh::{Attestation, Provenance};
use crate::github::Found;
use crate::hash::{Hashes, Sha256Sum};
use crate::target::Repo;
use crate::verdict::{Decision, Verdict};
use anstyle::{AnsiColor, Style};
use serde_json::json;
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
        let mut out = headline(self.decision.verdict, self.name);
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

    pub fn json(&self) -> String {
        let (status, detail) = match self.attestation {
            Attestation::Verified(_) => ("verified", None),
            Attestation::Missing => ("missing", None),
            Attestation::Unchecked(why) => ("unchecked", Some(why)),
            Attestation::Failed(why) => ("failed", Some(why)),
            Attestation::Unknown(why) => ("unknown", Some(why)),
        };
        let build = match self.attestation {
            Attestation::Verified(build) => Some(json!({
                "ref": build.source_ref,
                "commit": build.commit,
                "workflow": build.workflow,
                "runner": build.runner,
            })),
            _ => None,
        };
        let release = self.found.map(|found| {
            json!({
                "tag": found.tag,
                "asset": found.asset,
                "url": found.url,
                "fetched": found.was_fetched,
            })
        });
        pretty(&json!({
            "verdict": self.decision.verdict,
            "file": self.name,
            "size": self.file.size,
            "sha256": self.file.sha256,
            "repo": self.repo.to_string(),
            "release": release,
            "attestation": { "status": status, "detail": detail, "build": build },
            "notes": self.decision.notes,
            "next": self.decision.next,
        }))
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

/// The answer for a digest the user gave.
pub fn digest(name: &str, kind: &str, ours: &str, given: &str, as_json: bool) -> (Verdict, String) {
    let verdict = if ours == given {
        Verdict::MatchesDigest
    } else {
        Verdict::DoesNotMatch
    };
    if as_json {
        let value = json!({
            "verdict": verdict, "file": name, "algorithm": kind, "actual": ours, "expected": given,
        });
        return (verdict, pretty(&value));
    }
    let mut out = headline(verdict, name);
    if ours == given {
        row(&mut out, kind, ours);
        wrap(
            &mut out,
            "That is only as good as the place the digest came from.",
        );
    } else {
        row(&mut out, "yours", ours);
        row(&mut out, "expected", given);
        wrap(
            &mut out,
            "Do not run it. The download may be damaged or incomplete, someone changed it, or \
             the digest is for another file.",
        );
    }
    (verdict, out)
}

pub fn hashes(name: &str, hashes: &Hashes, as_json: bool) -> String {
    if as_json {
        return pretty(&json!({
            "file": name,
            "size": hashes.size,
            "sha256": hashes.sha256,
            "sha512": hashes.sha512,
            "blake3": hashes.blake3,
        }));
    }
    let mut out = format!("{}  {} bytes\n", clean(name), hashes.size);
    row(&mut out, "sha256", &hashes.sha256);
    row(&mut out, "sha512", &hashes.sha512);
    row(&mut out, "blake3", &hashes.blake3);
    out
}

fn headline(verdict: Verdict, name: &str) -> String {
    let (text, color) = match verdict {
        Verdict::BuiltByRepo => ("BUILT BY THIS REPO", AnsiColor::Green),
        Verdict::MatchesRelease => ("MATCHES THE RELEASE", AnsiColor::Green),
        Verdict::MatchesDigest => ("MATCHES YOUR DIGEST", AnsiColor::Green),
        Verdict::DoesNotMatch => ("DOES NOT MATCH", AnsiColor::Red),
        Verdict::CantTell => ("CAN'T TELL", AnsiColor::Yellow),
    };
    let style = Style::new().bold().fg_color(Some(color.into()));
    format!("{style}{text}{style:#}  {}\n", clean(name))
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

fn pretty(value: &serde_json::Value) -> String {
    format!("{value:#}\n")
}

/// Names from outside must not move the cursor, change colours or reverse the
/// text around them.
pub fn clean(text: &str) -> String {
    let is_hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{061c}' | '\u{feff}')
    };
    text.chars()
        .map(|c| if is_hidden(c) { '\u{fffd}' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_forge_output() {
        assert_eq!(
            clean("a\x1b[32m\r\nb\u{202e}c"),
            "a\u{fffd}[32m\u{fffd}\u{fffd}b\u{fffd}c"
        );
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
