#!/usr/bin/env python3
"""Compares our signature checks with those of GitHub's own gh, on published files.

Takes a few small files of each project, whole and with one bit changed.
Usage: tests/compare.py path/to/verify-download [OWNER/NAME ...]
Needs gh, and GH_TOKEN or gh auth login.
"""
import collections, json, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

PROJECTS = ["cli/cli", "astral-sh/uv", "astral-sh/ruff", "syncthing/syncthing", "cargo-bins/cargo-binstall", "sigstore/gitsign",
            "jqlang/jq", "Brutus1066/sshlift", "Brutus1066/verify-archive"]


def run(*command):
    return subprocess.run(command, capture_output=True, text=True, encoding="utf8")


def ours(path, project):
    return json.loads(run(program, path, "--repo", project, "--json").stdout)


def compare(project):
    release = json.loads(run("gh", "api", f"repos/{project}/releases/latest").stdout)
    files = sorted((a for a in release["assets"] if 0 < a["size"] < 6_000_000), key=lambda a: a["size"])
    results = []
    for name in sorted({files[i]["name"] for i in (0, len(files) // 2, -1)} if files else []):
        with tempfile.TemporaryDirectory() as folder:
            done = run("gh", "release", "download", release["tag_name"], "-R", project, "-p", name, "-D", folder)
            path = os.path.join(folder, name)
            if done.returncode or not os.path.exists(path):
                results.append(("not downloaded", project, name, done.stderr))
                continue
            for state in ("whole", "changed"):
                if state == "changed":
                    with open(path, "r+b") as file:
                        file.seek(os.path.getsize(path) // 2)
                        byte = file.read(1)[0]
                        file.seek(-1, os.SEEK_CUR)
                        file.write(bytes([byte ^ 1]))
                theirs = run("gh", "attestation", "verify", path, "--repo", project)
                answer = ours(path, project)
                is_verified = answer.get("attestation", {}).get("status") == "verified"
                is_right = is_verified == (theirs.returncode == 0) and (answer["exit_code"] == 0) == (state == "whole")
                kind = f"{state}, {'signed' if is_verified else 'not signed'}" if is_right else "WRONG"
                results.append((kind, project, name, f"gh {theirs.returncode} {theirs.stderr.strip()[:200]}, ours {answer}"))
    return results


program = os.path.abspath(sys.argv[1])
with ThreadPoolExecutor(4) as pool:
    results = [r for found in pool.map(compare, sys.argv[2:] or PROJECTS) for r in found]
counts = collections.Counter(r[0] for r in results)
print(dict(counts))
for result in results:
    if result[0] in ("WRONG", "not downloaded"):
        print(*result)
sys.exit(counts["WRONG"] > 0 or counts["whole, signed"] < 5)
