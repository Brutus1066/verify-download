# verify-download

Is this download really from that GitHub project? One command compares the file with the release, checks the signed record of who built it, and gives one plain answer.

```sh
verify-download tool-windows-x64.zip
```

![A genuine file is reported as built by the project, and an altered one as not matching](https://raw.githubusercontent.com/Brutus1066/verify-download/main/docs/verify-download.png)

There is no checksum file to find and no digest to compare by eye. GitHub keeps a SHA-256 for every file uploaded to a release since mid-2025, even when the author published none. And your browser noted where the file came from, so often you need not name the project either.

No account, no login, and no other program is needed.

## Install

On Windows, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/Brutus1066/verify-download/main/install.ps1 | iex
```

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/Brutus1066/verify-download/main/install.sh | sh
```

Both check the download's SHA-256. Or take a file from [Releases](https://github.com/Brutus1066/verify-download/releases), or use `cargo install verify-download --locked` with Rust 1.89 or newer.

## The answers

| Answer | Meaning | Exit code |
|---|---|---|
| **BUILT BY THIS REPO** | A signed record shows that the project's own GitHub workflow produced exactly this file. | 0 |
| **MATCHES THE RELEASE** | It is the same as the file in the release. That does not prove who built it. | 0 |
| **DOES NOT MATCH** | The release has a file with this name, and yours is different. Do not run it. | 1 |
| **CAN'T TELL** | There is nothing to compare it with, not everything could be read, or there was an error. It says which. | 2 |

Anything uncertain is never reported as fine. With several files, the most serious answer sets the exit code.

It also tells you when

- the project is a copy (a fork) of another one,
- the project is less than 30 days old, as fakes usually are,
- the file was put into the release a week or more after the release came out,
- there is a newer release.

## Usage

```sh
verify-download tool.zip                                # the project your browser noted
verify-download tool.zip --repo owner/tool              # this project, any release
verify-download tool.zip --repo owner/tool --tag v1.2   # only this release
verify-download *.zip --sums SHA256SUMS.txt             # a checksum list; works offline
verify-download tool.zip --sha256 9f86d081884c7d65...   # a digest; works offline
verify-download hash tool.zip                           # show SHA-256, SHA-512 and BLAKE3
```

`--repo` also takes an address, such as `https://github.com/owner/tool/releases/tag/v1.2`.

| Option | |
|---|---|
| `--tag TAG` | Accept only this release. Without it, a genuine older version passes too. |
| `--require-attestation` | Accept only BUILT BY THIS REPO. Good for scripts. |
| `--fetch` | Older releases have no SHA-256 on GitHub. This downloads the published file again and compares. Nothing is saved. |
| `--sha512 DIGEST` | Like `--sha256` |
| `--json` | Output for scripts |

Check the file as you downloaded it, not something unpacked from it. GitHub's automatic "Source code" archives cannot be checked, because GitHub publishes no digest for them.

In a script, name the project, so that nothing depends on a note:

```sh
verify-download tool.tar.gz --repo owner/tool --tag v1.2 --require-attestation && tar xf tool.tar.gz
```

Without a token, GitHub allows 60 requests an hour from one address. A check usually takes three or four. Set `GH_TOKEN` or `GITHUB_TOKEN` for more.

### Where the note comes from

Windows, macOS and Linux keep the address a file was downloaded from next to the file. Edge on Windows notes GitHub's number of the project. Brave notes only "github.com"; then the program says so and asks for `--repo`. Files fetched with `curl` or copied through some other programs have no note.

## What it does not mean

- It shows where a file came from, not that the file is safe. A project can publish malware, and its account can be taken over.
- It checks against the project you name, or the one you downloaded from. If that was a copy with a similar name, the file can match it perfectly. So read the project's name in the answer.
- MATCHES THE RELEASE relies on GitHub's record of the release. Someone who can edit the release can replace the file, unless GitHub locked it. The answer says when it did.

## How it works

1. It reads your file once and works out its SHA-256. It never runs or unpacks it.
2. It looks for that SHA-256 in the project's releases, so a renamed file is still found.
3. It asks GitHub for the build records of that SHA-256 (*artifact attestations*) and checks the signature, the certificate, the entry in the public log, and that the record is about this file and this project. This part is done by [the Sigstore project's library](https://github.com/sigstore/sigstore-rust).

The keys for step 3 come from Sigstore, signed, each time. If they cannot be fetched, the ones built into the program are used, and it says so.

It talks to GitHub, to GitHub's storage for the records, and to Sigstore for the keys. GitHub learns the SHA-256 you ask about; the file itself is never sent anywhere. A token is only sent to `api.github.com`.

## How it was tested

- Next to GitHub's own `gh attestation verify`, on 129 published files of 25 projects: the same answer about every signature, 66 of them signed. With one bit changed, none of the 129 passed. [`tests/compare.py`](tests/compare.py) repeats this with fewer files whenever the code changes.
- A real record, with every value in it changed in several ways: none holds any more, except for one label that proves nothing.
- The limit for "late" files comes from 81,271 files in the releases of 101 well-known projects. 1 in 420 came a week or more after its release.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
