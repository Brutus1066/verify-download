# verify-download

Verify a download from GitHub before you run it. Give it the file and the project it came from, and it checks the file's SHA-256 checksum and signed build attestation, then gives one plain answer.

```sh
verify-download tool-windows-x64.zip --repo owner/tool
```

![A genuine file is reported as built by the repo, and an altered one as not matching](https://raw.githubusercontent.com/Brutus1066/verify-download/main/docs/verify-download.png)

There is no checksum file to find and no digest to compare by eye. GitHub keeps a SHA-256 for every file uploaded to a release since mid-2025, even when the author published none.

## Install

Download a file for Windows or Linux from [Releases](https://github.com/Brutus1066/verify-download/releases), or build it with Rust 1.89 or newer:

```sh
cargo install verify-download --locked
```

To check signatures as well, it needs [GitHub's `gh`](https://cli.github.com), logged in with `gh auth login`. Everything else works without it and without an account.

## The answers

| Answer | Meaning | Exit code |
|---|---|---|
| **BUILT BY THIS REPO** | A signed attestation shows that the project's own GitHub workflow produced exactly this file. | 0 |
| **MATCHES THE RELEASE** | It is the same as the file in the release. That does not prove who built it. | 0 |
| **DOES NOT MATCH** | The release has a file with this name, and yours is different. Do not run it. | 1 |
| **CAN'T TELL** | There is nothing to compare it with, or not everything could be read. It says which. | 3 |

Errors, such as a missing file or no connection, exit with 2. Anything uncertain is never reported as fine.

## Usage

```sh
verify-download tool.zip --repo owner/tool              # any release
verify-download tool.zip --repo owner/tool --tag v1.2   # only this release
verify-download tool.zip --sha256 9f86d081884c7d65...   # a digest you have; works offline
verify-download hash tool.zip                           # show SHA-256, SHA-512 and BLAKE3
```

`--repo` also takes an address, such as `https://github.com/owner/tool/releases/tag/v1.2`.

| Option | |
|---|---|
| `--tag TAG` | Accept only this release. Without it, a genuine older version passes too. |
| `--require-attestation` | Accept only BUILT BY THIS REPO. Good for scripts. |
| `--fetch` | Older releases have no SHA-256 on GitHub. This downloads the published file again and compares. Nothing is saved. |
| `--sha512 DIGEST` | Like `--sha256` |
| `--json` | Machine-readable output |

Check the file as you downloaded it, not something unpacked from it. GitHub's automatic "Source code" archives cannot be checked, because GitHub publishes no digest for them.

In a script:

```sh
verify-download tool.tar.gz --repo owner/tool --tag v1.2 --require-attestation && tar xf tool.tar.gz
```

Without a token, GitHub allows 60 requests an hour from one address. A check usually takes two or three. Set `GH_TOKEN` or `GITHUB_TOKEN` for more.

## What it does not mean

- It shows where a file came from, not that the file is safe. A project can publish malware, and its account can be taken over.
- It trusts the project name you type. Get that from the project's own site, because a copy with a similar name can have perfectly valid releases.
- MATCHES THE RELEASE relies on GitHub's record of the release. Someone who can edit the release can replace the file.

## How it works

1. It reads your file once and works out its SHA-256. It never runs or unpacks it.
2. It looks for that SHA-256 in the project's releases, so a renamed file is still found.
3. `gh attestation verify` checks the signature. The result counts only if it is about the same SHA-256 and the same repository. A `gh` in the current folder or next to the download is never started.

It talks only to GitHub. The file itself is never sent anywhere.

## How it compares

`gh attestation verify` does the signature part, and this tool uses it. On its own it reports "Not Found" for an altered file, a wrong project and a project without attestations alike. `sha256sum` needs a digest you already trust. This puts both together and says which case you have.

## Licence

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), whichever you prefer. By [Kindware](https://kindware.dev).
