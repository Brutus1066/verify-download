# Changelog

## 1.0.0 - 2026-12-25

New:

- **It checks signatures itself.** GitHub's `gh` program and a login are no longer needed. The checking is done by the Sigstore project's own library.
- **`--repo` is optional.** Without it, the program reads where your browser noted that the file came from.
- Several files at once, and wildcards on Windows.
- `--sums LIST` compares with a published checksum list, offline.
- It speaks up when the project is a fork or less than 30 days old, when a file was put into the release a week or more after it came out, and when there is a newer release. It also says when GitHub locked the release.
- Builds for macOS, and installers.

Changed:

- **Exit code 2 means CAN'T TELL or an error.** CAN'T TELL was 3 before.
- A build record counts by GitHub's number of the project, not by its name. So it still holds after the project was renamed, and does not hold for a new project under an old name.
- A record of a workflow in another repository, started by the project, is accepted, and the output names that repository.
- A file that was only built to try out a proposed change is not BUILT BY THIS REPO any more, unless it is in a release.
- JSON has `exit_code`, and several files give a list. The attestation status `unchecked` is gone.

Fixed:

- Projects with so many release files that GitHub could not list them in time gave CAN'T TELL.

## 0.1.0 - 2026-12-08

First release.

- Checks a downloaded file against the releases of its GitHub project, by SHA-256.
- Checks the signed build attestation through `gh`.
- `--fetch` for older releases that have no SHA-256 on GitHub.
- Compares with a SHA-256 or SHA-512 you give, offline.
- `hash` shows SHA-256, SHA-512 and BLAKE3.
