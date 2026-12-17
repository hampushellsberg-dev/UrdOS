<!--
SPDX-License-Identifier: GPL-3.0-or-later

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <https://www.gnu.org/licenses/>.

Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
-->

# Releasing

`.github/workflows/build.yml` runs on every push to `main` or a `release/` branch and on every pull request, on Linux
(x86-64), Windows (x86-64) and macOS (Apple silicon). Each system builds the programs, runs the tests it can, uses the
programs from outside (`tools/release/smoke.py`: a certificate chain, a card built with it, the card's answer, the
builder's page) and does the same with the packaged builder. Linux also checks the licence headers and the
generated pages; one more job builds the documentation strictly.

| | Linux | Windows | macOS |
|---|---|---|---|
| Unit suite | yes | yes | yes |
| Tests over sockets, pseudo terminals and signals | yes | no | yes |
| The self-test's planted faults (the linker's `--wrap`) | yes | no | no |
| `tools/release/smoke.py`, from source and packaged | yes | yes | yes |

What a runner does not have is skipped by name: the SGP.26 material, the specification library and the Pico SDK.
`tools/check.sh` on a machine that has them is the whole gate, and it comes before the tag.

## Tags

A release is for one board, and its tag says which: `<board>/v<version>`.

    pico2/v1.0.0        the Raspberry Pi Pico 2

A board is a folder of `ports/` that builds a firmware (`ports/<board>/CMakeLists.txt`); a tag for any other is refused.
The tag has to

- carry the version of `meson.build`,
- be an annotated tag on a commit of `main` or a `release/` branch,
- have the release's notes as its message: `UrdOS <board>/v<version>` as the first line, then what changed, as a list.

A pushed tag goes through the same jobs on all three systems, and only when every one passed is the release published.
The message is its page, word for word. Its files:

| File | What it holds |
|---|---|
| `urdos-<version>-linux-x86_64.tar.gz`, `-macos-arm64.tar.gz`, `-windows-x86_64.zip` | `urdos-build`, `urdos-mkimage`, `urdos-host`, and the licence of everything inside them |
| `urdos-<version>-source.tar.gz` | the source at the tag |
| `SHA256SUMS` | the checksums |

There is no firmware file: a board's firmware is built with its owner's keys. The programs are not signed for Windows or macOS.

    git push origin main                      # wait for the run to pass
    git tag -a pico2/v1.0.1 --cleanup=whitespace -F notes.md
    git push origin pico2/v1.0.1

`--cleanup=whitespace` keeps the lines that start with `#`. A tag that has been published is not moved: what it lacked
goes into the next version.
