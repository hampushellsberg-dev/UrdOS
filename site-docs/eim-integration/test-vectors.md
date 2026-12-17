---
title: "Test vectors"
---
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

# Test vectors

`tests/test_urdos_ext.py` writes, in hex, every request and every answer of its run to `urdos_ext_vectors.json` (`--write`
puts it at `tests/data/urdos_ext_vectors.json`, where the test then holds every later run to it). It has three members:
`module` (`UrdosSgp32ExtensionsV1`), `requests` and `answers`. The requests are signed with the SGP.26 test eIM key, so the
file is SGP.26 test material: it is not part of the source, and is made on a machine that has the SGP.26 test certificates.

| Member | Names |
|---|---|
| `requests` | `read_settings`, `set_settings`, `set_out_of_range`, `set_not_consistent`, `read_after_set`, `read_after_refusals`, `fallback_refused`, `rollback_refused`, `mixed`, `bad_signature`, `old_counter`, `wrong_eid`: each a signed EuiccPackageRequest |
| `answers` | the same names: the card's signed EuiccPackageResult or error; `euicc_info2_extensions` (the capability element); `no_ipae_read_settings` and `no_ipae_fallback` (the answers of a card without the IPAe) |

They are made with test keys only: the eIM's key is the SGP.26 test eIM key (`tests/sgp33_eim.py`), and the card's is the
test identity's (`tools/test_identity.py`, UrdOS's own key pair under a certificate made at build time from the SGP.26 test
EUM). `tests/vectors/urdos_ext_esipa.inc` holds the ESipa
form of the same operations (`tools/vectors/urdos_ext_esipa.py`, the eIM key of `tools/vectors/esipa.py`).

Where the file is kept, a test fails when what the card answers differs from it. An eIM's maker runs its own encoder against the requests and
checks its verification against the results.

Back to [eIM integration](index.md).
