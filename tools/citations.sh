#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# -----------------------------------------------------------------------------
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
#
# Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
# -----------------------------------------------------------------------------

# UrdOS: resolve the specification citations of the sources against the library.
# The sources write "clause 10.1.1" in ASCII; the checker of the YggdraSIM checkout reads the
# section sign, so the text is rewritten on the way in. A line starting with "!" is a clause
# the library does not have. Usage: tools/citations.sh [files...]   (default: all sources)
ROOT=$(cd "$(dirname "$0")/.." && pwd)
# The checkout and its Python come from the environment (no default); python3 on the PATH when YGGDRASIM_PYTHON is not set.
YGG=${YGGDRASIM_CHECKOUT:?set YGGDRASIM_CHECKOUT to a YggdraSIM checkout}
PY=${YGGDRASIM_PYTHON:-$(command -v python3)}
CHECKER=${URDOS_CITATION_CHECKER:?set URDOS_CITATION_CHECKER to the citation checker, from the checkout}
cd "$ROOT"
# design/differences.tsv names a document, a version and a clause in each row: held the same way.
[ $# -gt 0 ] || set -- $(find core ports tests tools -type f \( -name '*.c' -o -name '*.h' -o -name '*.py' \) | sort) $(ls design/differences.tsv 2>/dev/null)
# The checker answers a file without citations with nothing, as it answers when it cannot
# run on some setups; so it is first asked about one clause the library has, and must resolve it.
probe=$(printf 'TS 102 221 v18.4 \302\2476.3.2\n' | (cd "$YGG" && "$PY" "$CHECKER" --label probe -) 2>&1)
if ! printf '%s\n' "$probe" | grep -q '^Spec citations resolved' || printf '%s\n' "$probe" | grep -q '^!'; then
  printf 'THE CITATION CHECKER DOES NOT RUN (%s, %s):\n%s\n' "$YGG" "$PY" "$probe"
  exit 2
fi
status=0
for f in "$@"; do
  out=$(sed -E 's/[Cc]lauses? ([0-9A-Z])/§\1/g' "$f" | (cd "$YGG" && "$PY" "$CHECKER" --label "$f" -) 2>&1)
  # A checker that cannot run prints "Citation check unavailable" and exits 0.
  case "$out" in
    *"Citation check unavailable"*) printf '%s: THE CITATION CHECKER DID NOT RUN\n%s\n' "$f" "$out"; exit 2 ;;
  esac
  bad=$(printf '%s\n' "$out" | grep -c '^!' || true)
  n=$(printf '%s\n' "$out" | grep -c ' = "' || true)
  [ "$n" -gt 0 ] && printf '%-34s %3s citations, %s unresolved\n' "$f" "$n" "$bad"
  if [ "$bad" -gt 0 ]; then printf '%s\n' "$out" | grep '^!'; status=1; fi
done
exit $status
