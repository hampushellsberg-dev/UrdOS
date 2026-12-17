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

"""UrdOS: where the tests find the specification library and the further profile packages.

The meson options urdos_spec_library and urdos_package_samples are empty by default (meson_options.txt). A test that is
given an empty one takes the environment variable of its run instead, URDOS_SPEC_LIBRARY or URDOS_PACKAGE_SAMPLES. Neither
has a default: a test that finds neither is skipped and its message names the option and the variable.
"""
from __future__ import annotations

import os
import pathlib

LIBRARY_OPTION = "urdos_spec_library"
LIBRARY_VARIABLE = "URDOS_SPEC_LIBRARY"
SAMPLES_OPTION = "urdos_package_samples"
SAMPLES_VARIABLE = "URDOS_PACKAGE_SAMPLES"
# The GSMA test profile packages of TS.48 v7.1 in the library.
TS48 = pathlib.PurePosixPath("_assets/TS.48-v7.1/eSIM_GTP_SAIP2.3")
NOT_SET = (f"skipped: no specification library: the meson option {LIBRARY_OPTION} is empty and the environment variable "
           f"{LIBRARY_VARIABLE} is not set")
NO_PACKAGES = (f"skipped: no profile package files: the meson options {LIBRARY_OPTION} and {SAMPLES_OPTION} are empty and "
               f"the environment variables {LIBRARY_VARIABLE} and {SAMPLES_VARIABLE} are not set")


def _named(given: str, variable: str) -> pathlib.Path | None:
    value = given or os.environ.get(variable, "")
    return pathlib.Path(value).expanduser() if value else None


def library(given: str) -> pathlib.Path | None:
    """The library: the option's value given, else the environment's; None when neither names one."""
    return _named(given, LIBRARY_VARIABLE)


def ts48(given: str) -> pathlib.Path | None:
    """The folder of the TS.48 packages: the one given (the option's library with TS48), else the environment's library
    with TS48; None when neither names a library."""
    if given:
        return pathlib.Path(given).expanduser()
    root = library("")
    return root / TS48 if root is not None else None


def samples(given: str) -> pathlib.Path | None:
    """The folder of further packages: the option's value given, else the environment's; None when neither names one."""
    return _named(given, SAMPLES_VARIABLE)
