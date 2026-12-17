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

# UrdOS tests: the dummy applet runtime, the least subproject that stands in subprojects/urdos-rt:
# tests/test_rt_subproject.py copies this folder there in a copy of the tree. It builds
# urdos_rt_lib against the dependency urdos-seam and registers one test of its own against urdos-test.
project('urdos-rt', 'c', meson_version: '>=0.60.0')

urdos_rt_lib = static_library('urdos-rt', 'rt_dummy.c', 'rt_dummy_ready.c', dependencies: dependency('urdos-seam'))

if not meson.is_cross_build()
  test('dummy', executable('urdos-rt-dummy-test', 'test_rt_dummy.c', link_with: urdos_rt_lib,
    dependencies: dependency('urdos-test')), timeout: 60)
endif
