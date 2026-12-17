/* SPDX-License-Identifier: GPL-3.0-or-later
 * -----------------------------------------------------------------------------
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 *
 * Copyright (c) 2026 1oT OÜ. Authored by Hampus Hellsberg.
 * -------------------------------------------------------------------------- */

/* Made by tests/suci_reference.py: the card's seed, scheme, key identifier, home network public key, Routing Indicator, draws for the
   ephemeral key, the SUCI data object, and the next 8 bytes of the generator were nothing drawn to blind the multiplication with. */
    { "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f", 1, 0x1B, "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650", "F0FF", 1, "a1350100f110f0ff011b797e75c8d998a1f781faac0976ea8363d7017ecf64b67543bb3e18c997e0f87d4dbac922091ba25a8ded16a682", "1902794bbba3a461" },
    { "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f", 2, 0x2C, "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4", "F0FF", 1, "a1360100f110f0ff022c031d38b976385e02482250586af843d49e08786d402da4868ab29b5b881876c7c82417d5b8d6c9809bd8fd80e574", "1902794bbba3a461" },
    { "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f", 2, 0x00, "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4", "71FF", 1, "a1360100f11071ff0200031d38b976385e02482250586af843d49e08786d402da4868ab29b5b881876c7c82417d5b8d6c9809bd8fd80e574", "1902794bbba3a461" },
    { "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f", 1, 0xFF, "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650", "2143", 1, "a1350100f110214301ff797e75c8d998a1f781faac0976ea8363d7017ecf64b67543bb3e18c997e0f87d4dbac922091ba25a8ded16a682", "1902794bbba3a461" },
    { "514d065345454400000000002af4df6f3c96a15e07d24b88f0196db32ac47e15", 2, 0x2C, "0472da71976234ce833a6907425867b82e074d44ef907dfb4b3e21c1c2256ebcd15a7ded52fcbb097a4ed250e036c7b9c8c7004c4eedc4f068cd7bf8d3f900e3b4", "F0FF", 2, "a1360100f110f0ff022c03ccf87297bdc4cd1867bcc6bb22d3a359da32524b03162d7237b68787253da0039a6d317f8ae2f6ff8fdf8d3fa3", "ead00a7eae439e85" },
    { "514d065345454400000000002af4df6f3c96a15e07d24b88f0196db32ac47e15", 1, 0x1B, "5a8d38864820197c3394b92613b20b91633cbd897119273bf8e4a6f4eec0a650", "F0FF", 1, "a1350100f110f0ff011bb3fcd1a8e204aa4341fb7e0ea27e7c6485f2c16c023d66892de34ed38af31616468eaede90c96abaca6314cfe8", "e5e5e14ab79c8f38" },
