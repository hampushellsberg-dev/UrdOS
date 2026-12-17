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

/* Made by tests/resync_reference.py: algorithm, key bits, numberOfKeccak, sqnOptions, EF eAKA b1, K, OPc or TOPc, RAND, SQN_MS, AUTN, AUTS. */
    { 0, 128, 1, 0x02u, 0, "9ea3d70d762a527bd71f60824860a7ca", "92471b4c0497c6f266ce60e2a00451af", "ae87de1bbc8ab8a55d99286431f4a62d", "1c7510723a35", "33e5a6f797a88000282c2422c3da9877", "042abb498992b4bcff7e77e1680e" },
    { 0, 128, 1, 0x02u, 1, "2ac6c289077a37a773976903acb86b37", "cb12fdf50d2574127e2ac5d62943fbe3", "be30c628a0fe2c19f8e311f03bc519c6", "02987c962395", "dc36b844f107800008b88f8853cb030f", "aa6103a4f50709835a348b756ea3" },
    { 0, 128, 1, 0x03u, 0, "446aaa273591e9c45fd2fd2f330476f1", "dea7a897bfcfa2d45e3ac8899a5954dd", "a691c1c6284a172628c934297da7bde7", "003093b6f818", "003093b6f81880008332b8f2b14d1742", "d5a4042bc41f8bee34b7d1ea410f" },
    { 0, 128, 1, 0x03u, 1, "8db39a39c9d415d8c0cc978a8b836fed", "2607c8cad9d1efa5d31873c643a85d6d", "e863b3370d9ae0569a92ffbfe54e4c28", "17f0f7038b4e", "17f0f7038b4e8000a4e96a66fe67756f", "6cec27337ef513a7478f9cc00e92" },
    { 0, 128, 1, 0x02u, 0, "13052e8c02b2a2eba77efa024840cfc4", "127cc62adde684fdd4f5597ed054ff72", "f4a460e7cb4b4bb3ca8e44c64c4fee59", "1f45e7b1a209", "4aa406b659658000a586ca62ab79cecd", "71e27542a3964ff16d101c7dbe0f" },
    { 0, 128, 1, 0x02u, 1, "95c3e4e82f30d8cf062f9d0ac878061d", "b1bcd8407378df7e623846b0cc23aa71", "ab9e8fe6467bf9a70d1d9a5b60ccff90", "1b19eaf6eb33", "0053ff551b718000c281bb9aa5cdb180", "132d2c9822efd6171cfa84a62567" },
    { 0, 128, 1, 0x03u, 0, "2d0ef43debcbcf98206d8a530ffd26ba", "e3e62e3e389c9af083e5d1069ae48d2a", "6a62cb85cb8e33ee14c6343eed93b918", "1ea6fb926fa1", "1ea6fb926fa180003488d228c1a20283", "80f145a61b93aae37ed7aa2fd13f" },
    { 0, 128, 1, 0x03u, 1, "043ba81e8461c74cf00535b66a63a81b", "cbbdd59aa545a33527a9f0281c7b4d64", "71b78209abee33e8048f8a2fdec6eb71", "0baf7cd96572", "0baf7cd965728000c4bdb0b116821465", "ebde1b3a48b5edb594b96d6d406c" },
    { 1, 128, 1, 0x02u, 0, "c32b6b28ea2bc63fb43989186e40a0ed", "3ff9041a29cfc515bf1ac5b56b29b2ce47ad1382d696b9ab71adfd52bc7bd330", "5992e08cb307f55c4f6f806642ac1c13", "109e838ba8ee", "943b30c9fbf18000404727a75809d6ef", "7e95b04f3b0e274d046bbaeaff95" },
    { 1, 128, 1, 0x02u, 1, "9afe8df21ed13b9fa07910bf3208d0e2", "b051bbb23bd014c0c17def728a58f58726f7fcc85c46e37c546d2b6be7b5d222", "667618588e3bb91901ca2c51ee10f4b6", "0404908fdd89", "4b9027088a7c8000fce4e750bf3cef97", "66fa751979936497066d9c95d023" },
    { 1, 128, 1, 0x03u, 0, "327a415dac6d87f891cd1726a388e6e6", "118e6d37b565fc45d58ad2f48ebb6ca2901e2820038d1e8e3d6a32fbbb190b66", "f3f64bf9c4fc23c87dc457337e50835c", "1a22f8264aca", "1a22f8264aca80005544ede8d3880691", "173e800d12df9bc72c0044b9f323" },
    { 1, 128, 1, 0x03u, 1, "79429476078612ce147d6eacd1c8903a", "9e5e261813dadab284052c76aaaaf3920459a71040ee3b64e3fc9773ff4946ce", "033b11fa670292011e087d364cc1d98b", "1c0a612cb4e1", "1c0a612cb4e1800019eed3e1aaf147df", "b2c41d7a3d34f514ffaa103a820a" },
    { 1, 256, 2, 0x02u, 0, "8448b525ba85af882649dcaa29de30331dcf57a2c54821901ea7cf22d3ed8d05", "bdbfa9c95af2cefd0335c83d28cf162d23a33d7b76fafebf1d756e020020913a", "310f3698cec03c8a128b210f28aa8007", "04d78e5029e1", "f4f60bfab2b4800010908faee4fa2d83", "9c36e2d7f342138c627bc0af5d0e" },
    { 1, 256, 2, 0x02u, 1, "f23ab975770fa46b27dfcf2df62f1c2d21806e688176914b0a43bd8022e68854", "3e40adedecf1146de7c6d4b9e6285d7d072d0f9634565b2ab515ea1a897a8b22", "e75b7c36c7294b56da098cbfec52efa2", "18a5f525f1ea", "a57f2bbeb4348000e4759835fc7c8138", "73a3dbfacfcb78115b03016005b5" },
    { 1, 256, 2, 0x03u, 0, "b5edd2f85e0ac26c7426ac3385fc356e679ac4654fb0ce0c40034b2cc720c6d5", "e2a0775cf5035f162b6586be88368949c1672e267206c167c3c1c36cd848f43a", "162bfa492ff49a2f8d839590f81e7a0a", "1d6f8fd6cdc9", "1d6f8fd6cdc980006aa143311eac885e", "95b243b991e7eb52527958d4416d" },
    { 1, 256, 2, 0x03u, 1, "cd44ac2891ef0a4be8f3d1330593e3d4e5782d8a4482b72f48b40e48efc3afba", "b828de2241b2d061256a9083e3e136c4c751cdfbcdd8b132ec5bad250bc0f021", "01fbe6d4fcbc92b6f0a6b8033601f7d9", "0a0b5ade31fc", "0a0b5ade31fc800046413993bb05ee18", "f54761c06f7ba8394f0b2eedb651" },
    { 1, 256, 1, 0x02u, 0, "04ba984eb0ee507c89024fb1843f12576ffe2df26d18ad9379a515f3110d110b", "f527ad109811c368b800fd9f1c1bafd3a272d0caf492cfd886878c5022ae0ca8", "9585adbff3b45650d80a6eba1e61b68f", "0160e93bcd97", "0500f2501d2b80004673bb12a71682b1", "14a0fa974cb65aaa7dd662caee9a" },
    { 1, 256, 1, 0x02u, 1, "7537948ddc7c13ac6c08c13d54a08862a63040811314b6d8348774dbd706fe92", "3a454d24c1445e3b8d0f924202a5cceb620923398089146ae51763c8534b3910", "ee3ea7012b7612f4fe9c67b9a607833d", "192d0eed6439", "73102b85ec2e80006d675b0a342119aa", "880134a135eae952c10219c7d9f0" },
    { 1, 256, 1, 0x03u, 0, "d429bc61b7496f6e90011ffe4bb9f9766d20ae31077e1655130d65dad5b1b2ef", "29791c5dc80d1398180550c6fb61357c56b57d07d700f86d498a2af5335520d0", "443e9d968cc3555834b8bef1c4e88505", "15be8f225e3c", "15be8f225e3c80002d132b19f95be6f7", "ae7172f6dcceada08b87e178621d" },
    { 1, 256, 1, 0x03u, 1, "9e1fbd300875682cee04f1b1df2b99d365ab20faa3c6b009bf9a2940a15f3046", "51de94ea40b1748e8e2d1d19102cbcffd90f772eea6ca2572e532f50295b0064", "defc69e14b5c9c735de7ed9b09905043", "0d144383e88a", "0d144383e88a800098218950b6d84363", "0d8959ab169e7ce15cf3a982c39e" },
