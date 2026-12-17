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

/* Made by tests/drbg_reference.py: a stored seed, what the source gave, the next seed, then requests as a card makes them. */
    { "98108a397e350a261fa303eb9ecf14c129acd2564b9da486d678cc0b39f2798f", "", "3b8a31ca055bef1533777cb002ea1478ad3bc8a71a65467e0095922f87b14d21", 4, { 8, 8, 1, 16 }, {
        "2141a1d37e6fb5d1",
        "1902794bbba3a461",
        "e0",
        "f4c69648baa42991c9fe4b32541698cb" } },
    { "59d11b6f93d21eff77581d8a03f2a299c67e32e23f0fd6a004a3a87db1e415a2", "2c8ac43cb8590197cf6d9269e8a0f695352133cd0dec7c5159bb703b42cfc59d", "bbd34848a20b5e5a5d2ba3ba3ea00262f47f29ea12b180d8169089cba3e43356", 3, { 8, 256, 3 }, {
        "fa9eb6088abdfb9d",
        "93dd5e2cc2ecf7f6b1b1a03978f4ad6e6b2fd264fb3a4fa789a2be816c3526a933c14036865aba827d3034e9df5028a5ee27dd7bbe2e005d2a12ef20c0695a742090d46051ab91cd669b150859a6ea0d44998e00485eb4adc8677dc7d8865d89dae9ba7f7253c40477f5adc76eb6a2caf5e856cb535a9ac1aac2b34ddb939965abdf072f5d66e328de43bb232ff28d12d51599b3111a82e28422eae2b5f2fd70d9932395982bbe751647b0602a6c6105c4259427a9ebf6080d88a271c188163ddc7f0c745627c9d6e084e629bfeb222d5accf535bf5185e941816132200c30fe1f9fb82c1e1c434509e3a1c19046225c5493a34f2bc8bc1694679d179918a274",
        "bf39d4" } },
    { "d200899f6a4c6618c56b1b08db93e068aab08c58c2e6f14073f244a6bf086a47", "e766db3b05627024b9856159c7dcf53e", "0ad3dcebc1d110f5e3d08b7ed777bd332000e0452d1439afebc1be7dd30805b1", 4, { 1, 1, 1, 255 }, {
        "65",
        "bf",
        "78",
        "a2f9b0e519b8613d3dee23a7a9423c60d5b29a0dbe6ba5d2ef97d1b7b37a6d0f60d81948c1aadd10b646b672c105a9a86dab5368d0343dc2d4d14679b770ed1b6cc0b61e0957d47b0f4d0c71efbf42d2a590f6d70b1afa22509c071bd0e49c278cee9da3780d7a6a01b6e5ee2292dc70e48c1871b3605d425b0b31da0c645bdd516cc8337d587dd04f1f247d21c697b8181240583378a17f5a6690fce4b69a59f9ffae85f4a33a8132e0aafcd26caf1ded854d281338a32a2052ead7f9b4b8f6edbeac94d72ec43f159344d150ce147daac74fa337ae0f6a89c8174803346c8ec52a8b547513e8e41d8bd5ef2ab442b1e9c3133ff2b2b62668af7eae6ba772" } },
    { "e70bc9b15e943d69349e5500840a8a5921504d3aabee439c607e71e347171dc9", "", "f743b0fef336f4c9268ee3db11a96add41d5478c45fc7d2a25189f9790755c31", 2, { 256, 256 }, {
        "ed23dc8450bd86cb407b09029e55573d29f5853cd86e47e5dcbc9df0bec1d12b9247456d405998abe21557c910db16ffdd1cc6a9fb9f4952e8a6f30a3484e3ad03e405123e2ac0bfb215875f885c714487b9e18db3a6f0a451441045b621055e0fe2a8f4980bfff0e279fb7c67060f57aad5c907b85bd3dc9abfe803bd8f8760fe76af55ec763ffb511a778a18617ec1141d2e545cce4ad53dbd143f4d02c8185eddfdf3f0a9d22ca3b9285023fd21befee8a530294e635fd3b2cc14002b42824b4fc00ff00619c0d5aa63ef18183a50c2d5648ae1d8c9882307dcaa75e4b59f31feb53c18752a1663298942be1d445548d36807bdb60326f69b5e6b0c8c87e7",
        "ef89b6498c4dc1af509cf43c9e5188d5056a05b4a591daf166876c59a6b47c94e467b614066842e2d54a64d5809840d3eefcf78162a1d224c45953183fbb3469a1b3a2a0bb6ed299b6c69f1879d581c2f22aafb55330fee050723b7031c317a914e671e10843a793ffa43d220424071843c9b9b4f03c5fb8ec1a76530a4d4097356e0821b248e303acdf9ac76538e1c30a974954dda1d299292a3c615d4153ba5b8d283a63ea5c1bf4e32d2c8072f427d1e8f808e3665a79490c73d9ff1e33062ed5f280773a91b9537b4097101dee055d1ef563ff364e5ca4401eb8ced61ca546dfd2ce140ea4dc473e1b340ebd03cf4380b8cb035c541f80ad58c94cf15168" } },
    { "01e751b2457ab7fab86b815167b32ff4c88110997b0d38ea33666339c35b712d", "5bbf0fc12bed72", "69bcbcd340aec0f8fb8b6e50d5fcde36a1a6edcd63c3e9b943e6343fd75b7468", 3, { 32, 33, 31 }, {
        "754177a34c1c4ca60a751fd0df56e12e5e05ce4fcac928f5363a2127e2151404",
        "af7fed4c262bb1e921da1e6bab05bb323ab64b8b6f6b5ecb248d0c6ff2947eef78",
        "2522af05cc44e20c5638828acfc2414a116b00a1bc6d9260b7ca8024729541" } },
