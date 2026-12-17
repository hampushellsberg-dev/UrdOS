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

/* Made by tests/pq_vectors.py from Python's hashlib (FIPS 202) on inputs of its own choosing. Read from the files by script. */
static const char *const V_SH0_IN[] = {
        "",
        NULL };
static const char *const V_SH0_OUT[] = {
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef263cb1eea988004b93103cfb0aeefd2a686e01"
        "fa4a58e8a3639ca8a1e3f9ae57e235b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2badfd6df"
        "aac359a5efbb7bcc4b59d538df9a04302e10c8bc1cbf1a0b3a5120ea17cda7cfad765f5623474d368ccca8af0007cd9f5e4c"
        "849f167a580b14aabdefaee7eef47cb0fca9767be1fda69419dfb927e9df07348b196691abaeb580b32def58538b8d23f877",
        NULL };
static const char *const V_SH1_IN[] = {
        "",
        NULL };
static const char *const V_SH1_OUT[] = {
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc82"
        "1c49479ab48640292eacb3b7c4be141e96616fb13957692cc7edd0b45ae3dc07223c8e92937bef84bc0eab862853349ec755"
        "46f58fb7c2775c38462c5010d846c185c15111e595522a6bcd16cf86f3d122109e3b1fdd943b6aec468a2d621a7c06c6a957"
        "c62b54dafc3be87567d677231395f6147293b68ceab7a9e0c58d864e8efde4e1b9a46cbe854713672f5caaae314ed9083dab"
        "4b099f8e300f01b8650f1f4b1d8fcf3f3cb53fb8e9eb2ea203bdc970f50ae55428a91f7f53ac266b28419c3778a15fd248d3"
        "39ede785fb7f5a1aaa96d313eacc890936c173cdcd0fab882c45755feb3aed96d477ff96390bf9a66d1368b208e21f7c10d0",
        NULL };
static const char *const V_SH2_IN[] = {
        "",
        NULL };
static const char *const V_SH2_OUT[] = {
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        NULL };
static const char *const V_SH3_IN[] = {
        "",
        NULL };
static const char *const V_SH3_OUT[] = {
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500"
        "199d95b6d3e301758586281dcd26",
        NULL };
static const char *const V_SH4_IN[] = {
        "01",
        NULL };
static const char *const V_SH4_OUT[] = {
        "44b9b48dabe99470cabbdcd4a155cf1bcd86452388b0a6d5b67e86833677c0824f4cfe95c60638f27cc87663f299f9095c76"
        "60bd71bd1d248ce62380576c8875029e68fd0ca0717a0484618f9c5404cd5d7dd5586308b58578a7b0ca4c2aaa0781334e83"
        "fedc7b38fc9c9ccc3ab099331d4239076cb7586517ba508f801af63bad92cfe742fb2d0dd02dd7f6a535271a89499bc309b7"
        "fe24f0c75e45a0f30e93a186e64d43150f2fcec92bea26bc04285bc937b719debdaa8d14e5c7ebcad64a04c1ff62a029416c",
        NULL };
static const char *const V_SH5_IN[] = {
        "01",
        NULL };
static const char *const V_SH5_OUT[] = {
        "94da6280b240ea6a2ab2cfdf0fb301fd77153d5b748baf796190856803d977ba5cc356e16eea587f2c74c5480c41fea01b45"
        "f55abc9722853f30d2a34e7fcdef062e69d6d26c6431c3423d2b0d2a02b3c609a623afba9b696964f282592e18d288d2f4ab"
        "c47a142f485fc292e4226d3be64e816b77588ae0066dc5fbf6e76f7f0120c2f2ab1fe0b5fc135640ebbe62e186e301934d28"
        "ec69244ddedf049e8dc85fac9210117b99e93c91162bf8ad669b81760add2cfc59059279beb6e22f72e9038a3d6377f7595c"
        "d1cdf4600b546f4d6b01b8f8b87e6e0acbb53a47e8dac7f871b46c66b89b768c41885ae0197df8afe7ae79eb883e88ad08bf"
        "3f9fe3472253b97d2f1c59d05fe92449f0089486d958a8326a85cbafe351af5b146dded6975a7b54eed7ab726f367c5e0632",
        NULL };
static const char *const V_SH6_IN[] = {
        "01",
        NULL };
static const char *const V_SH6_OUT[] = {
        "2767f15c8af2f2c7225d5273fdd683edc714110a987d1054697c348aed4e6cc7",
        NULL };
static const char *const V_SH7_IN[] = {
        "01",
        NULL };
static const char *const V_SH7_OUT[] = {
        "c46af35fa4594a247543c33e52e17572f94c48d2bdc42e0a2e861b805a28820e762a493b9d2660247198bae31ac510903c28"
        "2ee224f15003cfdfaf402a19cb91",
        NULL };
static const char *const V_SH8_IN[] = {
        "878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de"
        "e5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c"
        "434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH8_OUT[] = {
        "37da8eb4eb1b74967fc55e90b0a60b8b63ff405ed05fdb30d57ead074b2aa6d92bc40cb8ae7ec364419237c5e23256ebd3a1"
        "1a0b4c5c36dc36100d0d9054300c6c80be574b6dd922e70ec7981e95f5da46ffafb6946d4493490287429fad229924d80c93"
        "bbd70a3327d3b34b516c25069831af877147342d8484ee318f9e41d845307bfbcee63f82b59504b9ed8201768040fdc32238"
        "04093085b43738f357a04ea44797a2e655014fb9967239a6be171f12faf4d480649b2189f64cc19e30319d097856891a6f26",
        NULL };
static const char *const V_SH9_IN[] = {
        "878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de"
        "e5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c"
        "434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH9_OUT[] = {
        "61fd8086e0b519cc9c44c1b8728521efaf85783d8dfc96fa25c50992a52e6a27ca0fbce329902db3e78e21f911d2517ff287"
        "7e41ca7a55aad280a54cb0717a6a6566e0475029468095ad45c51e77ca9742829f737d1cbf27940fe5f6c84967da8dc082bf"
        "d017c4afbef369e9a28362a28cb3a3dbac02bc09ac87dcadc2724a11ca8efa5051c21022c1197582c0282dee03df33783ec9"
        "866d948e1a0ba739884134945894b88d27a9a1d89e8130594d9d96ef0651fcc3b66070ede1aab2c8a507387030677ab654ab"
        "465169fcf40e481ffef224ed06170b8e63cd83a9ad971d53ca8cbeee2bd7523d1adc3129cc46706546814f8e448d82038f0e"
        "2cecad6fb2a6130f452fc24ab53c20c7cd1607a3d3b812b422382554dab724e3ba69cc1f3c0d07d6624252059c137e73dbd1",
        NULL };
static const char *const V_SH10_IN[] = {
        "878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de"
        "e5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c"
        "434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH10_OUT[] = {
        "a936dec012587abe2bee1422bd71aa34ca72f35da145948cdf9e03a50e7e1c9b",
        NULL };
static const char *const V_SH11_IN[] = {
        "878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de"
        "e5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c"
        "434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH11_OUT[] = {
        "91d4589a0e5ddfb63be9010400f048eb0231832893599a1953b6abbd2a5e0bdda535bcb5fd0bff1123fe204e384d84ca91bc"
        "66348b4bd48ad6453c3c3ddddfa3",
        NULL };
static const char *const V_SH12_IN[] = {
        "888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8df"
        "e6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d"
        "444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH12_OUT[] = {
        "aa0da726d184ec811a65533c9e8fb33740043266e8b97d8988ca03b7587ce69213dafbf3e737c1eacc1c881255372678b62f"
        "681211a117745233c63373ce2264d299afc7d81ec9e7c4a49489332d19e2adb62750ff12a507473fddd46afaad265bc9bb1b"
        "48f2a136e35e514013cef979c95491660cc7688eb4576a7c685528476845682e328309f44411427f805dc28948961c26cc5d"
        "3342b731ec2e057b4d6e9c522bcc0d06fba9b17c20d015483c97c3a81391c7d8491c5cd2a9e5d24aa43f2ad664545086d13b",
        NULL };
static const char *const V_SH13_IN[] = {
        "888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8df"
        "e6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d"
        "444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH13_OUT[] = {
        "37b535913c69c052649048a32e9ca3e6138f6ea5bfe90942722f3f1de24a6857918afa57052df77492f0f28384e7caad1b5e"
        "e4e206c1511bbb50b0b50a7102b159705ad4fdda6c54ba82e0d542cf3e0234ada35625d17201a4b02cead45d9ab813107bf5"
        "f683612efcf24cde2417ab9ddcea8e6a46fa6d9fae21d9fcef1b027e9009cfb5214d850b4174b3dd67509870d61088f3d4d4"
        "4e84dfce7bd0a4c6099cdf99313510cc06e6cf9b1c512d73820ab9924af5585ac875e39c774700da5d9400c045122240a92e"
        "e7ae0dff77ed45119421c58d082e24325aca79565d2c8aa93f605cdced387cb0ca0a9cdf01d9b339aaf01cc3f5c2d3b3a165"
        "8a95aad1783e9b81fd126d1bc01025364ba4f3fc7e8d0ee77cf6449c08fb614aaeadb9ce545368a1b51b46aaabb78ce39510",
        NULL };
static const char *const V_SH14_IN[] = {
        "888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8df"
        "e6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d"
        "444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH14_OUT[] = {
        "bdd56554bf27dee4a5d55347bc41811864f1bc07afd58416ce76862888580fee",
        NULL };
static const char *const V_SH15_IN[] = {
        "888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8df"
        "e6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d"
        "444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH15_OUT[] = {
        "6ff8761bca44a159f0c7d0af7524b9a448d4187a1f0568fbb1b39a498ecfb3954c5ee8d92b10e1c06ab0eaa7dde784d6fe16"
        "4a621be87112305ece2b29844bb4",
        NULL };
static const char *const V_SH16_IN[] = {
        "8990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0"
        "e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e"
        "454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH16_OUT[] = {
        "c304aef2cb6219ef99900ab51c63dfa4c9fefb2f76dcfd1c5dcc66f7dbc00eab8a3bdef9faf31cf3760898ea680df0728111"
        "347cc8febd3a9d36c56273bae38511a85e30db49c35d3d57e3f2742f3d1ba6f6ab04a14b3968a567428c12d0974ba8db2c96"
        "879e45edcd8212476bc0f0d57c81f9d954a014ef201e546ee414f3587ba59a2f993cf690b8b4c941939d0260e72c63947142"
        "788857b175bde16bb6869cb2e129ead9f5bffeeb036abea23fe80b5b34d4b1ad4b1ba91329abd99157f5f0af67fd23b802c0",
        NULL };
static const char *const V_SH17_IN[] = {
        "8990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0"
        "e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e"
        "454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH17_OUT[] = {
        "0a8ca993bdd715fa37de5ca286dfa11f66780f0dff4d87bbc45ad34444ccaca09797f179d4e8fbeab7fe89d4b1775138baf7"
        "bd6272e8f7715f961fe3dc0222bf9970a0d62e585f36070f84933d3acfd268ccbdcca9ade96857d1f46940f63e70e4f62a24"
        "6ee04d34625b9dc0da0360f5d04272bb3638fb58c15eb59d2e4b144e29a809912cddadd12684f43128c4c54ad17a03518c23"
        "49c8bc68a4f7db039227b834375bf23ee3d3336ddcc63be48b0b9882611ce75d5272af759ba47e47bb7790a18d857c0f0be3"
        "267300c004b55f5b6b8cafefff5ab02d3dbb47962760eaf0f5e873d257d7154b0e3db61e21c76dc784352116d96bc117de24"
        "2a89967b667f42a494fe7dc3519ae5930780d395d519c0ae51cd383e40c952499e1e121b4a051aee635724d75a9e483cde76",
        NULL };
static const char *const V_SH18_IN[] = {
        "8990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0"
        "e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e"
        "454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH18_OUT[] = {
        "e38f198ccc57fe1df7edf60217fb68c5c7dbcc1ad5c95980e3557b6e1fbd1321",
        NULL };
static const char *const V_SH19_IN[] = {
        "8990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0"
        "e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e"
        "454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH19_OUT[] = {
        "7aec3505eb7ec0665ceca68b5b514312e7670c43e319f99c78c08977c325410b91f3d0e0d71170c3220de2dd30178fad3d9d"
        "9bf4e05ebe617dd4efb61b17a219",
        NULL };
static const char *const V_SH20_IN[] = {
        "a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe"
        "050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c"
        "636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3ba"
        "c1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH20_OUT[] = {
        "a6c236ce799b5a9dc93b4cc07d373cb4259fbdae0a9e614f050705339362e4ad139532aa368a6cfea96085bb19a49cf1b7ab"
        "00a97dfe23d06d986dcbc7b5c397823e149749aecc1a54e23e086de93c95a3b9f3dbfe21a834120fa12564f3aab8b7c174ca"
        "c4c6228f452df85495310f9e7c60739d2c9a7d1e47f44fd7a3085c6b20708b6a1c49a0155ed3b279979c26adbdf76d0fea2b"
        "a08ac49649cfda86773d1a4f8eb72353d68be6386ae180c2d7822ce07bdb3644fa637b745c77e65a6bb9694f3217ac437fad",
        NULL };
static const char *const V_SH21_IN[] = {
        "a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe"
        "050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c"
        "636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3ba"
        "c1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH21_OUT[] = {
        "ee21a344bac648ca72a25f78460489badcd2b4b4d147b7490c2e061d320bed61601e6114de86df00344151d1300bc54119f5"
        "09b424adffb25eeb1b6f82c8a46b7ff5a3a2152b178ead11bea7285bc06ed49f1813206c387c287f4f38f40de5191b9be782"
        "15a690d605b0f01edc8c6554b0a8214d251b77c69b616d73f610af00f501f6879538aefa2fde695f83fbf9c56f9e5ff644e8"
        "0ac8049b33d19773f1e4c53073828647167aa60ff2c80461d6cb81073abc2290798c70cc6061c180b1593f154f799d6dffc3"
        "2b7d6086d10b2c3208cba9d1919823dfb4dcc1c59881a4ba2a698501fbcaed7fe82cebb99eee256da2c07ce9ffba0934e950"
        "1b41e9a91da128e6a91d03274b2a4fe419c10e3b79c31624044d686b449da022c4e5da7d6c24ea54b8ec956cf19e9ac3fa64",
        NULL };
static const char *const V_SH22_IN[] = {
        "a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe"
        "050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c"
        "636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3ba"
        "c1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH22_OUT[] = {
        "92e6169733866f0da1a47beacd4054def96509aa78696198a475a53e034669e2",
        NULL };
static const char *const V_SH23_IN[] = {
        "a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe"
        "050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c"
        "636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3ba"
        "c1c8cfd6dde4ebf2f900070e151c232a31",
        NULL };
static const char *const V_SH23_OUT[] = {
        "6c293050e6f2c7dddbfa99ad2402ea3a34c321af129d2dc08f91b37eed5596ba9bbb4febbbce8638dbdff2ef44f9b5f93ccb"
        "64c52134af2a57edf08bde00d0d1",
        NULL };
static const char *const V_SH24_IN[] = {
        "a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff"
        "060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d"
        "646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bb"
        "c2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH24_OUT[] = {
        "a48705600501d86f47adbdf8db4cba61a9d3a5fbd02cd2aa2c08acce4a92391e4dad623c78635bfae3211f93145f3a305b78"
        "b08f06228f47f494bca5a6495b5f0740775b361c714febefb79cf35bae330c6ea76c3bb4fba1a6247cc79d161ff1d7a08ce5"
        "7de298b4b34a6a9c62f16308d2b21ef97d1e78ce08bbca15f940951fba6b4695416ea47916201139621d59422e88d61aad9e"
        "de20be2e12302997b603f3647b0cb7130e56d440ea414e3302acf8dcbd1d863f28fff016e56fd7ff3a58db1d58db55297641",
        NULL };
static const char *const V_SH25_IN[] = {
        "a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff"
        "060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d"
        "646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bb"
        "c2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH25_OUT[] = {
        "7e21a7f432247fd84325d983a51874a906324995355c1c29982f13f25527d6ec3535909f951c829e68a83cd8c496f8aa72eb"
        "4368878ace383fa00f0b9408e969f03017627a0d4264d831a798b0a60122964ba28fcf5fc98f9da4599a41ac93cee54493f9"
        "046f0b2fa5aa45a9e91b752b24ec8faca6fab3e5c43966c8f25bd11e8d7378d042ad412b74a57f070f582215e56d89bab940"
        "73bea3ed8049d3e48555b7f030a45d33a19153084c770ebcb2746415cf1f3edb3b3c8172fb5d4b1db344e849875c35ccf195"
        "cc6e45640cba625a62b1405596b6855916457f42d593050fac9ca688f7ae383b4f6d24a75dacf9539cd79b3231b4ce299238"
        "1b7d41cab9dc4da8adfdfd6ba5fe7d15752dbd22e705b758b8fc973b2c2aa311ec663cd3ba094f5280b3ed3a8793d85fa412",
        NULL };
static const char *const V_SH26_IN[] = {
        "a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff"
        "060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d"
        "646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bb"
        "c2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH26_OUT[] = {
        "567436fcb3c36f09c147b09997cc7420bf71f62efcf5fccfae5351cb291c1952",
        NULL };
static const char *const V_SH27_IN[] = {
        "a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff"
        "060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d"
        "646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bb"
        "c2c9d0d7dee5ecf3fa01080f161d242b3239",
        NULL };
static const char *const V_SH27_OUT[] = {
        "2d1e71494102b6c1a131118f140af6edfe0574dc87dd06d875e9f94650e2d8a1704c5ddea2bad8363f1f2b432c14f119576d"
        "27b8d414880b322de80b0c6d79c8",
        NULL };
static const char *const V_SH28_IN[] = {
        "a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900"
        "070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e"
        "656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc"
        "c3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH28_OUT[] = {
        "f6eba5b4fccb2f6f4d970a3356fa488a88902578ef8334cf27b87afd9f425a41279cb976892002c53e083d2913874e536168"
        "c55dd4a73af64509066818fc7a49350d9201b20db3d7bedec9fa4f475dace1f435fab90579c98953f0f1e1730da18def0700"
        "a0c1438940a436d0f57ddcc78cfbb2342458898b2df127a712d6d886954a86c6be41efbaa621897dc809ce2ae61b53b3dd13"
        "38b6910cfcc38447fa4f7fa0a348ff76360310c2c709490d996219f97bbcd0bee87f88b99ccc9d05fa2b0f342c0f46fa14f1",
        NULL };
static const char *const V_SH29_IN[] = {
        "a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900"
        "070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e"
        "656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc"
        "c3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH29_OUT[] = {
        "9f8fa21d18abc0187bb645ede15a89be61b9feb2d34af0ce4ebcebf832b07a6b7376d95e5ed4efeaaee21776ca6469cd692b"
        "f1fbfc8667421bf586e6c815b8246ba2e7c97678d95d0d268754fdf412f7561d646a6acf002ed7e78e10139cd93c6a8485ae"
        "b6cd63aa1c643f06814de5f6f0949c8ced2c0f7d6859a3adfa4a13c6bd0aae78d41c9b687499616b1571b157e8c527b90980"
        "22fa7e006f3b88339099792667b4462a05223f606bf76063b4905389d372b320f2951e825b47f86a8c34469bea86ea95b110"
        "1c28ca43c10e592ff15fb233ae7121b074b0fd284e8487f6e99f09176aef519c3ce03ac2ce168d9274a8587a8274283d1736"
        "8018b6f3b979fc9485b5c2412e91224b783f23ab1ad1eec9095cf6a198823bc1ba5d463ea213723ce0d68532aaf41f8477d0",
        NULL };
static const char *const V_SH30_IN[] = {
        "a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900"
        "070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e"
        "656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc"
        "c3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH30_OUT[] = {
        "0d45e4105c07e3aea382e6852af23ec6b9b534ec800befeaa90918ec1ac6462a",
        NULL };
static const char *const V_SH31_IN[] = {
        "a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900"
        "070e151c232a31383f464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e"
        "656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bc"
        "c3cad1d8dfe6edf4fb020910171e252c333a41",
        NULL };
static const char *const V_SH31_OUT[] = {
        "44663cfcb6afbe670e189b6249d3f1e0f0a2b0a0ca45a2aa2c10a0e07d91ebbe832dcdcc6ee8f44550778f3bcb39b98a1b8d"
        "a90e333d34ad3aef4def58ebc341",
        NULL };
static const char *const V_SH32_IN[] = {
        "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c83"
        "8a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1"
        "e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f"
        "464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969d"
        "a4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb"
        "020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b5259",
        NULL };
static const char *const V_SH32_OUT[] = {
        "61aaadfd614eec673dd0bf80bdbac103cd083e0bcbe6949706876c9f5a4f6c8d870eaa8203cb48b6380ef1c0b7f6d8b1f403"
        "0c70955530255243beadb46d2e8b5c4cb83d5df5c9b168c1d59d42f1144de0b7fc0b98a0acf6978130c788eaa6aef67c977b"
        "837519a660f2e6cf232f46945f55379ba481020bdbf3eecba0a858f95c05c586d464658d47e12a8346cb05e3379d3eb46234"
        "68e857cae02f1349ab66c7cd8262a5aed913b846e1aaa3b3e438b8971f18918e8e1e7ce37445118f1100d8441ed4b8d1c986",
        NULL };
static const char *const V_SH33_IN[] = {
        "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c83"
        "8a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1"
        "e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f"
        "464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969d"
        "a4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb"
        "020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b5259",
        NULL };
static const char *const V_SH33_OUT[] = {
        "a119e694fde4ab81e16c547f9395270cdc510d20569224d0ff7fea8dd1cfa75b7a0c890f05feb24592887336e4c2ff544ae3"
        "90d7b7cd92cc6d41054c70cc08fa7f5a04369efad93b12d8ff0dc628b61724315dc87c35642a2ea41d48309cd1eeb2f67d75"
        "c92d7574de73b4d858b7132d1490fa2a00bb5f83a4eea9d8d35ed19b1e95fb106e24772d9e6bebcdc884887bf4b27d8038c8"
        "76ca055d4e45135b1ab28cd468f8e0a23972fe518fc11b5ef065fce98a95ddd9dc5fa70eda16787fc1c67943be4884833b14"
        "4309415499b783282f0b59bbd37ecfd266e8275a424ac6d6a0b47ac6fa7495608545faa44dc1fcb4b987f35d195674a66149"
        "261c856296fd6bd675202f37019aeb7b5463c83fbe8653786f703ac61b194617f3e107097ce2191c03cfc1cce75b678e84f0",
        NULL };
static const char *const V_SH34_IN[] = {
        "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c83"
        "8a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1"
        "e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f"
        "464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969d"
        "a4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb"
        "020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b5259",
        NULL };
static const char *const V_SH34_OUT[] = {
        "d32758537941e7129eb1622d63ef062882de1e02f00683ca9ce6f94c4e9b7327",
        NULL };
static const char *const V_SH35_IN[] = {
        "2c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c83"
        "8a91989fa6adb4bbc2c9d0d7dee5ecf3fa01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1"
        "e8eff6fd040b121920272e353c434a51585f666d747b828990979ea5acb3bac1c8cfd6dde4ebf2f900070e151c232a31383f"
        "464d545b626970777e858c939aa1a8afb6bdc4cbd2d9e0e7eef5fc030a11181f262d343b424950575e656c737a81888f969d"
        "a4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb"
        "020910171e252c333a41484f565d646b727980878e959ca3aab1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b5259",
        NULL };
static const char *const V_SH35_OUT[] = {
        "2ff24b70c0c64278093b664b34233c81244ea101faef517e758f82e081731ad35fbe88322999e4cddf9423a2ab01711de843"
        "90b7949d1ae88f05ef4b5d8b2515",
        NULL };
/* kind (0 SHAKE128, 1 SHAKE256, 2 SHA3-256, 3 SHA3-512), row, input, output. */
#define PQ_SHAKE_VECTORS(X) \
    X(0u, 0u, V_SH0_IN, V_SH0_OUT) \
    X(1u, 1u, V_SH1_IN, V_SH1_OUT) \
    X(2u, 2u, V_SH2_IN, V_SH2_OUT) \
    X(3u, 3u, V_SH3_IN, V_SH3_OUT) \
    X(0u, 4u, V_SH4_IN, V_SH4_OUT) \
    X(1u, 5u, V_SH5_IN, V_SH5_OUT) \
    X(2u, 6u, V_SH6_IN, V_SH6_OUT) \
    X(3u, 7u, V_SH7_IN, V_SH7_OUT) \
    X(0u, 8u, V_SH8_IN, V_SH8_OUT) \
    X(1u, 9u, V_SH9_IN, V_SH9_OUT) \
    X(2u, 10u, V_SH10_IN, V_SH10_OUT) \
    X(3u, 11u, V_SH11_IN, V_SH11_OUT) \
    X(0u, 12u, V_SH12_IN, V_SH12_OUT) \
    X(1u, 13u, V_SH13_IN, V_SH13_OUT) \
    X(2u, 14u, V_SH14_IN, V_SH14_OUT) \
    X(3u, 15u, V_SH15_IN, V_SH15_OUT) \
    X(0u, 16u, V_SH16_IN, V_SH16_OUT) \
    X(1u, 17u, V_SH17_IN, V_SH17_OUT) \
    X(2u, 18u, V_SH18_IN, V_SH18_OUT) \
    X(3u, 19u, V_SH19_IN, V_SH19_OUT) \
    X(0u, 20u, V_SH20_IN, V_SH20_OUT) \
    X(1u, 21u, V_SH21_IN, V_SH21_OUT) \
    X(2u, 22u, V_SH22_IN, V_SH22_OUT) \
    X(3u, 23u, V_SH23_IN, V_SH23_OUT) \
    X(0u, 24u, V_SH24_IN, V_SH24_OUT) \
    X(1u, 25u, V_SH25_IN, V_SH25_OUT) \
    X(2u, 26u, V_SH26_IN, V_SH26_OUT) \
    X(3u, 27u, V_SH27_IN, V_SH27_OUT) \
    X(0u, 28u, V_SH28_IN, V_SH28_OUT) \
    X(1u, 29u, V_SH29_IN, V_SH29_OUT) \
    X(2u, 30u, V_SH30_IN, V_SH30_OUT) \
    X(3u, 31u, V_SH31_IN, V_SH31_OUT) \
    X(0u, 32u, V_SH32_IN, V_SH32_OUT) \
    X(1u, 33u, V_SH33_IN, V_SH33_OUT) \
    X(2u, 34u, V_SH34_IN, V_SH34_OUT) \
    X(3u, 35u, V_SH35_IN, V_SH35_OUT)

