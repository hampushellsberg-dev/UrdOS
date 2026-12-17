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

/* Made by tests/ecies_reference.py. WHOLE: profile, home network private and public key, ephemeral private key, plaintext, scheme output. */
WHOLE(1, "d274c644a7927fdb080d8fb735f504b467da4e7d64ef24c0f74cd178815bd5c3", "96b6e09d888da43b1e7081537c5802327b645d247d6741a1226a97a255b2c45c", "e0f858489444edb27c6d0abde5b104ee5f997c14f556f067d7d5c10790d71f8e", "", "4497b4d359982205ce467724bb3f8bfbb1f9142e7998bcb4bf71e873be3426756ee46130fa845039")
WHOLE(1, "fc4d1feacf468b54455b69fe140d2da0c24653c7e580423e9e167e0dbea8aed8", "8d2e1ca61ae5f8c2e2c2474610d0fef9fa8e3691461f777d6cfd8cab09ca5b16", "b42bd10d823ee0402ee7ed9eb475d60d59941782cbe49e7f924a0abffaa22f09", "a7", "68c90fc7b54836bc6ccf0cb3cbc5b10bf978b6e81eec29331b7e7c671b0cb473f8dfc8b6fa2203216f")
WHOLE(1, "11e90a6ca71630139d44fde3e8f137c074d42734fe0b5ed32e0110a99684179a", "30e97fb5ee1d132f8ebb388224463d8ba6872d791a55ce8ec5ebe25c89618374", "040bcd995195a8b867948646887e220f9388a1c86f0e9adabc97acffe173f17c", "7095abad563d092d891fd60aa6aa0d8d", "82aaf0d5b5746daa7d589023bc6a099b026967b417a080cf760725f4baabd11721aa1e466dcf8f6e1d1beb9b54683a24ef02dedd78d67e62")
WHOLE(1, "82cca69e3e98fea5f8c24fae4b9b9924156155e8375939e46b563e70c3d76f8b", "1b9b1e4b49a4e1b14bb42e057b8214cea7616a4e95493d213d70dfb74c5bbc1a", "5cbea33dbc0ccb419510ebe7fba6357cd807ca9face59b4a1d549df7d66c3029", "74992e510ed31747629f61c8ae9777899df111a531a740c446784c677a9bfa9edd", "2aba89ea3500ba467bb46c989b51a966318c1de83012763cb4ab740d3ad02013f8ab64d1d647356a68a2745cd6f1f2428bd0c2bd348c50867ef87370ff0922a157fff9a5a69f0f1bca")
WHOLE(2, "3f8400cc34a7d1f1c8a8cbbd3476bb663559086e6119b2bd5b3286a834aad847", "0353a2c55be4501e690f77a60db7b1e8b4ef5f2ba63c9a8110218daff4d8fa725f", "dfc3b6fbabf9624348c70c28c367088e76435b6c878361ea39fa856c3d62305a", "", "035e38a892919b62fd79b78dc6a72845a02a16afda6b6746ee4710ceb536cac1d64613f5e9988194eb")
WHOLE(2, "0708344c820d810f1069fa7ec797935ac82509c6e58f0dfdc8ff2608081e64ae", "0377224520f57be3cc5d225e3dfdef1dbb949c63dbe77e8f71f7d92a430958a4e2", "7cf3eea420e312c84592946ebda7e1e64e815528003e60207cb5102c7f9a574a", "b4c7ffc873b5dbb1", "0374459b5a7bd7fe8c5816f0d9481daa62c0700a730f814dddc70e5b3bc704c972d63bc9d619398509ed982ced64acfb66")
WHOLE(2, "b29f478c91422d14213bf2e1572f76e06730de23a1cfa6e30703746da1a537f1", "03e5e1f863dbd0551791c3b185da9d6f85e628acfa6bda5f824ca3d18c18f8edb5", "9ad55e36444ff03b21bbc9b32f53e99322cc5e395a73c2127a52260968e9b51f", "966a0b62fe28772c58b8e7ce31cc50a0", "026f211b92d0d3fe06e194b932cedfa4d785e7f1bc7032da58d6a090327fefda679754d80c2e106bd73aa0fd46f6d1a59b7636afa5110671a8")
WHOLE(2, "a220a32e5ec50c5373661660ae5c109c518f44d9dd762580f0567167f8635073", "03f75dda9b0e75871af1832e6c75968988695695f2ee4e599d9b4d7a75cea0664a", "510cc9263a3b4fd8b4c8fe15330f03d9f4cd0f5bdcf80233100e3e837adf7e5e", "8704ac587fc5030fc887b887a17961b438ca26527bdf5c3d75f8b63953f7568f23c85a7f98e9da31165a2cb301d62c", "030d1ebc1ca91b4ba65d69cdf3c7153244da9d090b6fa4000e610ca3b099aff967b68cbccb8342cd918eeb4a973ce71e992c7810839cc2f89c215d1e9650ea229df2bff929a51278de987e3b26cfce470f252d7abd421b38")
/* SEAL: the symmetric part alone: EK, ICB and MK, plaintext, ciphertext, tag. The counter's 32 bits wrap in the second and the third. */
SEAL("3ba3c9a3d7166f45103d28bb210adde33e1512ab55025b7c5b250391000000001c11a59863a914db22720253e621299090aff6f5298a4620436a8b945ac99725", "760f3c6b914807951587f540362f0805e2a9c459cbb6b521e3922ffdad62c9e8434539a67d329e9a", "d95c681eab9a50b7b7b28e2efa54d10fddd193b37fc16ecb038f0a7a9baffce93c324570d921b1e7", "5886185198e4d9c2")
SEAL("ed59b1bffb22e7c266ef1417ef67ac97380cf67142088568a4dab823ffffffff638f15c621999995fe88bb0937ab097fb6048d2d2e5b57e10508c06843984e90", "6f66a5d6f7a1afbd1338bc17edf3e8aad317cf8f5b81e3859cf6ddd68cab4033faa763a2ada47478", "d5518327bb83dbcb7f531423a0d9a35bbc98007891de4f169013c141eb2a245a9ded1ddb9be8b9b6", "cae956724f17426e")
SEAL("eceabe1a192c6d0f3e3a3d8e0ac76acd7093f89d65c7a7dc6838dfd2fffffffeca07f22914490db343c6deefacf1937e313c0b54b1c2f1b60ac8f8a462a878ae", "b243be16be8033098b02549ed8f752bd4b6d8078110c7837ef8def67999b2661a62e6c8f1ef2a5c5e5c93bf9dc83bb2fd4", "d58c6cd2f773fc4ea7cb47a00e2f926982bd41f26ef9c8d22b8ce6ce6def1fb1f87e3cfd431bb28939901087360bec029f", "1eebc161e36c2b26")
SEAL("d2db6eb467033c6098b74e70b017e219181b536fbc8d88c20ba3f4f17fffffff33c646d1ab6f4115882e19e40a2052a9548f8e85f892c00899a608ee80d3b068", "8f522ade3adce8c8812fa8a185c14e83", "5ca55e1f5eda093aaf40c08c491c50c1", "e66936dd401e9a4a")
