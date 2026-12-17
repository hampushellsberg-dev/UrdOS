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

/* Made by tests/store_tag_reference.py: keys and pages of its own choosing, answers of the second implementation. */
/* The keys (SP 800-108r1 clause 4.1, CMAC as the PRF): the key the chip holds, which key (1 the tag's, 2 the cipher's), the key. */
#define STORE_KEY_VECTORS(X) \
    X("73696d4f532073746f72652074657374", 1u, "2a3b136bf10e47f3ce110bd7a63a6d1e") \
    X("73696d4f532073746f72652074657374", 2u, "55673524fe60ce8432a5e405e7ef9b6c") \
    X("b284599083dca4084bbf1defccabd24e", 1u, "307ba20cdf561c6d17ffa8f8e0e96647") \
    X("edc8d65ba733c81a5bf2fd96be8f92d8", 2u, "6b83fa1573bd6ce8a61bcb28815211dd") \
    X("55f09840feecb12073624bfe6d569dd13ebe3712753e2e7e", 1u, "40b64eddaf7dfea5698751eeda29f78a") \
    X("48fd00d51fd42b1ab6d67aa0d6311531b994eddbfc03ee04", 2u, "088e4e9d753ad035d40be8e438d69902") \
    X("997444211eed3b23d5fe6201122b2ae5f476aaf7b5c95fecf80e5e0af0adb77d", 1u, "87fb5872378629a43930f08f185679f3") \
    X("04ef2561e60562272455f3a9abe745d8534a475a1af7407509d5b96ea70816bc", 2u, "82d6779f23493df1ba7073d7166b6b41") \

/* The tag: its key, the format value, the physical page, the twelve octets of the header before the tag, the content, the tag. */
#define STORE_TAG_VECTORS(X) \
    X("03f61706c701367a1326d81404fed65d", 0x6ACBEDA4u, 0xA579u, "2d8cfd938ac182289b3904bf", "", "587175d6e0fd72c6") \
    X("0faf172eb601d99e5c16590a295d074b", 0xD0465B18u, 0xB4F9u, "bea5b6a31ed79a274268a749", "e5f4a0087b277cd1", "4297f202f812d4da") \
    X("83aa194d863b66af4027e396c567d6ba", 0x548AF210u, 0x435Au, "c3c4a90d31ee54a74321a076", "4a5e8db7711ae0bd6255e6ce90b097", "8da5f594b70129f9") \
    X("948635b2b82a9cc9cf09a06158e66d56", 0xB4FF49E6u, 0x9230u, "59bb898c2073a69a7bfa080d", "1ab9226567915ee26619bafd0defa2f2", "36108ef39613a00f") \
    X("c29594af4f9190ea992d271c4666a915", 0xB1974545u, 0x5F56u, "90492f4d95d17a87d8487444", "46453ad26ea6a5dd9c275796605ef358f0", "c4656fd0ac59df0a") \
    X("470ff1b31f28afd688583610c69761ca", 0xD5ED6DC4u, 0xB610u, "012a6583bede3b08a40db898", "0c31f37a078745f15108677f394ca5f49d58a53816f6e532f11d3815c7a48e0f4a88a2b8ff1d75d3a2f35dc00000beabba32670c93170c5d1c42dba60e27d44fe536580109321d435dc84890b579b1bb1176a64917a7da34d9e6e3b3f83dd426ea38714f71ee3b6d", "5cdad22fdffc4365") \
    X("81bbe94f1a434919d274972af7f21997", 0x7F9D54FEu, 0x5EA8u, "d71c281a5c9fccb130c24b2c", "9f44510e5fe12ce52f11dff4f2690eb58faec9458a9bde719d1f7445cf504cdbb0375df5c12adceace824231af4267798188db45c83882438e8858d5d8f99d63275e031690e97423a35558a5b0fb0b98b1a6da3a3d6f016f6a57411acda3b4e11579634cdc774591ab9dcf4b457747a387a03cad06a0ad870165ae6c2e00458f9c19e239d9943e5a6eb18cb69057c2311cf371afd45a71cde0522d26d7537d6806f5d8fe51e64101768ef799e67a3cf04bc1ee6701c333c5c6604c52ad5c5eba54d2c3fe3f6b8e07851a6a09216a1157aa510fe4bb6dc545e165517ad3aef967a4ef4143e79bece3", "e3e5417ea0378bdd") \

