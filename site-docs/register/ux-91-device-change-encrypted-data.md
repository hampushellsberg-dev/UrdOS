---
title: "UX-91: The encrypted Device Change data: what its plaintext is, and the Delete Notification made last"
state: built
rows: [A97]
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


# UX-91: The encrypted Device Change data: what its plaintext is, and the Delete Notification made last

**Kind**: extension (readings where the clauses leave the card's behaviour open). **Decision**: none.
**Clauses**: SGP.22 v3.1 clauses 2.6.4.2, 2.6.4.4, 3.11.1 (step 3a), 5.5.1 (ControlRefTemplate), 5.7.26, 5.7.27.

## What it is

The card takes the encrypted Device Change data of SGP.22 v3.1 (encryptedDeviceChangeDataSupport). PrepareDeviceChange
makes a one-time key pair on the curve of CERT.DPauth.SIG, keeps otSK.EUICC.KAeac with the RSP Session and returns
otPK.EUICC.KAeac as eacEuiccOtpk ('5F49') in euiccSigned3, under euiccSignature3. VerifyDeviceChange, when
deviceChangeResponse is encryptedDeviceChangeData, verifies the Control Reference Template (keyType '88', keyLen '10',
else unsupportedCrtValues), derives S-ENC, S-MAC and the initial MAC chaining value from otPK.DP.KAeac and its own
otSK.EUICC.KAeac as clause 2.6.4.2 has it (SharedInfo the key type, the key length, the hostId with its length and the EID
with its length), and unprotects each '87' of sequenceOf87 in its order as a Command TLV of clause 2.6.4.4 (the counter
from 1, the MAC chained). Any failure there is invalidData. The plaintexts, put one behind the other, are the
DeviceChangeData, which the card then handles as it handles DeviceChangeData sent in clear, and returns in
verifyDeviceChangeOk.

Two points the clauses leave open are decided here:

1. **What the plaintext is.** Clause 3.11.1 step 3a has the SM-DP+ protect "the deviceChangeData TLVs"; clause 5.7.27 says
   sequenceOf87 "contains protected TLV of DeviceChangeData". Neither names the tag. The card takes three forms, which
   cannot be mistaken for one another since each begins with its own tag: the TLV of the alternative deviceChangeData [0]
   (`A0`), the TLV of the type DeviceChangeData (`30`), or the members alone, which begin with the iccid (`5A`). A
   plaintext of any other form, or whose members are not DeviceChangeData's, is invalidData.
2. **The Delete Notification for Device Change.** With deleteOldProfile, deleteNotificationForDcSupport and
   notificationAddress, the card "SHALL create the Delete Notification matching with notificationAddress as the last
   Notification" (clause 5.7.27). It makes the Delete Notifications of the profile's notificationConfigurationInfo first,
   and then one Delete Notification to notificationAddress, the last. An entry of the configuration with that same address
   is not made in its own place, so the address gets one Delete Notification. "Matching with notificationAddress" is read
   as the Delete Notification addressed to it, and it is made whether or not the profile's notificationConfigurationInfo
   names the address: the SM-DP+ that sends deleteNotificationForDcSupport asks for it by that flag. Without the flag the
   Delete Notifications are those of the configuration, in its order, as for any deletion.

## Why

The SM-DP+'s side and the card's have to agree on the plaintext, and the pages give no tag for it. Each of the three
forms is a fair reading of the words, and taking all three costs nothing, since a wrong plaintext is still refused: its
members are decoded as DeviceChangeData. For the Notification, the NOTE of clause 5.7.27 gives the reason for "last" ("it
is not defined how many Notifications an eUICC is capable to store"); one Notification to the address is what the SM-DP+
that asked for it needs, and two to one address would be sent twice.

## How it is built

`core/src/rsp_session.c`: `urdos_rsp_prepare_device_change` (the key pair by `urdos_rsp_one_time_key`, the session's
`ot_private` and `ot_public`), `urdos_rsp_verify_device_change`, `dc_decrypted` (the plaintext in the ISD-R's work buffer,
its members moved into the request buffer, decoded there), `urdos_rsp_dc_unprotect` (the template, the key agreement by
`urdos_rsp_ecka`, the BSP of `core/src/bsp.c`), `dc_members` (the three forms). `core/src/es10_v3.c`:
`urdos_es10_v3_signed_decode` (EncryptedDeviceChangeData: a member that is not the type is `6A 80`, a segment of another
tag than `87` among them), `urdos_es10_v3_device_change_data_decode`. `core/src/es10_rsp.c`:
`urdos_es10_v3_prepare_dc_ok_begin` (eacEuiccOtpk). `core/src/notify.c`: `urdos_notify_generate_last`. In every build that
has the ISD-R; no switch. otSK.EUICC.KAeac is RAM only and goes with the session (`urdos_rsp_end`); a
profileNotInDisabledState keeps the session, and the key with it, for the retry clause 5.7.27 allows.

## How it is configured

Not configurable.

## How it is operated

By an LPAd of SGP.22 v3.1 in a Device Change: ES10b.PrepareDeviceChange, ES9+.ConfirmDeviceChange, then
ES10b.VerifyDeviceChange with the SM-DP+'s smdpSigned5 and smdpSignature5. The SM-DP+ chooses whether to encrypt.

## What it changes on the card, and what it never touches

What VerifyDeviceChange changes with clear data: with deleteOldProfile the disabled profile is deleted and its Delete
Notifications are made. The key pair is never stored in the flash. A failure of the encrypted data changes nothing.

## Limits

The plaintext of sequenceOf87 is at most 1012 octets, the room the ISD-R's work buffer leaves behind one segment of 1020;
the request is at most 1536 octets. SM4 (keyType '89') is unsupportedCrtValues: the card has no SM2 curve. The card does
not set deviceChangeSupport or encryptedDeviceChangeDataSupport, bits of SGP.22 v3.1's EuiccRspCapability, while it
declares SGP.22 v2.7.

## Tests

`tests/test_rsp_v3.c` `test_dc_encrypted`: 28 requests of `tools/vectors/dc_encrypted.py` (each segment made by pySim's
server side, `pySim/esim/bsp.py`, and by the text model of `tools/vectors/bsp.py`, each request read and written again by
asn1tools with pySim's module of v3.1), each through the codec and `urdos_rsp_dc_unprotect`: the three forms, two segments,
brainpoolP256r1, a hostId of 16 octets, a plaintext of 1007 octets, keyType SM4 and keyLen 32 (unsupportedCrtValues), a
MAC changed, segments swapped or missing, segments of tag `86` and `88` (`6A 80`, and invalidData by the function's own
check), no segment, otPK.DP.KAeac not a point or on the other curve, keys of another EID, a padding without its `80`, a
segment over 1020 octets, a plaintext over the room, a hostId of 17 octets or of none (`6A 80`). Ten of them through PrepareDeviceChange and VerifyDeviceChange in a
session (eacEuiccOtpk the session's own point, the answer, the profile deleted or kept, the Delete Notifications in their
order with the one to notificationAddress last and once, also on a profile without notificationConfigurationInfo; without
deleteNotificationForDcSupport, the configuration's order; no plaintext left in the ISD-R's work buffer); euiccSigned3's octets with eacEuiccOtpk; noSession. The meson
test `dc vectors` makes the vectors again and compares them with the file.
