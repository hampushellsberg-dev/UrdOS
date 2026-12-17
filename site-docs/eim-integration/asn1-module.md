---
title: "ASN.1 module"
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

# ASN.1 module

The module is the file `asn1/urdos-sgp32-extensions.asn` of the repository, module `UrdosSgp32ExtensionsV1`. It has no
object identifier. It is versioned by its name and by moduleVersion in the capability element ([Discovery](discovery.md)),
and the tests compile it with asn1tools together with SGP.32 v1.3's module and the SGP.22 modules, and hold the card's
encoder and decoder against it.

It defines, as alternatives that SGP.32 v1.3's EXTENSIBILITY IMPLIED module allows (pages 15 and 203):

- the eCO alternatives that read and set the IPAe's settings, for ecoList (page 33): `F0` and `F1`;
- the PSMO alternatives that start the Fallback Mechanism and the Profile Rollback, for psmoList (page 204): `F2` and `F3`;
- the result alternatives of the EuiccPackageResult, signed by the eUICC: `F0`, `F1`, `D2` and `D3`;
- the UrdOS element of EUICCInfo2 that lists the extensions a card supports with their version: `F4`;
- the terminal's PollNowRequest and its answer: `FF60`.

Every alternative takes a PRIVATE-class tag. The module imports only what the extended types name: from SGP32Definitions
(SGP.32 v1.3) Psmo, Eco, EuiccResultData, EuiccPackageErrorSigned and EuiccPackageErrorUnsigned, and from RSPDefinitions
(SGP.22 v2.7) TransactionId and Octet16. An eIM's maker compiles the module with the ASN.1 tool of the eIM and adds its
alternatives to the eIM's package list.

```
UrdosSgp32ExtensionsV1
DEFINITIONS
AUTOMATIC TAGS
EXTENSIBILITY IMPLIED ::=
BEGIN

-- Imported only what the extended types name: SGP.32 v1.3's Psmo, Eco and EuiccResultData whole (as the first
-- alternative of the extended CHOICEs), its two error results as they are, and SGP.22 v2.7's TransactionId and Octet16
-- (which SGP32Definitions takes from RSPDefinitions itself).
IMPORTS Psmo, Eco, EuiccResultData, EuiccPackageErrorSigned, EuiccPackageErrorUnsigned
	FROM SGP32Definitions {joint-iso-itu-t(2) international-organizations(23) gsma(146) rsp(1) asn1modules(1) sgp32v1(31)}
TransactionId, Octet16
	FROM RSPDefinitions {joint-iso-itu-t(2) international-organizations(23) gsma(146) rsp(1) asn1modules(1) sgp22v2(2)};

-- ---- the IPAe's settings ----
-- Each range is the card's (urdos/ipae_settings.h); a value outside it is answered outOfRange with the setting named.
-- The seconds are TIMER MANAGEMENT's "1 second to 24 hours" (TS 102 223 v18.3 clause 6.4.21); SGP.32 names no interval.
UrdosIpaeSettings ::= SEQUENCE {
	firstSeconds [0] INTEGER (1..86400) OPTIONAL, -- the first attempt of a CAT session; default 30
	pollSeconds [1] INTEGER (1..86400) OPTIONAL, -- the poll interval; default 3600
	retrySeconds [2] INTEGER (1..86400) OPTIONAL, -- after a failed attempt, doubled each time; not above pollSeconds; default 60
	waitSeconds [3] INTEGER (1..86400) OPTIONAL, -- the watchdog of a wait for data; default 30
	lostPollSeconds [4] INTEGER (1..86400) OPTIONAL, -- the poll while the network is lost; not above pollSeconds; default 60
	rollbackAfter [5] INTEGER (0..255) OPTIONAL, -- attempts that did not reach the eIM before ProfileRollback; 0 never; default 5
	lossAttempts [6] INTEGER (0..255) OPTIONAL, -- failed attempts while lost before rollback or fallback; 0 never; default 5
	flags [7] UrdosIpaeFlags OPTIONAL -- default all three
}
UrdosIpaeFlags ::= BIT STRING {
	lossRollback(0), -- after lossAttempts: the Profile Rollback when one is granted (clause 5.9.16)
	lossFallback(1), -- else the Fallback Mechanism when a Fallback Profile is there (clause 5.9.20)
	mccPoll(2) -- a mobile country code other than the last one seen starts a poll
}

-- ---- the alternatives of Psmo and Eco ----
UrdosPsmo ::= CHOICE {
	psmo Psmo, -- every alternative of SGP.32 v1.3's Psmo, as it is
	ipaeExecuteFallback [PRIVATE 18] SEQUENCE {}, -- Tag 'F2': the Fallback Mechanism now (clause 5.9.20's conditions)
	ipaeProfileRollback [PRIVATE 19] SEQUENCE {} -- Tag 'F3': the Profile Rollback now (clause 5.9.16's conditions)
}
UrdosEco ::= CHOICE {
	eco Eco, -- every alternative of SGP.32 v1.3's Eco, as it is
	ipaeReadSettings [PRIVATE 16] SEQUENCE {}, -- Tag 'F0'
	ipaeSetSettings [PRIVATE 17] UrdosIpaeSettings -- Tag 'F1': the members sent, at least one
}

-- ---- their results ----
UrdosEuiccResultData ::= CHOICE {
	result EuiccResultData, -- every alternative of SGP.32 v1.3's EuiccResultData, as it is
	ipaeReadSettingsResult [PRIVATE 16] UrdosIpaeSettings, -- Tag 'F0': every member present
	ipaeSetSettingsResult [PRIVATE 17] SEQUENCE { -- Tag 'F1'
		setSettingsResult [0] INTEGER {
			ok(0),
			outOfRange(1), -- the setting named is outside its own range
			notConsistent(2), -- in range, and against another setting (retrySeconds or lostPollSeconds above pollSeconds)
			nothingToSet(3), -- no member was sent
			undefinedError(127)
		},
		refusedSetting [1] INTEGER (0..7) OPTIONAL -- the tag number of the member refused
	},
	ipaeExecuteFallbackResult [PRIVATE 18] INTEGER { -- Tag 'D2': ExecuteFallbackMechanismResponse's codes
		ok(0),
		profileNotInDisabledState(2),
		catBusy(5),
		fallbackNotAvailable(6),
		commandError(7),
		ecallActive(104),
		undefinedError(127)
	},
	ipaeProfileRollbackResult [PRIVATE 19] INTEGER { -- Tag 'D3': ProfileRollbackResponse's cmdResult codes
		ok(0),
		rollbackNotAllowed(1),
		catBusy(5),
		commandError(7),
		undefinedError(127)
	}
}

-- ---- SGP.32 v1.3's request and result with the extended CHOICEs (clauses 2.11.1.1 and 2.11.2.1) ----
UrdosEuiccPackageRequest ::= [81] SEQUENCE { -- Tag 'BF51', as EuiccPackageRequest
	euiccPackageSigned UrdosEuiccPackageSigned,
	eimSignature [APPLICATION 55] OCTET STRING -- Tag '5F37'
}
UrdosEuiccPackageSigned ::= SEQUENCE {
	eimId [0] UTF8String (SIZE(1..128)),
	eidValue [APPLICATION 26] Octet16, -- Tag '5A'
	counterValue [1] INTEGER,
	eimTransactionId [2] TransactionId OPTIONAL,
	euiccPackage UrdosEuiccPackage
}
UrdosEuiccPackage ::= CHOICE {
	psmoList SEQUENCE OF UrdosPsmo,
	ecoList SEQUENCE OF UrdosEco
}
UrdosEuiccPackageResult ::= [81] CHOICE { -- Tag 'BF51', as EuiccPackageResult
	euiccPackageResultSigned UrdosEuiccPackageResultSigned,
	euiccPackageErrorSigned EuiccPackageErrorSigned,
	euiccPackageErrorUnsigned EuiccPackageErrorUnsigned
}
UrdosEuiccPackageResultSigned ::= SEQUENCE {
	euiccPackageResultDataSigned UrdosEuiccPackageResultDataSigned,
	euiccSignEPR [APPLICATION 55] OCTET STRING -- Tag '5F37'
}
UrdosEuiccPackageResultDataSigned ::= SEQUENCE {
	eimId [0] UTF8String (SIZE(1..128)),
	counterValue [1] INTEGER,
	eimTransactionId [2] TransactionId OPTIONAL,
	seqNumber [3] INTEGER,
	euiccResult SEQUENCE OF UrdosEuiccResultData
}

-- ---- the capability: a member of EUICCInfo2 behind euiccMinimumSecurityLevel [21] ----
-- urdosExtensions UrdosExtensions OPTIONAL. Present in the answer to GetEUICCInfo2 and IpaEuiccDataRequest's 'BF22' on
-- every UrdOS eUICC with the IPAe; absent without it; not in euiccSigned1's euiccInfo2.
UrdosExtensions ::= [PRIVATE 20] SEQUENCE { -- Tag 'F4'
	moduleVersion [0] INTEGER, -- 1: UrdosSgp32ExtensionsV1
	operations [1] UrdosOperations, -- what the card runs
	pollNow [2] NULL OPTIONAL -- the terminal's PollNowRequest is there (a card with the IPAe)
}
UrdosOperations ::= BIT STRING {
	ipaeReadSettings(0),
	ipaeSetSettings(1),
	ipaeExecuteFallback(2),
	ipaeProfileRollback(3)
}

-- ---- the terminal's "poll now": STORE DATA to the ISD-R, unsigned, never in an eUICC Package ----
PollNowRequest ::= [PRIVATE 96] SEQUENCE {} -- Tag 'FF60'
PollNowResponse ::= [PRIVATE 96] SEQUENCE { -- Tag 'FF60'
	pollNowResult [0] INTEGER {
		ok(0), -- an attempt is owed: the IPAe's next proactive command follows ('91 XX')
		ipaeNotActive(1), -- no TERMINAL PROFILE yet, or the device declared an IPAd (SGP.32 v1.3 clause 3.8.4)
		ipaeClosed(2), -- the IPAe closed for this CAT session
		attemptUnderWay(3),
		noService(4), -- the network is lost: an attempt would only count as failed
		undefinedError(127)
	}
}

END
```

The ranges and defaults of UrdosIpaeSettings are those of `core/include/urdos/ipae_settings.h`
<!-- core/include/urdos/ipae_settings.h:71 URDOS_IPAE_SETTINGS_TABLE -->; a value outside its range is answered outOfRange with
the setting named ([Operations](operations.md)).

Back to [eIM integration](index.md).
