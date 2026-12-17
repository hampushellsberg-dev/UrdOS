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

/* Written by tools/cat_tables.py inc from tools/data/cat_*.tsv; do not edit. */
#define CAT_COMMAND_ROWS(X) \
    X(0x00u, 0x00u, "", "-", "-") \
    X(0x01u, 0x01u, "REFRESH", "X", "-") \
    X(0x02u, 0x02u, "MORE TIME", "X", "-") \
    X(0x03u, 0x03u, "POLL INTERVAL", "X", "-") \
    X(0x04u, 0x04u, "POLLING OFF", "X", "-") \
    X(0x05u, 0x05u, "SET UP EVENT LIST", "X", "-") \
    X(0x10u, 0x10u, "SET UP CALL", "X", "X") \
    X(0x11u, 0x11u, "Reserved for GSM/3G (SEND SS)", "X", "X") \
    X(0x12u, 0x12u, "Reserved for GSM/3G (SEND USSD)", "X", "X") \
    X(0x13u, 0x13u, "SEND SHORT MESSAGE", "X", "X") \
    X(0x14u, 0x14u, "SEND DTMF", "X", "-") \
    X(0x15u, 0x15u, "LAUNCH BROWSER", "X", "X") \
    X(0x16u, 0x16u, "Reserved for 3GPP (GEOGRAPHICAL LOCATION REQUEST)", "X", "-") \
    X(0x20u, 0x20u, "PLAY TONE", "X", "X") \
    X(0x21u, 0x21u, "DISPLAY TEXT", "X", "X") \
    X(0x22u, 0x22u, "GET INKEY", "X", "X") \
    X(0x23u, 0x23u, "GET INPUT", "X", "X") \
    X(0x24u, 0x24u, "SELECT ITEM", "X", "X") \
    X(0x25u, 0x25u, "SET UP MENU", "X", "X") \
    X(0x26u, 0x26u, "PROVIDE LOCAL INFORMATION", "X", "-") \
    X(0x27u, 0x27u, "TIMER MANAGEMENT", "X", "-") \
    X(0x28u, 0x28u, "SET UP IDLE MODE TEXT", "X", "X") \
    X(0x30u, 0x30u, "PERFORM CARD APDU", "X", "X") \
    X(0x31u, 0x31u, "POWER ON CARD", "X", "X") \
    X(0x32u, 0x32u, "POWER OFF CARD", "X", "X") \
    X(0x33u, 0x33u, "GET READER STATUS", "X", "X") \
    X(0x34u, 0x34u, "RUN AT COMMAND", "X", "-") \
    X(0x35u, 0x35u, "LANGUAGE NOTIFICATION", "X", "-") \
    X(0x40u, 0x40u, "OPEN CHANNEL", "X", "X") \
    X(0x41u, 0x41u, "CLOSE CHANNEL", "X", "X") \
    X(0x42u, 0x42u, "RECEIVE DATA", "X", "X") \
    X(0x43u, 0x43u, "SEND DATA", "X", "X") \
    X(0x44u, 0x44u, "GET CHANNEL STATUS", "X", "X") \
    X(0x45u, 0x45u, "SERVICE SEARCH", "X", "X") \
    X(0x46u, 0x46u, "GET SERVICE INFORMATION", "X", "X") \
    X(0x47u, 0x47u, "DECLARE SERVICE", "X", "-") \
    X(0x50u, 0x50u, "SET FRAMES", "X", "-") \
    X(0x51u, 0x51u, "GET FRAMES STATUS", "X", "-") \
    X(0x60u, 0x60u, "(RETRIEVE MULTIMEDIA MESSAGE)", "X", "X") \
    X(0x61u, 0x61u, "(SUBMIT MULTIMEDIA MESSAGE)", "X", "X") \
    X(0x62u, 0x62u, "DISPLAY MULTIMEDIA MESSAGE", "X", "X") \
    X(0x70u, 0x70u, "ACTIVATE", "X", "-") \
    X(0x71u, 0x71u, "CONTACTLESS STATE CHANGED", "X", "-") \
    X(0x72u, 0x72u, "COMMAND CONTAINER", "X", "-") \
    X(0x73u, 0x73u, "ENCAPSULATED SESSION CONTROL", "X", "-") \
    X(0x74u, 0x74u, "Void", "", "") \
    X(0x75u, 0x75u, "Reserved for 3GPP (for future usage)", "not available", "not available") \
    X(0x76u, 0x76u, "Reserved for 3GPP (for future usage)", "not available", "not available") \
    X(0x77u, 0x77u, "Reserved for 3GPP (for future usage)", "not available", "not available") \
    X(0x78u, 0x78u, "Reserved for 3GPP (for future usage)", "not available", "not available") \
    X(0x79u, 0x79u, "LSI COMMAND", "X", "-") \
    X(0x81u, 0x81u, "End of the proactive UICC session", "not applicable", "X") \
    X(0xF0u, 0xFEu, "Reserved for proprietary use", "X", "X") \

#define CAT_RESULT_ROWS(X) \
    X(0x00u, "Command performed successfully") \
    X(0x01u, "Command performed with partial comprehension") \
    X(0x02u, "Command performed, with missing information") \
    X(0x03u, "REFRESH performed with additional EFs read") \
    X(0x04u, "Command performed successfully, but requested icon could not be displayed") \
    X(0x05u, "Command performed, but modified by call control by NAA") \
    X(0x06u, "Command performed successfully, limited service") \
    X(0x07u, "Command performed with modification") \
    X(0x08u, "REFRESH performed but indicated NAA was not active") \
    X(0x09u, "Command performed successfully, tone not played") \
    X(0x10u, "Proactive UICC session terminated by the user") \
    X(0x11u, "Backward move in the proactive UICC session requested by the user") \
    X(0x12u, "No response from user") \
    X(0x13u, "Help information required by the user") \
    X(0x14u, "Reserved for GSM/3G") \
    X(0x15u, "Reserved for 3GPP (for future usage)") \
    X(0x16u, "Reserved for 3GPP (for future usage)") \
    X(0x20u, "Terminal currently unable to process command") \
    X(0x21u, "Network currently unable to process command") \
    X(0x22u, "User did not accept the proactive command") \
    X(0x23u, "User cleared down call before connection or network release") \
    X(0x24u, "Action in contradiction with the current timer state") \
    X(0x25u, "Interaction with call control by NAA, temporary problem") \
    X(0x26u, "Launch browser generic error") \
    X(0x27u, "MMS temporary problem") \
    X(0x28u, "Reserved for 3GPP (Bearer Independent Protocol temporary error, channel cannot be established temporarily until a T timer value indicated as part of the Additional information, see clause 8.12.11)") \
    X(0x29u, "Reserved for 3GPP (for future usage)") \
    X(0x30u, "Command beyond terminal's capabilities") \
    X(0x31u, "Command type not understood by terminal") \
    X(0x32u, "Command data not understood by terminal") \
    X(0x33u, "Command number not known by terminal") \
    X(0x34u, "Reserved for GSM/3G") \
    X(0x35u, "Reserved for GSM/3G") \
    X(0x36u, "Error, required values are missing") \
    X(0x37u, "Reserved for GSM/3G") \
    X(0x38u, "MultipleCard commands error") \
    X(0x39u, "Interaction with call control by NAA, permanent problem") \
    X(0x3Au, "Bearer Independent Protocol permanent error") \
    X(0x3Bu, "Access Technology unable to process command") \
    X(0x3Cu, "Frames error") \
    X(0x3Du, "MMS Error") \
    X(0x3Eu, "Reserved for 3GPP (for future usage)") \
    X(0x3Fu, "Reserved for 3GPP (for future usage)") \

#define CAT_EVENT_ROWS(X) \
    X(0x00u, "MT call") \
    X(0x01u, "Call connected") \
    X(0x02u, "Call disconnected") \
    X(0x03u, "Location status") \
    X(0x04u, "User activity") \
    X(0x05u, "Idle screen available") \
    X(0x06u, "Card reader status") \
    X(0x07u, "Language selection") \
    X(0x08u, "Browser termination") \
    X(0x09u, "Data available") \
    X(0x0Au, "Channel status") \
    X(0x0Bu, "Access Technology Change (single access technology)") \
    X(0x0Cu, "Display parameters changed") \
    X(0x0Du, "Local connection") \
    X(0x0Eu, "Network Search Mode Change") \
    X(0x0Fu, "Browsing status") \
    X(0x10u, "Frames Information Change") \
    X(0x11u, "Reserved for 3GPP (I-WLAN Access Status)") \
    X(0x12u, "Reserved for 3GPP (Network Rejection)") \
    X(0x13u, "HCI connectivity event") \
    X(0x14u, "Access Technology Change (multiple access technologies)") \
    X(0x15u, "Reserved for 3GPP (CSG cell selection)") \
    X(0x16u, "Contactless state request") \
    X(0x17u, "Reserved for 3GPP (IMS Registration)") \
    X(0x18u, "Reserved for 3GPP (IMS Incoming data)") \
    X(0x19u, "Profile Container") \
    X(0x1Au, "Void") \
    X(0x1Bu, "Secured Profile Container") \
    X(0x1Cu, "Poll Interval Negotiation") \
    X(0x1Du, "Reserved for 3GPP (Data Connection Status Change)") \
    X(0x1Eu, "Reserved for 3GPP (CAG cell selection)") \
    X(0x1Fu, "Reserved for 3GPP (Slices Status Change)") \
    X(0x20u, "Reserved for 3GPP (for future usage)") \
    X(0x21u, "Reserved for 3GPP (for future usage)") \
    X(0x22u, "Reserved for 3GPP (for future usage)") \

#define CAT_DEVICE_ROWS(X) \
    X(0x01u, 0x01u, "Keypad") \
    X(0x02u, 0x02u, "Display") \
    X(0x03u, 0x03u, "Earpiece") \
    X(0x10u, 0x17u, "Additional Card Reader x (0 to 7). Value assigned by terminal") \
    X(0x21u, 0x27u, "Channel with Channel identifier x (1 to 7). Value assigned by terminal in the Channel status Comprehension TLV of the TERMINAL RESPONSE following an OPEN CHANNEL command") \
    X(0x31u, 0x3Fu, "eCAT client identifier (1 to F)") \
    X(0x81u, 0x81u, "UICC") \
    X(0x82u, 0x82u, "terminal") \
    X(0x83u, 0x83u, "network") \

#define CAT_TAG_ROWS(X) \
    X(0x01u, 0x01u, 0, "Command details tag", "No") \
    X(0x02u, 0x02u, 0, "Device identity tag", "No") \
    X(0x03u, 0x03u, 0, "Result tag", "No") \
    X(0x04u, 0x04u, 0, "Duration tag", "No") \
    X(0x05u, 0x05u, 0, "Alpha identifier tag", "No") \
    X(0x06u, 0x06u, 0, "Address tag", "Yes") \
    X(0x07u, 0x07u, 0, "Capability configuration parameters tag", "Yes") \
    X(0x08u, 0x08u, 0, "Subaddress tag", "Yes") \
    X(0x09u, 0x09u, 0, "Reserved for 3GPP (SS string tag) | Reserved for 3GPP (BSSID tag) | Reserved for 3GPP (PLMN ID tag) | Reserved for 3GPP (E-UTRAN/Satellite E-UTRAN Timing Advance tag)", "Yes") \
    X(0x0Au, 0x0Au, 0, "Reserved for 3GPP/3GPP2 (USSD string tag) | Reserved for 3GPP (HESSID tag)", "Yes") \
    X(0x0Bu, 0x0Bu, 0, "Reserved for 3GPP (SMS TPDU tag) | Reserved for 3GPP (PDP/PDN/PDU type tag)", "Yes") \
    X(0x0Cu, 0x0Cu, 0, "Reserved for 3GPP (Cell Broadcast page tag) | Reserved for 3GPP (PDU session establishment parameters tag)", "Yes") \
    X(0x0Du, 0x0Du, 0, "Text string tag", "NR") \
    X(0x0Eu, 0x0Eu, 0, "Tone tag | eCAT client profile tag", "Yes") \
    X(0x0Fu, 0x0Fu, 0, "Item tag | eCAT client identity tag", "Yes") \
    X(0x10u, 0x10u, 0, "Item identifier tag | Encapsulated envelope type tag", "Yes") \
    X(0x11u, 0x11u, 0, "Response length tag | Call control result tag", "Yes") \
    X(0x12u, 0x12u, 0, "File List tag | CAT service list tag | LSI numbers tag", "Yes") \
    X(0x13u, 0x13u, 0, "Location Information tag", "Yes") \
    X(0x14u, 0x14u, 0, "IMEI tag", "Yes") \
    X(0x15u, 0x15u, 0, "Help request tag", "Yes") \
    X(0x16u, 0x16u, 0, "Network Measurement Results tag", "Yes") \
    X(0x17u, 0x17u, 0, "Default Text tag", "Yes") \
    X(0x18u, 0x18u, 1, "Items Next Action Indicator tag", "Yes") \
    X(0x19u, 0x19u, 0, "Event list tag", "Yes") \
    X(0x1Au, 0x1Au, 0, "Reserved for 3GPP (Cause tag)", "Yes") \
    X(0x1Bu, 0x1Bu, 0, "Location status tag", "Yes") \
    X(0x1Cu, 0x1Cu, 0, "Transaction identifier tag", "Yes") \
    X(0x1Du, 0x1Du, 0, "Reserved for 3GPP (BCCH channel list tag) | Reserved for 3GPP (Data connection status tag)", "Yes") \
    X(0x1Eu, 0x1Eu, 0, "Icon identifier tag", "No") \
    X(0x1Fu, 0x1Fu, 0, "Item Icon identifier list tag", "Yes") \
    X(0x20u, 0x20u, 0, "Card reader status tag", "Yes") \
    X(0x21u, 0x21u, 0, "Card ATR tag | eCAT sequence number tag", "Yes") \
    X(0x22u, 0x22u, 0, "C-APDU tag | Encrypted TLV list tag", "Yes") \
    X(0x23u, 0x23u, 0, "R-APDU tag | SA template tag", "Yes") \
    X(0x24u, 0x24u, 0, "Timer identifier tag", "Yes") \
    X(0x25u, 0x25u, 0, "Timer value tag", "Yes") \
    X(0x26u, 0x26u, 0, "Date-Time and Time zone tag", "Yes") \
    X(0x27u, 0x27u, 0, "Call control requested action tag", "Yes") \
    X(0x28u, 0x28u, 0, "AT Command tag", "Yes") \
    X(0x29u, 0x29u, 0, "AT Response tag", "Yes") \
    X(0x2Au, 0x2Au, 0, "Reserved for 3GPP (BC Repeat Indicator tag) | Reserved for 3GPP (Data connection type tag)", "Yes") \
    X(0x2Bu, 0x2Bu, 0, "Immediate response tag", "Yes") \
    X(0x2Cu, 0x2Cu, 0, "DTMF string tag", "Yes") \
    X(0x2Du, 0x2Du, 0, "Language tag", "Yes") \
    X(0x2Eu, 0x2Eu, 0, "Reserved for 3GPP (Timing Advance tag) | Reserved for 3GPP ((E/5G)SM cause tag)", "Yes") \
    X(0x2Fu, 0x2Fu, 0, "AID tag", "Yes") \
    X(0x30u, 0x30u, 0, "Browser Identity tag", "Yes") \
    X(0x31u, 0x31u, 0, "URL tag | Reserved for 3GPP (IMS URI tag) | Reserved for 3GPP (NG-RAN/Satellite NG-RAN Primary Timing Advance Information tag) | Reserved for 3GPP (Rejected slices information tag)", "Yes") \
    X(0x32u, 0x32u, 0, "Bearer tag", "Yes") \
    X(0x33u, 0x33u, 0, "Provisioning Reference File tag", "Yes") \
    X(0x34u, 0x34u, 0, "Browser Termination Cause tag | Supported Radio Access Technologies tag", "Yes") \
    X(0x35u, 0x35u, 0, "Bearer description tag", "Yes") \
    X(0x36u, 0x36u, 0, "Channel data tag", "Yes") \
    X(0x37u, 0x37u, 0, "Channel data length tag", "Yes") \
    X(0x38u, 0x38u, 0, "Channel status tag", "Yes") \
    X(0x39u, 0x39u, 0, "Buffer size tag", "Yes") \
    X(0x3Au, 0x3Au, 0, "Card reader identifier tag | REFRESH Enforcement Policy tag", "Yes") \
    X(0x3Bu, 0x3Bu, 0, "File Update Information tag | Application specific refresh data tag", "Yes") \
    X(0x3Cu, 0x3Cu, 0, "UICC/terminal interface transport level tag", "Yes") \
    X(0x3Du, 0x3Du, 0, "Not used", "") \
    X(0x3Eu, 0x3Eu, 0, "Other address (data destination address) tag", "Yes") \
    X(0x3Fu, 0x3Fu, 0, "Access Technology tag", "Yes") \
    X(0x40u, 0x40u, 0, "Display parameters tag | DNS server address tag", "Yes") \
    X(0x41u, 0x41u, 0, "Service Record tag", "Yes") \
    X(0x42u, 0x42u, 0, "Device Filter tag", "Yes") \
    X(0x43u, 0x43u, 0, "Service Search tag", "Yes") \
    X(0x44u, 0x44u, 0, "Attribute information tag", "Yes") \
    X(0x45u, 0x45u, 0, "Service Availability tag", "Yes") \
    X(0x46u, 0x46u, 0, "Reserved for 3GPP2 (3GPP2 tag 1)", "") \
    X(0x47u, 0x47u, 0, "Network Access Name tag", "Yes") \
    X(0x48u, 0x48u, 0, "Reserved for 3GPP2 (3GPP2 tag 2)", "") \
    X(0x49u, 0x49u, 0, "Remote Entity Address tag", "Yes") \
    X(0x4Au, 0x4Au, 0, "Reserved for 3GPP (I-WLAN Identifier tag) | Reserved for 3GPP (SSID tag)", "Yes") \
    X(0x4Bu, 0x4Bu, 0, "Reserved for 3GPP ((I-)WLAN Access Status tag) | Reserved for 3GPP (More Data tag)", "Yes") \
    X(0x4Cu, 0x4Fu, 0, "RFU (only to be assigned if context specific re-use of other values is not possible)", "") \
    X(0x50u, 0x50u, 0, "Text attribute tag", "No") \
    X(0x51u, 0x51u, 0, "Item text attribute list tag", "Yes") \
    X(0x52u, 0x52u, 0, "Reserved for 3GPP (PDP context Activation parameters tag) | Reserved for 3GPP (Surrounding macrocells tag)", "Yes") \
    X(0x53u, 0x53u, 0, "Contactless state request tag", "Yes") \
    X(0x54u, 0x54u, 0, "Contactless functionality state tag", "Yes") \
    X(0x55u, 0x55u, 0, "Reserved for 3GPP (CSG cell selection status tag) | Reserved for 3GPP (IMS call disconnection cause tag) | Reserved for 3GPP (CAG cell selection status tag) | Reserved for 3GPP (Slice status tag)", "Yes") \
    X(0x56u, 0x56u, 0, "Reserved for 3GPP (CSG ID tag) | Reserved for 3GPP (Slice information tag) | Reserved for 3GPP (CAG information list tag) | Reserved for 3GPP (E-UTRAN Tracking Area Identification (TAI) list Identifier tag)", "Yes") \
    X(0x57u, 0x57u, 0, "Reserved for 3GPP (HNB name tag) | Reserved for 3GPP (Extended rejection cause code tag) | Reserved for 3GPP (CAG Human-readable network name list tag) | Reserved for 3GPP (NG-RAN Tracking Area Identification (TAI) list Identifier tag) | Reserved for 3GPP (Rejected slices information with S-NSSAI mapping tag)", "Yes") \
    X(0x58u, 0x5Fu, 0, "RFU (only to be assigned if context specific re-use of other values is not possible)", "") \
    X(0x60u, 0x60u, 0, "MAC tag", "No") \
    X(0x61u, 0x61u, 0, "Reserved for 3GPP2 (3GPP2 Tag 3)", "") \
    X(0x62u, 0x62u, 0, "IMEISV tag", "Yes") \
    X(0x63u, 0x63u, 0, "Battery state tag", "Yes") \
    X(0x64u, 0x64u, 0, "Browsing status tag", "Yes") \
    X(0x65u, 0x65u, 0, "Network Search Mode tag", "Yes") \
    X(0x66u, 0x66u, 0, "Frame Layout tag", "Yes") \
    X(0x67u, 0x67u, 0, "Frames Information tag | Profile ID tag", "Yes") \
    X(0x68u, 0x68u, 0, "Frame identifier tag", "No") \
    X(0x69u, 0x69u, 0, "Reserved for 3GPP (UTRAN/E-UTRAN/NG-RAN/Satellite NG-RAN Measurement Qualifier tag) | Reserved for 3GPP (IP address list tag)", "Yes") \
    X(0x6Au, 0x6Au, 0, "Multimedia Message Reference tag", "Yes") \
    X(0x6Bu, 0x6Bu, 0, "Multimedia Message Identifier tag", "Yes") \
    X(0x6Cu, 0x6Cu, 0, "Multimedia Message Transfer Status tag", "Yes") \
    X(0x6Du, 0x6Du, 0, "Reserved for 3GPP2 (3GPP2 tag 4)", "") \
    X(0x6Eu, 0x6Eu, 0, "Multimedia Message Content Identifier tag", "Yes") \
    X(0x6Fu, 0x6Fu, 0, "Multimedia Message Notification tag", "Yes") \
    X(0x70u, 0x70u, 0, "Last Envelope tag", "NR") \
    X(0x71u, 0x71u, 0, "Registry application data tag | Reserved for 3GPP (5G ProSe Report Data tag)", "Yes") \
    X(0x72u, 0x72u, 0, "Reserved for 3GPP (PLMNwAcT List tag) | Reserved for 3GPP (Extended information tag)", "Yes") \
    X(0x73u, 0x73u, 0, "Reserved for 3GPP (Routing Area Information tag) | Reserved for 3GPP (URI truncated tag) | Reserved for 3GPP (SoR-CMCI tag)", "Yes") \
    X(0x74u, 0x74u, 0, "Reserved for 3GPP (Update/Attach Type tag) | Reserved for 3GPP (ProSe Report Data tag)", "Yes") \
    X(0x75u, 0x75u, 0, "Reserved for 3GPP (Rejection Cause Code tag)", "Yes") \
    X(0x76u, 0x76u, 0, "Reserved for 3GPP (Geographical Location Parameters tag) | Reserved for 3GPP (IARI tag)", "Yes") \
    X(0x77u, 0x77u, 0, "Reserved for 3GPP (GAD shapes tag) | Reserved for 3GPP (IMPU list tag) | Reserved for 3GPP (Allowed Slices Information with S-NSSAI mapping tag)", "Yes") \
    X(0x78u, 0x78u, 0, "Reserved for 3GPP (NMEA sentence tag) | Reserved for 3GPP (IMS Status-Code tag) | Reserved for 3GPP (Allowed Slices information tag)", "Yes") \
    X(0x79u, 0x79u, 0, "Reserved for 3GPP (PLMN List tag) | Reserved for 3GPP (E-UTRAN/Satellite E-UTRAN Inter-frequency Network Measurement Results tag) | Reserved for 3GPP (Partial NSSAI tag)", "Yes") \
    X(0x7Au, 0x7Au, 0, "Broadcast Network Information tag | Extended registry application data tag", "Yes") \
    X(0x7Bu, 0x7Bu, 0, "ACTIVATE descriptor tag", "Yes") \
    X(0x7Cu, 0x7Cu, 0, "Reserved for 3GPP (EPS PDN connection activation parameters tag) | Reserved for 3GPP (DNN list tag)", "Yes") \
    X(0x7Du, 0x7Du, 0, "Reserved for 3GPP (Tracking Area Identification tag)", "Yes") \
    X(0x7Eu, 0x7Eu, 0, "Reserved for 3GPP (CSG ID list tag) | Reserved for 3GPP (Media type tag)", "Yes") \

#define CAT_COMBINATION_ROWS(X) \
    X("ENVELOPE(CALL CONTROL)", "Terminal", "UICC") \
    X("COMMAND RESULT", "Terminal", "UICC") \
    X("DISPLAY TEXT", "UICC", "Display") \
    X("EVENT DOWNLOAD - MT call", "Network", "UICC") \
    X("EVENT DOWNLOAD - Call connected at near end (MT call)", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Call connected at far end (MO call)", "Network", "UICC") \
    X("EVENT DOWNLOAD - Call disconnected at near end", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Call disconnected at far end", "Network", "UICC") \
    X("EVENT DOWNLOAD - Location status", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - User activity", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Idle screen available", "Display", "UICC") \
    X("EVENT DOWNLOAD - Card reader status", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Language selection", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Browser termination", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Data available", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Channel status", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Access Technology Change", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Display parameters changed", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Local connection", "Network", "UICC") \
    X("EVENT DOWNLOAD - Network Search Mode Change", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Browsing status", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Frames Information changed", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - HCI Connectivity", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Contactless state request", "Terminal", "UICC") \
    X("EVENT DOWNLOAD - Profile Container", "Terminal or eCAT client x", "UICC") \
    X("EVENT DOWNLOAD - Poll Interval", "Terminal", "UICC") \
    X("GET INKEY", "UICC", "Terminal") \
    X("GET INPUT", "UICC", "Terminal") \
    X("GET READER STATUS - If card reader status requested", "UICC", "Terminal") \
    X("GET READER STATUS - If card reader identifier requested", "UICC", "Card reader x") \
    X("LANGUAGE NOTIFICATION", "UICC", "Terminal") \
    X("LAUNCH BROWSER", "UICC", "Terminal") \
    X("MENU SELECTION", "Keypad", "UICC") \
    X("MORE TIME", "UICC", "Terminal") \
    X("PERFORM CARD APDU", "UICC", "Card reader x") \
    X("PLAY TONE", "UICC", "Earpiece (see note)") \
    X("POLLING OFF", "UICC", "Terminal") \
    X("POLL INTERVAL", "UICC", "Terminal") \
    X("POWER ON CARD", "UICC", "Card reader x") \
    X("POWER OFF CARD", "UICC", "Card reader x") \
    X("PROFILE DOWNLOAD", "Terminal", "UICC") \
    X("PROVIDE LOCAL INFORMATION", "UICC", "Terminal") \
    X("REFRESH", "UICC", "Terminal") \
    X("RUN AT COMMAND", "UICC", "Terminal") \
    X("SELECT ITEM", "UICC", "Terminal") \
    X("SEND DTMF", "UICC", "Network") \
    X("SEND SHORT MESSAGE", "UICC", "Network") \
    X("SET UP CALL", "UICC", "Network") \
    X("SET UP EVENT LIST", "UICC", "Terminal") \
    X("SET UP IDLE MODE TEXT", "UICC", "Terminal") \
    X("SET UP MENU", "UICC", "Terminal") \
    X("TIMER MANAGEMENT", "UICC", "Terminal") \
    X("ENVELOPE(TIMER EXPIRATION)", "Terminal", "UICC") \
    X("OPEN CHANNEL", "UICC", "Terminal") \
    X("CLOSE CHANNEL", "UICC", "Channel x") \
    X("RECEIVE DATA", "UICC", "Channel x") \
    X("SEND DATA", "UICC", "Channel x") \
    X("GET CHANNEL STATUS", "UICC", "Terminal") \
    X("SERVICE SEARCH", "UICC", "Terminal") \
    X("GET SERVICE INFORMATION", "UICC", "Terminal") \
    X("DECLARE SERVICE", "UICC", "Terminal") \
    X("SET FRAMES", "UICC", "Terminal") \
    X("GET FRAMES STATUS", "UICC", "Terminal") \
    X("RETRIEVE MULTIMEDIA MESSAGE", "UICC", "Network") \
    X("SUBMIT MULTIMEDIA MESSAGE", "UICC", "Network") \
    X("MMS Transfer Status", "Network", "UICC") \
    X("DISPLAY MULTIMEDIA MESSAGE", "UICC", "Terminal") \
    X("MMS notification download", "Network", "UICC") \
    X("ENVELOPE(TERMINAL APPLICATIONS)", "Terminal", "UICC") \
    X("ACTIVATE", "UICC", "Terminal") \
    X("ENVELOPE (ENVELOPE CONTAINER)", "eCAT client x", "UICC") \
    X("COMMAND CONTAINER", "UICC", "eCAT client x") \
    X("ENCAPSULATED SESSION CONTROL", "UICC", "eCAT client x") \
    X("ENVELOPE (SERVICE LIST)", "Terminal", "UICC") \
    X("LSI COMMAND", "UICC", "Terminal") \

#define CAT_RESPONSE_OBJECT_ROWS(X) \
    X("TS 102 223 v18.3", "8.6", "Command details", 0x01u) \
    X("TS 102 223 v18.3", "8.7", "Device identities", 0x02u) \
    X("TS 102 223 v18.3", "8.12", "Result", 0x03u) \
    X("TS 102 223 v18.3", "8.8", "Duration", 0x04u) \
    X("TS 102 223 v18.3", "8.15", "Text string", 0x0Du) \
    X("TS 102 223 v18.3", "8.10", "Item identifier", 0x10u) \
    X("TS 102 223 v18.3", "8.19", "Location information", 0x13u) \
    X("TS 102 223 v18.3", "8.20", "IMEI", 0x14u) \
    X("TS 102 223 v18.3", "8.22", "Network measurement results", 0x16u) \
    X("TS 102 223 v18.3", "8.39", "Date-time and time zone", 0x26u) \
    X("TS 102 223 v18.3", "8.45", "Language", 0x2Du) \
    X("TS 102 223 v18.3", "8.61", "Access technology", 0x3Fu) \
    X("TS 102 223 v18.3", "8.63", "Service record", 0x41u) \
    X("TS 102 223 v18.3", "8.69", "ESN", 0x00u) \
    X("TS 102 223 v18.3", "8.74", "IMEISV", 0x62u) \
    X("TS 102 223 v18.3", "8.75", "Network search mode", 0x65u) \
    X("TS 102 223 v18.3", "8.76", "Battery State", 0x63u) \
    X("TS 102 223 v18.3", "8.81", "MEID", 0x00u) \
    X("TS 102 223 v18.3", "8.90", "Broadcast Network information", 0x7Au) \
    X("TS 102 223 v18.3", "8.105", "Supported radio access technologies", 0x34u) \
    X("TS 102 223 v18.3", "8.30", "Call control requested action", 0x27u) \
    X("TS 102 223 v18.3", "8.33", "Card reader status", 0x20u) \
    X("TS 102 223 v18.3", "8.57", "Card reader identifier", 0x3Au) \
    X("TS 102 223 v18.3", "8.34", "Card ATR", 0x21u) \
    X("TS 102 223 v18.3", "8.36", "R-APDU", 0x23u) \
    X("TS 102 223 v18.3", "8.37", "Timer identifier", 0x24u) \
    X("TS 102 223 v18.3", "8.38", "Timer value", 0x25u) \
    X("TS 102 223 v18.3", "8.41", "AT response", 0x29u) \
    X("TS 102 223 v18.3", "8.53", "Channel data", 0x36u) \
    X("TS 102 223 v18.3", "8.56", "Channel status", 0x38u) \
    X("TS 102 223 v18.3", "8.54", "Channel data length", 0x37u) \
    X("TS 102 223 v18.3", "8.52", "Bearer description", 0x35u) \
    X("TS 102 223 v18.3", "8.55", "Buffer size", 0x39u) \
    X("TS 102 223 v18.3", "8.67", "Service availability", 0x45u) \
    X("TS 102 223 v18.3", "8.58", "Other Address", 0x3Eu) \
    X("TS 102 223 v18.3", "8.79", "Frames Information", 0x67u) \
    X("TS 102 223 v18.3", "8.101", "SA template", 0x23u) \
    X("TS 102 223 v18.3", "8.104", "DNS Server Address", 0x40u) \
    X("TS 102 223 v18.3", "8.98", "eCAT sequence number", 0x21u) \
    X("TS 102 223 v18.3", "8.100", "MAC", 0x60u) \
    X("TS 102 223 v18.3", "8.99", "Encrypted TLV list", 0x22u) \
    X("TS 31.111 v19.4", "8.6", "Command details", 0x01u) \
    X("TS 31.111 v19.4", "8.7", "Device identities", 0x02u) \
    X("TS 31.111 v19.4", "8.12", "Result", 0x03u) \
    X("TS 31.111 v19.4", "8.8", "Duration", 0x04u) \
    X("TS 31.111 v19.4", "8.15", "Text string", 0x0Du) \
    X("TS 31.111 v19.4", "8.10", "Item identifier", 0x10u) \
    X("TS 31.111 v19.4", "8.19", "Location Information", 0x13u) \
    X("TS 31.111 v19.4", "8.20", "IMEI", 0x14u) \
    X("TS 31.111 v19.4", "8.29", "BCCH channel list", 0x1Du) \
    X("TS 31.111 v19.4", "8.39", "Date-Time and Time zone", 0x26u) \
    X("TS 31.111 v19.4", "8.45", "Language", 0x2Du) \
    X("TS 31.111 v19.4", "8.46", "Timing Advance", 0x2Eu) \
    X("TS 31.111 v19.4", "8.62", "Access Technology", 0x3Fu) \
    X("TS 31.111 v19.4", "8.83", "I-WLAN Identifier", 0x4Au) \
    X("TS 31.111 v19.4", "8.85", "IMEISV", 0x62u) \
    X("TS 31.111 v19.4", "8.86", "Network search mode", 0x65u) \
    X("TS 31.111 v19.4", "8.87", "Battery State", 0x63u) \
    X("TS 31.111 v19.4", "8.100", "CSG ID list", 0x7Eu) \
    X("TS 31.111 v19.4", "8.129", "SSID", 0x4Au) \
    X("TS 31.111 v19.4", "8.130", "BSSID", 0x09u) \
    X("TS 31.111 v19.4", "8.131", "HESSID", 0x0Au) \
    X("TS 31.111 v19.4", "8.134", "E-UTRAN/Satellite E-UTRAN Primary Timing Advance", 0x09u) \
    X("TS 31.111 v19.4", "8.140", "IP address list", 0x69u) \
    X("TS 31.111 v19.4", "8.141", "Surrounding macrocells", 0x52u) \
    X("TS 31.111 v19.4", "8.144", "NG-RAN/Satellite NG-RAN Primary Timing Advance", 0x31u) \
    X("TS 31.111 v19.4", "8.147", "CAG cell selection status", 0x55u) \
    X("TS 31.111 v19.4", "8.148", "CAG information list", 0x56u) \
    X("TS 31.111 v19.4", "8.149", "CAG Human-readable network name list", 0x57u) \
    X("TS 31.111 v19.4", "8.22", "Network Measurement Results", 0x16u) \
    X("TS 31.111 v19.4", "8.119", "E-UTRAN/ Satellite E-UTRAN Inter-frequency Network", 0x79u) \
    X("TS 31.111 v19.4", "8.58", "Other Address", 0x3Eu) \
    X("TS 31.111 v19.4", "8.30", "Call control requested action", 0x27u) \
    X("TS 31.111 v19.4", "8.33", "Card reader status", 0x20u) \
    X("TS 31.111 v19.4", "8.57", "Card reader identifier", 0x3Au) \
    X("TS 31.111 v19.4", "8.34", "Card ATR", 0x21u) \
    X("TS 31.111 v19.4", "8.36", "R-APDU", 0x23u) \
    X("TS 31.111 v19.4", "8.37", "Timer identifier", 0x24u) \
    X("TS 31.111 v19.4", "8.38", "Timer value", 0x25u) \
    X("TS 31.111 v19.4", "8.41", "AT Response", 0x29u) \
    X("TS 31.111 v19.4", "8.53", "Channel data", 0x36u) \
    X("TS 31.111 v19.4", "8.56", "Channel status", 0x38u) \
    X("TS 31.111 v19.4", "8.54", "Channel data length", 0x37u) \
    X("TS 31.111 v19.4", "8.52", "Bearer description", 0x35u) \
    X("TS 31.111 v19.4", "8.55", "Buffer size", 0x39u) \
    X("TS 31.111 v19.4", "8.68", "Service Availability", 0x45u) \
    X("TS 31.111 v19.4", "8.64", "Service Record", 0x41u) \
    X("TS 31.111 v19.4", "8.81", "Frames Information", 0x67u) \
    X("TS 31.111 v19.4", "8.145", "Slices information (served)", 0x56u) \
    X("TS 31.111 v19.4", "8.152", "Allowed Slices Information with S-NSSAI mapping", 0x77u) \
    X("TS 31.111 v19.4", "8.154", "Partial NSSAI", 0x79u) \
    X("TS 31.111 v19.4", "8.156", "Allowed Slices Information", 0x78u) \
    X("TS 31.111 v19.4", "8.159", "DNN list", 0x7Cu) \
    X("TS 31.111 v19.4", "8.151", "Rejected slices information with S-NSSAI mapping", 0x57u) \
    X("TS 31.111 v19.4", "8.153", "Rejected slices information", 0x31u) \
    X("TS 31.111 v19.4", "8.158", "More Data", 0x4Bu) \

#define CAT_QUALIFIER_ROWS(X) \
    X("REFRESH", "value", "00", "NAA Initialization and Full File Change Notification") \
    X("REFRESH", "value", "01", "File Change Notification") \
    X("REFRESH", "value", "02", "NAA Initialization and File Change Notification") \
    X("REFRESH", "value", "03", "NAA Initialization") \
    X("REFRESH", "value", "04", "UICC Reset") \
    X("REFRESH", "value", "05", "NAA Application Reset, only applicable for a 3G platform") \
    X("REFRESH", "value", "06", "NAA Session Reset, only applicable for a 3G platform") \
    X("REFRESH", "value", "07", "Reserved by 3GPP (\"Steering of Roaming\" REFRESH support)") \
    X("REFRESH", "value", "08", "Reserved by 3GPP (Steering of Roaming for I-WLAN)") \
    X("REFRESH", "value", "09", "eUICC Profile State Change") \
    X("REFRESH", "value", "0A", "Application Update") \
    X("REFRESH", "value", "0B-FF", "reserved values") \
    X("SET UP EVENT LIST", "all", "-", "RFU") \
    X("SEND SHORT MESSAGE", "bits 1", "0", "packing not required") \
    X("SEND SHORT MESSAGE", "bits 1", "1", "SMS packing by the terminal required") \
    X("SEND SHORT MESSAGE", "bits 2-8", "-", "RFU") \
    X("PROVIDE LOCAL INFORMATION", "value", "00", "Location Information according to current NAA") \
    X("PROVIDE LOCAL INFORMATION", "value", "01", "IMEI of the terminal") \
    X("PROVIDE LOCAL INFORMATION", "value", "02", "Network Measurement results according to current NAA") \
    X("PROVIDE LOCAL INFORMATION", "value", "03", "Date, time and time zone") \
    X("PROVIDE LOCAL INFORMATION", "value", "04", "Language setting") \
    X("PROVIDE LOCAL INFORMATION", "value", "05", "Reserved for GSM") \
    X("PROVIDE LOCAL INFORMATION", "value", "06", "Access Technology (single access technology)") \
    X("PROVIDE LOCAL INFORMATION", "value", "07", "ESN of the terminal") \
    X("PROVIDE LOCAL INFORMATION", "value", "08", "IMEISV of the terminal") \
    X("PROVIDE LOCAL INFORMATION", "value", "09", "Search Mode") \
    X("PROVIDE LOCAL INFORMATION", "value", "0A", "Charge State of the Battery (if class \"g\" is supported)") \
    X("PROVIDE LOCAL INFORMATION", "value", "0B", "MEID of the terminal") \
    X("PROVIDE LOCAL INFORMATION", "value", "0C", "reserved for 3GPP (current WSID)") \
    X("PROVIDE LOCAL INFORMATION", "value", "0D", "Broadcast Network information according to current Broadcast Network Technology used") \
    X("PROVIDE LOCAL INFORMATION", "value", "0E", "Multiple Access Technologies") \
    X("PROVIDE LOCAL INFORMATION", "value", "0F", "Location Information for multiple access technologies") \
    X("PROVIDE LOCAL INFORMATION", "value", "10", "Network Measurement results for multiple access technologies") \
    X("PROVIDE LOCAL INFORMATION", "value", "11", "reserved for 3GPP (CSG ID list and corresponding HNB name)") \
    X("PROVIDE LOCAL INFORMATION", "value", "12", "reserved for 3GPP (H(e)NB IP address)") \
    X("PROVIDE LOCAL INFORMATION", "value", "13", "reserved for 3GPP (H(e)NB surrounding macrocells)") \
    X("PROVIDE LOCAL INFORMATION", "value", "14", "reserved for 3GPP (current WLAN identifier)") \
    X("PROVIDE LOCAL INFORMATION", "value", "15", "reserved for 3GPP (slices information)") \
    X("PROVIDE LOCAL INFORMATION", "value", "16", "reserved for 3GPP (CAG information list and the corresponding human-readable network name per CAG ID)") \
    X("PROVIDE LOCAL INFORMATION", "value", "17", "reserved for 3GPP (rejected slices information)") \
    X("PROVIDE LOCAL INFORMATION", "value", "18", "reserved for 3GPP (for future usage)") \
    X("PROVIDE LOCAL INFORMATION", "value", "19", "reserved for 3GPP (for future usage)") \
    X("PROVIDE LOCAL INFORMATION", "value", "1A", "Supported Radio Access Technologies") \
    X("PROVIDE LOCAL INFORMATION", "value", "1B-FF", "Reserved") \
    X("TIMER MANAGEMENT", "bits 1-2", "00", "start") \
    X("TIMER MANAGEMENT", "bits 1-2", "01", "deactivate") \
    X("TIMER MANAGEMENT", "bits 1-2", "10", "get current value") \
    X("TIMER MANAGEMENT", "bits 1-2", "11", "RFU") \
    X("TIMER MANAGEMENT", "bits 3-8", "-", "RFU") \
    X("OPEN CHANNEL", "bits 1", "0", "on demand link establishment") \
    X("OPEN CHANNEL", "bits 1", "1", "immediate link establishment") \
    X("OPEN CHANNEL", "bits 2", "0", "no automatic reconnection") \
    X("OPEN CHANNEL", "bits 2", "1", "automatic reconnection") \
    X("OPEN CHANNEL", "bits 3", "0", "no background mode") \
    X("OPEN CHANNEL", "bits 3", "1", "immediate link establishment in background mode (bit 1 is ignored)") \
    X("OPEN CHANNEL", "bits 4", "0", "no DNS server address(es) requested") \
    X("OPEN CHANNEL", "bits 4", "1", "DNS server address(es) requested (for packet data service only)") \
    X("OPEN CHANNEL", "bits 5-8", "-", "RFU") \
    X("CLOSE CHANNEL", "bits 1", "0", "no indication") \
    X("CLOSE CHANNEL", "bits 1", "1", "indication to terminal that next CAT command will be OPEN CHANNEL using same Network Access Name and Bearer Description as channel to be closed") \
    X("CLOSE CHANNEL", "bits 2-8", "-", "RFU") \
    X("RECEIVE DATA", "all", "-", "RFU") \
    X("SEND DATA", "bits 1", "0", "store data in Tx buffer") \
    X("SEND DATA", "bits 1", "1", "send data immediately") \
    X("SEND DATA", "bits 2-8", "-", "RFU") \
    X("GET CHANNEL STATUS", "all", "-", "RFU") \

#define CAT_BIP_ERROR_ROWS(X) \
    X(0x00u, "No specific cause can be given") \
    X(0x01u, "No channel available") \
    X(0x02u, "Channel closed") \
    X(0x03u, "Channel identifier not valid") \
    X(0x04u, "Requested buffer size not available") \
    X(0x05u, "Security error (unsuccessful authentication)") \
    X(0x06u, "Requested UICC/terminal interface transport level not available") \
    X(0x07u, "Remote device is not reachable (not present, not physically connected, switched off, etc.)") \
    X(0x08u, "Service error (service not available on remote device)") \
    X(0x09u, "Service identifier unknown") \
    X(0x10u, "Port not available (applicable for OPEN CHANNEL related to UICC Server Mode) and Terminal Server Mode") \
    X(0x11u, "Launch parameters missing or incorrect (applicable for OPEN CHANNEL or SEND DATA related to Terminal Server Mode)") \
    X(0x12u, "Application launch failed (applicable for SEND DATA related to Terminal Server Mode)") \
    X(0x13u, "Reserved by 3GPP (Channel cannot be established permanently)") \
    X(0x14u, "Reserved by 3GPP (IPv4 only allowed)") \
    X(0x15u, "Reserved by 3GPP (IPv6 only allowed)") \
    X(0x16u, "Reserved by 3GPP (IPv6 not allowed due to IP layer failures)") \

#define CAT_TERMINAL_PROBLEM_ROWS(X) \
    X(0x00u, "No specific cause can be given") \
    X(0x01u, "Screen is busy") \
    X(0x02u, "Terminal currently busy on call") \
    X(0x03u, "Reserved for GSM/3G") \
    X(0x04u, "No service") \
    X(0x05u, "Access control class bar") \
    X(0x06u, "Radio resource not granted") \
    X(0x07u, "Not in speech call") \
    X(0x08u, "Reserved for GSM/3G") \
    X(0x09u, "Terminal currently busy on SEND DTMF command") \
    X(0x0Au, "No NAA active") \

#define CAT_BEARER_ROWS(X) \
    X(0x01u, "reserved for GSM/3GPP", "CSD") \
    X(0x02u, "reserved for GSM/3GPP", "GPRS / UTRAN packet service / E-UTRAN / Satellite E-UTRAN / NG-RAN / Satelite NG-RAN") \
    X(0x03u, "default bearer for requested transport layer", "-") \
    X(0x04u, "local link technology independent", "-") \
    X(0x05u, "Bluetooth", "-") \
    X(0x06u, "IrDA", "-") \
    X(0x07u, "RS232", "-") \
    X(0x08u, "cdma2000 packet data service [57]", "-") \
    X(0x09u, "reserved for GSM/3GPP", "UTRAN packet service with extended parameters / HSDPA / E-UTRAN / Satellite E-UTRAN / NG-RAN / Satelite NG-RAN") \
    X(0x0Au, "reserved for 3GPP (I-WLAN)", "(I-)WLAN") \
    X(0x0Bu, "reserved for 3GPP (E-UTRAN/Satellite E-UTRAN/NG-RAN/Satellite NG-RAN/Mapped UTRAN packet service)", "E-UTRAN / Satellite E-UTRAN / NG-RAN / Satelite NG-RAN / mapped UTRAN packet service") \
    X(0x0Cu, "reserved for 3GPP (NG-RAN/Satellite NG-RAN)", "NG-RAN / Satellite NG-RAN") \
    X(0x0Du, "reserved for 3GPP (for future usage)", "reserved for 3GPP (for future usage)") \
    X(0x0Eu, "reserved for 3GPP (for future usage)", "reserved for 3GPP (for future usage)") \
    X(0x10u, "USB", "-") \

#define CAT_CHANNEL_STATUS_ROWS(X) \
    X("byte 3", "all", "1 to 3", "Channel identifier: 1 to 7; Channel identifier 0 means \"No channel available\"") \
    X("byte 3", "CS, packet data service, local and Default (network) bearer", "4 to 7", "RFU") \
    X("byte 3", "CS, packet data service, local and Default (network) bearer", "8", "0 = Link not established or Packet data service not activated; 1 = Link established or Packet data service activated") \
    X("byte 3", "UICC Server Mode", "4 to 6", "RFU") \
    X("byte 3", "UICC Server Mode", "7, 8", "00 = TCP in CLOSED state; 01 = TCP in LISTEN state; 10 = TCP in ESTABLISHED state; 11 = reserved") \
    X("byte 3", "Terminal Server Mode and TCP or direct communication channel", "4 to 6", "RFU") \
    X("byte 3", "Terminal Server Mode and TCP or direct communication channel", "7, 8", "00 = TCP in CLOSED state/direct communication channel closed; 01 = reserved; 10 = TCP in ESTABLISHED state/direct communication channel established; 11 = reserved") \
    X("byte 3", "Terminal Server Mode and UDP", "4 to 8", "RFU") \
    X("byte 4", "-", "00", "No further info can be given") \
    X("byte 4", "-", "01", "Not used") \
    X("byte 4", "-", "02", "Not used") \
    X("byte 4", "-", "03", "Not used") \
    X("byte 4", "-", "04", "Not used") \
    X("byte 4", "-", "05", "Link dropped (network failure or user cancellation)") \

#define CAT_ADDRESS_ROWS(X) \
    X(0x21u, "Ipv4 address") \
    X(0x57u, "Ipv6 address") \

#define CAT_TRANSPORT_ROWS(X) \
    X(0x01u, "UDP, UICC in client mode, remote connection") \
    X(0x02u, "TCP, UICC in client mode, remote connection") \
    X(0x03u, "TCP, UICC in server mode") \
    X(0x04u, "UDP, UICC in client mode, local connection") \
    X(0x05u, "TCP, UICC in client mode, local connection") \
    X(0x06u, "direct communication channel") \

#define CAT_PROFILE_ROWS(X) \
    X(1u, 1u, 1u, "facility", "Profile download") \
    X(1u, 2u, 1u, "facility", "SMS-PP data download") \
    X(1u, 3u, 1u, "facility", "Cell Broadcast data download") \
    X(1u, 4u, 1u, "facility", "Menu selection") \
    X(1u, 5u, 1u, "facility", "SMS-PP data download") \
    X(1u, 6u, 1u, "facility", "Timer expiration") \
    X(1u, 7u, 1u, "facility", "USSD string data object support in Call Control by USIM") \
    X(1u, 8u, 1u, "facility", "Call Control by NAA") \
    X(2u, 1u, 1u, "facility", "Command result") \
    X(2u, 2u, 1u, "facility", "Call Control by NAA") \
    X(2u, 3u, 1u, "facility", "Call Control by NAA") \
    X(2u, 4u, 1u, "facility", "MO short message control support") \
    X(2u, 5u, 1u, "facility", "Call Control by NAA") \
    X(2u, 6u, 1u, "facility", "UCS2 Entry supported") \
    X(2u, 7u, 1u, "facility", "UCS2 Display supported") \
    X(2u, 8u, 1u, "facility", "Display Text") \
    X(3u, 1u, 1u, "facility", "Proactive UICC: DISPLAY TEXT") \
    X(3u, 2u, 1u, "facility", "Proactive UICC: GET INKEY") \
    X(3u, 3u, 1u, "facility", "Proactive UICC: GET INPUT") \
    X(3u, 4u, 1u, "facility", "Proactive UICC: MORE TIME") \
    X(3u, 5u, 1u, "facility", "Proactive UICC: PLAY TONE") \
    X(3u, 6u, 1u, "facility", "Proactive UICC: POLL INTERVAL") \
    X(3u, 7u, 1u, "facility", "Proactive UICC: POLLING OFF") \
    X(3u, 8u, 1u, "facility", "Proactive UICC: REFRESH") \
    X(4u, 1u, 1u, "facility", "Proactive UICC: SELECT ITEM") \
    X(4u, 2u, 1u, "facility", "Proactive UICC: SEND SHORT MESSAGE with 3GPP-SMS-TPDU") \
    X(4u, 3u, 1u, "facility", "Proactive UICC: SEND SS") \
    X(4u, 4u, 1u, "facility", "Proactive UICC: SEND USSD") \
    X(4u, 5u, 1u, "facility", "Proactive UICC: SET UP CALL") \
    X(4u, 6u, 1u, "facility", "Proactive UICC: SET UP MENU") \
    X(4u, 7u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (MCC, MNC, LAC, Cell ID & IMEI)") \
    X(4u, 8u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (NMR)") \
    X(5u, 1u, 1u, "facility", "Proactive UICC: SET UP EVENT LIST") \
    X(5u, 2u, 1u, "facility", "Event: MT call") \
    X(5u, 3u, 1u, "facility", "Event: Call connected") \
    X(5u, 4u, 1u, "facility", "Event: Call disconnected") \
    X(5u, 5u, 1u, "facility", "Event: Location status") \
    X(5u, 6u, 1u, "facility", "Event: User activity") \
    X(5u, 7u, 1u, "facility", "Event: Idle screen available") \
    X(5u, 8u, 1u, "facility", "Event: Card reader status") \
    X(6u, 1u, 1u, "facility", "Event: Language selection") \
    X(6u, 2u, 1u, "facility", "Event: Browser Termination (i.e. class \"ac\" is supported)") \
    X(6u, 3u, 1u, "facility", "Event: Data available") \
    X(6u, 4u, 1u, "facility", "Event: Channel status") \
    X(6u, 5u, 1u, "facility", "Event: Access Technology Change") \
    X(6u, 6u, 1u, "facility", "Event: Display parameters changed") \
    X(6u, 7u, 1u, "facility", "Event: Local Connection") \
    X(6u, 8u, 1u, "facility", "Event: Network Search Mode Change") \
    X(7u, 1u, 1u, "facility", "Proactive UICC: POWER ON CARD") \
    X(7u, 2u, 1u, "facility", "Proactive UICC: POWER OFF CARD") \
    X(7u, 3u, 1u, "facility", "Proactive UICC: PERFORM CARD APDU") \
    X(7u, 4u, 1u, "facility", "Proactive UICC: GET READER STATUS (Card reader status)") \
    X(7u, 5u, 1u, "facility", "Proactive UICC: GET READER STATUS (Card reader identifier)") \
    X(7u, 6u, 3u, "rfu", "RFU, bit = 0") \
    X(8u, 1u, 1u, "facility", "Proactive UICC: TIMER MANAGEMENT (start, stop)") \
    X(8u, 2u, 1u, "facility", "Proactive UICC: TIMER MANAGEMENT (get current value)") \
    X(8u, 3u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (date, time and time zone)") \
    X(8u, 4u, 1u, "facility", "GET INKEY") \
    X(8u, 5u, 1u, "facility", "SET UP IDLE MODE TEXT") \
    X(8u, 6u, 1u, "facility", "RUN AT COMMAND (i.e. class \"b\" is supported)") \
    X(8u, 7u, 1u, "facility", "SETUP CALL") \
    X(8u, 8u, 1u, "facility", "Call Control by NAA") \
    X(9u, 1u, 1u, "facility", "DISPLAY TEXT") \
    X(9u, 2u, 1u, "facility", "SEND DTMF command") \
    X(9u, 3u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (NMR)") \
    X(9u, 4u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (language)") \
    X(9u, 5u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION, Timing Advance") \
    X(9u, 6u, 1u, "facility", "Proactive UICC: LANGUAGE NOTIFICATION") \
    X(9u, 7u, 1u, "facility", "Proactive UICC: LAUNCH BROWSER (i.e. class \"ab\" is supported)") \
    X(9u, 8u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (Access Technology)") \
    X(10u, 1u, 1u, "facility", "Soft keys support for SELECT ITEM") \
    X(10u, 2u, 1u, "facility", "Soft Keys support for SET UP MENU") \
    X(10u, 3u, 6u, "rfu", "RFU, bit = 0") \
    X(11u, 1u, 8u, "count", "Maximum number of soft keys available ('FF' is reserved)") \
    X(12u, 1u, 1u, "facility", "Proactive UICC: OPEN CHANNEL") \
    X(12u, 2u, 1u, "facility", "Proactive UICC: CLOSE CHANNEL") \
    X(12u, 3u, 1u, "facility", "Proactive UICC: RECEIVE DATA") \
    X(12u, 4u, 1u, "facility", "Proactive UICC: SEND DATA") \
    X(12u, 5u, 1u, "facility", "Proactive UICC: GET CHANNEL STATUS") \
    X(12u, 6u, 1u, "facility", "Proactive UICC: SERVICE SEARCH") \
    X(12u, 7u, 1u, "facility", "Proactive UICC: GET SERVICE INFORMATION") \
    X(12u, 8u, 1u, "facility", "Proactive UICC: DECLARE SERVICE") \
    X(13u, 1u, 1u, "facility", "CSD") \
    X(13u, 2u, 1u, "facility", "GPRS") \
    X(13u, 3u, 1u, "facility", "Bluetooth") \
    X(13u, 4u, 1u, "facility", "IrDA") \
    X(13u, 5u, 1u, "facility", "RS232") \
    X(13u, 6u, 3u, "count", "Number of channels supported by terminal") \
    X(14u, 1u, 5u, "count", "Number of characters supported down the terminal display (clause 5.3.1)") \
    X(14u, 6u, 1u, "negative", "No display capability (i.e. class \"ND\" is indicated)") \
    X(14u, 7u, 1u, "negative", "No keypad available (i.e. class \"NK\" is indicated)") \
    X(14u, 8u, 1u, "facility", "Screen Sizing Parameters supported as defined in clause 5.3") \
    X(15u, 1u, 7u, "count", "Number of characters supported across the terminal display (clause 5.3.2)") \
    X(15u, 8u, 1u, "facility", "Variable size fonts") \
    X(16u, 1u, 1u, "facility", "Display can be resized as defined in clause 5.3.3") \
    X(16u, 2u, 1u, "facility", "Text Wrapping supported as defined in clause 5.3.4") \
    X(16u, 3u, 1u, "facility", "Text Scrolling supported as defined in clause 5.3.5") \
    X(16u, 4u, 1u, "facility", "Text Attributes supported as defined in clause 5.3.7") \
    X(16u, 5u, 1u, "rfu", "RFU") \
    X(16u, 6u, 3u, "count", "Width reduction when in a menu as defined in clause 5.3.6") \
    X(17u, 1u, 1u, "facility", "TCP, UICC in client mode, remote connection") \
    X(17u, 2u, 1u, "facility", "UDP, UICC in client mode, remote connection") \
    X(17u, 3u, 1u, "facility", "TCP, UICC in server mode") \
    X(17u, 4u, 1u, "facility", "TCP, UICC in client mode, local connection (i.e. class \"k\" is supported)") \
    X(17u, 5u, 1u, "facility", "UDP, UICC in client mode, local connection (i.e. class \"k\" is supported)") \
    X(17u, 6u, 1u, "facility", "Direct communication channel (i.e. class \"k\" is supported)") \
    X(17u, 7u, 1u, "facility", "E-UTRAN") \
    X(17u, 8u, 1u, "facility", "HSDPA") \
    X(18u, 1u, 1u, "facility", "Proactive UICC: DISPLAY TEXT (Variable Time out)") \
    X(18u, 2u, 1u, "facility", "Proactive UICC: GET INKEY (help is supported while waiting for immediate response or variable timeout)") \
    X(18u, 3u, 1u, "facility", "USB (Bearer Independent protocol supported bearers, class \"e\")") \
    X(18u, 4u, 1u, "facility", "Proactive UICC: GET INKEY (Variable Timeout)") \
    X(18u, 5u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (ESN)") \
    X(18u, 6u, 1u, "facility", "Call control on GPRS") \
    X(18u, 7u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (IMEISV)") \
    X(18u, 8u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (Search Mode change)") \
    X(19u, 1u, 4u, "foreign", "Protocol Version support") \
    X(19u, 5u, 4u, "rfu", "RFU, bit = 0") \
    X(20u, 1u, 8u, "foreign", "Reserved by CCAT") \
    X(21u, 1u, 1u, "facility", "WML") \
    X(21u, 2u, 1u, "facility", "XHTML") \
    X(21u, 3u, 1u, "facility", "HTML") \
    X(21u, 4u, 1u, "facility", "CHTML") \
    X(21u, 5u, 4u, "rfu", "RFU, bit = 0") \
    X(22u, 1u, 1u, "facility", "Support of UTRAN PS with extended parameters") \
    X(22u, 2u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (battery state), (i.e. class \"g\" is supported)") \
    X(22u, 3u, 1u, "facility", "Proactive UICC: PLAY TONE (Melody tones and Themed tones supported)") \
    X(22u, 4u, 1u, "facility", "Multi-media Calls in SET UP CALL (if class h supported)") \
    X(22u, 5u, 1u, "facility", "Toolkit-initiated GBA") \
    X(22u, 6u, 1u, "facility", "Proactive UICC: RETRIEVE MULTIMEDIA MESSAGE (if class \"j\" is supported)") \
    X(22u, 7u, 1u, "facility", "Proactive UICC: SUBMIT MULTIMEDIA MESSAGE (if class \"j\" is supported)") \
    X(22u, 8u, 1u, "facility", "Proactive UICC: DISPLAY MULTIMEDIA MESSAGE (if class \"j\" is supported)") \
    X(23u, 1u, 1u, "facility", "Proactive UICC: SET FRAMES (i.e. class \"i\" is supported)") \
    X(23u, 2u, 1u, "facility", "Proactive UICC: GET FRAMES STATUS (i.e. class \"i\" is supported)") \
    X(23u, 3u, 1u, "facility", "MMS notification download (if class \"j\" is supported)") \
    X(23u, 4u, 1u, "facility", "Alpha Identifier in REFRESH command supported by terminal") \
    X(23u, 5u, 1u, "facility", "Geographical Location Reporting") \
    X(23u, 6u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (MEID)") \
    X(23u, 7u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (NMR(UTRAN/E-UTRAN/Satellite E-UTRAN/NG-RAN/Satellite NG-RAN))") \
    X(23u, 8u, 1u, "facility", "USSD Data download and application mode") \
    X(24u, 1u, 4u, "count", "Maximum number of frames supported (including frames created in existing frames)") \
    X(24u, 5u, 4u, "rfu", "RFU, bit = 0") \
    X(25u, 1u, 1u, "facility", "Event: Browsing status (i.e. class \"ac\" is supported)") \
    X(25u, 2u, 1u, "facility", "Event: MMS Transfer status (if class \"j\" is supported)") \
    X(25u, 3u, 1u, "facility", "Event: Frame Information changed (i.e. class \"i\" is supported)") \
    X(25u, 4u, 1u, "facility", "Event: I-WLAN Access status") \
    X(25u, 5u, 1u, "facility", "Event Network Rejection") \
    X(25u, 6u, 1u, "facility", "Event: HCI connectivity event (i.e. class \"m\" is supported)") \
    X(25u, 7u, 1u, "facility", "E-UTRAN support in Event Network Rejection") \
    X(25u, 8u, 1u, "facility", "Multiple access technologies supported in Event Access Technology Change and PROVIDE LOCAL INFORMATION") \
    X(26u, 1u, 1u, "facility", "Event: CSG Cell Selection") \
    X(26u, 2u, 1u, "facility", "Event: Contactless state request (if class \"r\" is supported)") \
    X(26u, 3u, 6u, "rfu", "RFU, bit = 0 (for future event indication)") \
    X(27u, 1u, 8u, "rfu", "RFU, bit = 0 (for future event indication)") \
    X(28u, 1u, 1u, "facility", "Alignment left supported by Terminal") \
    X(28u, 2u, 1u, "facility", "Alignment centre supported by Terminal") \
    X(28u, 3u, 1u, "facility", "Alignment right supported by Terminal") \
    X(28u, 4u, 1u, "facility", "Font size normal supported by Terminal") \
    X(28u, 5u, 1u, "facility", "Font size large supported by Terminal") \
    X(28u, 6u, 1u, "facility", "Font size small supported by Terminal") \
    X(28u, 7u, 2u, "rfu", "RFU, bit = 0") \
    X(29u, 1u, 1u, "facility", "Style normal supported by Terminal") \
    X(29u, 2u, 1u, "facility", "Style bold supported by Terminal") \
    X(29u, 3u, 1u, "facility", "Style italic supported by Terminal") \
    X(29u, 4u, 1u, "facility", "Style underlined supported by Terminal") \
    X(29u, 5u, 1u, "facility", "Style strikethrough supported by Terminal") \
    X(29u, 6u, 1u, "facility", "Style text foreground colour supported by Terminal") \
    X(29u, 7u, 1u, "facility", "Style text background colour supported by Terminal") \
    X(29u, 8u, 1u, "rfu", "RFU, bit = 0") \
    X(30u, 1u, 1u, "facility", "I-WLAN bearer support") \
    X(30u, 2u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (WSID of the current I-WLAN connection)") \
    X(30u, 3u, 1u, "facility", "TERMINAL APPLICATIONS (i.e. class \"k\" is supported)") \
    X(30u, 4u, 1u, "facility", "Steering of Roaming REFRESH support") \
    X(30u, 5u, 1u, "facility", "Proactive UICC: ACTIVATE") \
    X(30u, 6u, 1u, "facility", "Proactive UICC: GEOGRAPHICAL LOCATION REQUEST") \
    X(30u, 7u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (Broadcast Network Information) (i.e. class \"o\" is supported)") \
    X(30u, 8u, 1u, "facility", "Steering of Roaming for I-WLAN REFRESH support") \
    X(31u, 1u, 1u, "facility", "Proactive UICC: Contactless State Changed (if class \"r\" is supported)") \
    X(31u, 2u, 1u, "facility", "Support of CSG cell discovery") \
    X(31u, 3u, 1u, "facility", "Confirmation parameters supported for OPEN CHANNEL in Terminal Server Mode (if classes \"e\" and \"k\" are supported)") \
    X(31u, 4u, 1u, "facility", "Communication Control for IMS") \
    X(31u, 5u, 1u, "facility", "Support of CAT over the modem interface (if class \"s\" is supported)") \
    X(31u, 6u, 1u, "facility", "Support for Incoming IMS Data event") \
    X(31u, 7u, 1u, "facility", "Support for IMS Registration event") \
    X(31u, 8u, 1u, "facility", "Proactive UICC: Profile Container, Envelope Container, COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL (if class \"u\" is supported)") \
    X(32u, 1u, 1u, "facility", "Support of IMS as a bearer for BIP") \
    X(32u, 2u, 1u, "facility", "Support of PROVIDE LOCAL INFORMATION, H(e)NB IP address") \
    X(32u, 3u, 1u, "facility", "Support of PROVIDE LOCAL INFORMATION, H(e)NB surrounding macrocells") \
    X(32u, 4u, 1u, "facility", "Launch parameters supported for OPEN CHANNEL in Terminal Server Mode") \
    X(32u, 5u, 1u, "facility", "Direct communication channel supported for OPEN CHANNEL in Terminal Server Mode") \
    X(32u, 6u, 1u, "facility", "Proactive UICC: Security for Profile Container, Envelope Container, COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL (if classes \"u\" and \"x\" are supported)") \
    X(32u, 7u, 1u, "ecat-only", "CAT service list for eCAT client") \
    X(32u, 8u, 1u, "facility", "Support of refresh enforcement policy") \
    X(33u, 1u, 1u, "facility", "Support of DNS server address request for OPEN CHANNEL related to packet data service bearer (if classes \"e\" and \"aa\" are supported)") \
    X(33u, 2u, 1u, "facility", "Support of Network Access Name reuse indication for CLOSE CHANNEL related to packet data service bearer (if classes \"e\" and \"z\" are supported)") \
    X(33u, 3u, 1u, "facility", "Event: Poll Interval Negotiation (i.e. class \"ad\" is supported)") \
    X(33u, 4u, 1u, "facility", "ProSe usage information reporting") \
    X(33u, 5u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (Supported Radio Access Technologies)") \
    X(33u, 6u, 1u, "facility", "Event: WLAN Access status") \
    X(33u, 7u, 1u, "facility", "WLAN bearer support") \
    X(33u, 8u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (WLAN identifier of the current WLAN connection)") \
    X(34u, 1u, 1u, "facility", "URI support for SEND SHORT MESSAGE") \
    X(34u, 2u, 1u, "facility", "IMS URI supported for SET UP CALL") \
    X(34u, 3u, 1u, "facility", "Media Type \"Voice\" supported for SET UP CALL and Call Control by USIM") \
    X(34u, 4u, 1u, "facility", "Media Type \"Video\" supported for SET UP CALL and Call Control by USIM") \
    X(34u, 5u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (E-UTRAN Timing Advance Information)") \
    X(34u, 6u, 1u, "facility", "REFRESH with \"eUICC Profile State Change\" mode") \
    X(34u, 7u, 1u, "facility", "Extended Rejection Cause Code in Event: Network Rejection for E-UTRAN") \
    X(34u, 8u, 1u, "deprecated", "Deprecated, bit = 0") \
    X(35u, 1u, 1u, "facility", "Proactive UICC: GET INPUT (Variable Time out)") \
    X(35u, 2u, 1u, "facility", "Data Connection Status Change Event support - PDP Connection") \
    X(35u, 3u, 1u, "facility", "Data Connection Status Change Event support - PDN Connection") \
    X(35u, 4u, 1u, "facility", "REFRESH with \"Application Update\" mode (i.e. class \"af\" is supported)") \
    X(35u, 5u, 1u, "facility", "Proactive UICC: LSI COMMAND with \"Proactive session request\" (i.e. class \"al\" is supported)") \
    X(35u, 6u, 1u, "facility", "Proactive UICC: LSI COMMAND with \"UICC Platform Reset\" (i.e. class \"am\" is supported)") \
    X(35u, 7u, 2u, "rfu", "RFU, bit = 0") \
    X(36u, 1u, 1u, "facility", "Data Connection Status Change Event support - PDU Connection") \
    X(36u, 2u, 1u, "facility", "Event: Network Rejection for NG-RAN") \
    X(36u, 3u, 1u, "facility", "Non-IP Data Delivery support (if class \"e\" and class \"ai\" are supported)") \
    X(36u, 4u, 1u, "facility", "Support of PROVIDE LOCAL INFORMATION, Slice(s) information") \
    X(36u, 5u, 1u, "facility", "REFRESH \"Steering of Roaming\" SOR-CMCI parameter support") \
    X(36u, 6u, 1u, "facility", "Event: Network Rejection for Satellite NG-RAN") \
    X(36u, 7u, 1u, "facility", "Support of CAG feature (if class \"ag\" is supported)") \
    X(36u, 8u, 1u, "facility", "Event: Slices Status Change (if class \"ah\" is supported)") \
    X(37u, 1u, 1u, "facility", "Support of PROVIDE LOCAL INFORMATION, Rejected Slice(s) Information") \
    X(37u, 2u, 1u, "facility", "Support of Extended information for PLI (Location Information), Event: Location Status, Event: Network Rejection") \
    X(37u, 3u, 1u, "facility", "Support of chaining of PLI/Envelope commands") \
    X(37u, 4u, 1u, "facility", "5G ProSe usage information reporting (used only if class \"e\" is supported)") \
    X(37u, 5u, 4u, "future", "Reserved by 3GPP (for future usage)") \
    X(38u, 1u, 8u, "future", "Reserved by 3GPP (for future usage)") \
    X(39u, 1u, 1u, "facility", "Proactive UICC: PROVIDE LOCAL INFORMATION (NG-RAN/Satellite NG-RAN Timing Advance Information)") \
    X(39u, 2u, 7u, "future", "Reserved by 3GPP (for future usage)") \

