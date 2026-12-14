# Incident Report: Malware Download and C2 Activity (Natureforce)

> A Windows workstation downloaded a malicious executable with `curl` over port 9000, then opened a 37-minute, non-TLS session to a command-and-control server on port 443. This report walks through the Wireshark analysis of a Malware-Traffic-Analysis.net exercise, with a timeline, indicators of compromise and MITRE ATT&CK mapping. The sample was never executed.

See [PURPOSE.md](PURPOSE.md) for why this project exists and what it shows.

**Source:** Malware-Traffic-Analysis.net traffic analysis exercise, 2026-10-01
**Analyst:** E
**Tools:** Wireshark (on Kali Linux in VirtualBox), VirusTotal (hash lookup only)
**Status:** Final draft. Follow-up items are listed in section 10.

---

## 1. Executive Summary

A Windows workstation on the Natureforce network downloaded a Windows executable from an external server over an unusual port (9000). Within seconds it connected to a second external server on port 443, using traffic that is not valid TLS. That server exchanged about 14 MB with the workstation in a single long session that stayed open for the rest of the capture (about 37 minutes), almost all of the data flowing toward the workstation. The downloaded file is flagged malicious by about two-thirds of the antivirus vendors on VirusTotal (41 of 60 on 2026-11-27), mostly under trojan or backdoor names such as CapDoor, Zusy and AsyncRAT. Both SOC alerts (EXE download over an unusual port, RAT C2 traffic) are **confirmed** by the packet capture.

**Assessment:** the host `DESKTOP-4VGYQX7` (10.10.1.128), used by `bdiaz`, should be treated as compromised. Confidence is high that the host is infected (a malicious file, then contact with a C2 server seconds later). Confidence is low on what the C2 session was used for, because its content is encrypted.

---

## 2. Scope and Environment

| Item | Value |
|------|-------|
| Capture | `2026-10-01-traffic-analysis-exercise.pcap` (42,497 packets; first packet 19:27:27 UTC, last 20:07:58 UTC; elapsed 00:40:31) |
| Capture file SHA-256 | `287d6dee90cfef71f98a97c42e30444608de2cf59d2f7392a0a6df8dbbc8274b` (computed with `sha256sum`; matches Wireshark's Capture File Properties) |
| LAN | 10.10.1.0/24 |
| Domain | natureforce.com (AD name NATUREFORCE) |
| Domain controller | 10.10.1.10 (WIN-LEKBU2OY51N) |
| Gateway | 10.10.1.1 |

**Alerts received:**
1. `107.175.82.242:9000`: Windows EXE sent from an IP over an unusual TCP port
2. `195.63.128.106:443`: CNCmachineRMS RAT C2 traffic

---

## 3. Affected Host

| Item | Value |
|------|-------|
| IP | 10.10.1.128 |
| MAC | 00:22:fb:ec:7e:e7 |
| Hostname | DESKTOP-4VGYQX7 (from NBNS registrations) |
| User account | NATUREFORCE\bdiaz (from Kerberos `CNameString`) |

---

## 4. Timeline

Times are seconds from the start of the capture. UTC values are calculated from the capture start (first packet 14:27:27 local time, which is 19:27:27 UTC according to Wireshark's Capture File Properties and the arrival time of frame 74).

| Rel. time (s) | Est. UTC | Event | Evidence |
|---------------|----------|-------|----------|
| about 189.38 | 19:30:36.732 | Host opens a TCP connection to `107.175.82.242:9000` (victim port 63723) | Frame 23088 (SYN); the handshake completes at 19:30:36.807 |
| about 189.45 | 19:30:36.807 | Host sends `GET /wilow/runner_ilove.exe` with `User-Agent: curl/8.21.0` | Frame 23091; the response is in frame 24916; filter `http.request && ip.dst == 107.175.82.242` |
| 191.23 | 19:30:38 | Download connection closes. The server sent about 1.65 MB (final ACK 1,647,169) in about 1.8 s | FIN packets, frames 24918 and 24919 |
| 196.64 | 19:30:44 | Host asks the DC to resolve `dns.google` | DNS query, frame 24922 |
| 196.69 | 19:30:44 | Answer: 8.8.4.4 and 8.8.8.8 | DNS response, frame 24925 |
| about 196.69 to 196.97 | 19:30:44 | Short TLS session to `8.8.4.4:443` (victim port 63724), server name `dns.google`: about 1 kB out, 4.3 kB in, open for about 0.3 s | SYN frame 24926 (19:30:44.049 UTC), Client Hello frame 24929, FIN frames 24962 and 24965 |
| 196.974 | 19:30:44.329 | TCP SYN to `195.63.128.106:443` (victim port 63725), 1.3 ms after the previous session closed. The server answers at 19:30:44.481. | Frame 24963 |
| 197.13 | 19:30:44 | Server answers SYN-ACK. Session begins. | Frame 24967 |
| 197 onward | 19:30:44 | One long TCP session: 15,595 packets, about 14 MB total | Conversations table |
| 293.29 | 19:32:20.6 | Routine Kerberos exchange: the host's ticket request (TGS-REQ, frame 40414) for `bdiaz` gets a ticket (TGS-REP, frame 40417) for `ldap/WIN-LEKBU2OY51N.natureforce.com`, the domain controller's LDAP service | Filter `kerberos` and frames 40414 and 40417; port 88 to 10.10.1.10 |
| about 2,431 | about 20:07:58 | C2 session still open at the end of the capture. The last C2 packet is frame 42495, two frames before the final frame. Duration about 37 minutes. | Filter `ip.addr == 195.63.128.106 && (tcp.flags.fin == 1 \|\| tcp.flags.reset == 1)` shows 0 packets, so no FIN or RST was ever sent |

The three source ports are consecutive (63723, 63724, 63725). The host opened the download, the Google DNS session and the C2 connection one after another, about 6 seconds after the download completed.

---

## 5. Malware Sample

| Item | Value |
|------|-------|
| File name (as saved) | `runner_ilove.exe` |
| Type | PE32+ executable for MS Windows (GUI), x86-64 |
| SHA-256 | `b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061` |
| MD5 | `cb50fe432a302b85845bc7ea98742c11` (computed with `md5sum` on the extracted file; matches VirusTotal) |
| SHA-1 | `425efc5636affb32f4a72f73b5b80c26c54b15bc` (computed with `sha1sum` on the extracted file; matches VirusTotal) |
| Imphash | `b8a6f94f6ddbd0872ad3843af22d24d5` |
| File size | 1,646,592 bytes (about 1.57 MiB). The download connection carried 1,647,168 bytes in total; the 576-byte difference is consistent with the HTTP response headers, which supports a clean extraction. VirusTotal lists the same size (1,646,592 bytes) for this hash. |
| VirusTotal | 41 of 60 vendors flag it as malicious (lookup on 2026-11-27). An earlier lookup showed 48 of 71, about the same share. The count changes as engines are re-run. |
| VirusTotal sandboxes | Six ran it (C2AE, CAPA, CAPE Sandbox, VirusTotal Jujubox, Yomi Hunter, Zenbox). On the Behavior summary the network-type counts are 0 in all six, and the `idle` tag suggests the file did little in the sandboxes, which fits its sandbox-evasion tags. The individual CAPE Sandbox and Yomi Hunter reports were not reviewed (see section 10). |
| VirusTotal names | `runner_ilove.exe` (the same name as in the download URL), `yeet`, `service.exe`, `runner_ilove.exe.mal.bin` (files are often renamed; the hash is what identifies it) |
| Sandbox tags | peexe, checks-cpu-name, detect-debug-environment, spreader, calls-wmi, 64bits, idle |
| Community note | YARA match (THOR) for FNV-1a hashing patterns, a generic sign of obfuscation or packing |
| Threat family label | Popular threat label `trojan.capdoor/zusy`; category trojan; family labels `capdoor`, `zusy`, `abtrojan` (lookup 2026-11-27) |
| Example vendor names | AhnLab-V3 `Trojan/Win.AsyncRAT.C5954340`; AliCloud `Backdoor:Win/CapDoor.a`; Antiy-AVL `Trojan/Win64.Zusy`; Alibaba `Backdoor:Win32/MalwareX`; Avira `TR/W64.Agent`; Elastic `Malicious (high confidence)`; ESET-NOD32 `Generik.MSMPQRI Trojan` |
| Note on family | Vendors do not agree on one family name, so the family is **unconfirmed**. Several call it a backdoor or remote-access trojan. The SOC alert's "CNCmachineRMS" wording comes from a network signature, and antivirus vendors use their own names, so the two need not match. |
| First submission to VirusTotal | 2026-10-04 01:36:14 UTC (three days after the capture date); first seen in the wild 2026-10-08 06:03:38 UTC; last analysis 2026-11-17 |
| PE compile timestamp | 2059-01-16 02:33:32 UTC. This is in the future, so it is forged or random and **cannot** be used to date the file. |
| Contacted domains (VirusTotal Relations) | `dns.google` only (0 of 92 detections, a legitimate Google service, created 2018-04-16). It is suspicious here only because of context. |
| Bundled files (VirusTotal Relations) | 15 items named like sections of the executable (`.tls`, `.buildid`, `.reloc`, `.pdata`, `.data` and others), each with 0 detections. They are parts of the file, not separate payloads. |
| Contacted IPs (VirusTotal) | No contacted-IP list was found in the screens checked (Relations tab and Behavior summary). The capture, not VirusTotal, is the evidence for the C2 connection. |

The sample was extracted from the capture and kept inside an analysis VM. It was never executed. Do not publish the file; share the hash only.

---

## 6. Findings

1. **EXE download over a non-standard port, using curl.** The host fetched a Windows program from `107.175.82.242` over TCP 9000 using plain HTTP. The request was `GET /wilow/runner_ilove.exe` with the header `User-Agent: curl/8.21.0` (frame 23091, 19:30:36.807 UTC). A curl user agent means a command-line tool or script made the request, not a web browser. That points to a script or command running on the host. The capture does not show what launched curl; endpoint logs would show the parent process.
2. **C2 over port 443 without real TLS.** Wireshark labels the `195.63.128.106:443` traffic as SSLv2 "Encrypted Data". There is no TLS Client Hello and no server name, so the traffic only looks like HTTPS.
3. **No DNS lookup for the C2.** The only name queried in the 188 to 198 s window was `dns.google`. The host reached the C2 directly by IP address.
4. **Possible DNS-over-HTTPS use.** The host connected to Google's public DNS over HTTPS right before contacting the C2. The session is genuine TLS and its Client Hello names `dns.google` (frame 24929, 19:30:44.083 UTC). It lasted only about 0.3 s, and the C2 connection started 1.3 ms after it closed. This is consistent with the malware looking up its C2 address over DoH, but the content is encrypted, so the purpose is **unconfirmed**. A browser configured to use Google secure DNS, or a connectivity check, would look similar. This was the **only** contact with Google DNS in the whole 40-minute capture: the filter `ip.addr == 8.8.4.4 || ip.addr == 8.8.8.8` shows exactly 40 packets, the same session as `tcp.port == 63724`. Software that was set up to use Google secure DNS would be expected to return to it repeatedly, so a single one-off session right after the download and just before the C2 points toward the malware. This supports the DoH idea. In addition, VirusTotal's Relations tab lists `dns.google` as the only domain this file contacted, so the sample itself talks to Google's DNS service when it runs in sandboxes. That makes it more likely that the malware, and not other software on the host, made the session. The lookup was encrypted and VirusTotal lists only the domain, so what was asked remains unknown and the finding stays **unconfirmed**.
5. **Single long session, mostly inbound.** The C2 conversation is one TCP session. About 434 kB went from the host to the server and about 13.6 MB came back (97% inbound). That fits further files or tools being delivered, but the content is encrypted, so the purpose is unconfirmed. The capture-wide I/O graph shows a large burst between about 190 and 200 s. The session then stayed open with no FIN or RST until the capture ended, about 37 minutes later. The last packets are bare ACKs with unchanged sequence numbers, so the connection was idle but still up.
6. **No lateral movement observed.** After 197 s the host sent 426 packets to only two internal addresses: the domain controller 10.10.1.10 (358 packets, ports such as 389, 135 and 445) and the broadcast address 10.10.1.255 (68 packets, Windows name and host announcements). No other internal host was contacted. VirusTotal tags include `spreader` and `calls-wmi`, but those describe capabilities seen elsewhere, not activity seen in this capture. In the reverse direction, no internal host other than the DC sent any traffic to 10.10.1.128 (the filter `ip.dst == 10.10.1.128 && ip.src == 10.10.1.0/24 && ip.src != 10.10.1.10` returned 0 packets). This covers the traffic in this one capture, so it shows no spread was *observed*, not that none occurred. The one Kerberos service ticket examined (frame 40417, 19:32:20 UTC) was for `ldap/WIN-LEKBU2OY51N.natureforce.com`, the domain controller's own LDAP service, which is routine for a domain-joined workstation.

---

## 7. Indicators of Compromise

| Type | Value | Context |
|------|-------|---------|
| IP:port | 107.175.82.242:9000 | Malware download server |
| IP:port | 195.63.128.106:443 | C2 server |
| SHA-256 | b789adce70c028a6d17be45ec34667aa95586350ee0c4057e75b138b1ad35061 | Downloaded executable |
| URL | hxxp://107.175.82[.]242:9000/wilow/runner_ilove.exe | Download URL (defanged) |
| User-Agent | curl/8.21.0 | Tool that made the download request |
| File name | runner_ilove.exe | Name seen in the download |
| Host | DESKTOP-4VGYQX7 / 10.10.1.128 | Infected workstation |
| Account | NATUREFORCE\bdiaz | Logged-in user on the infected host |

`dns.google` (8.8.4.4, 8.8.8.8) is a legitimate service and is not an indicator on its own. It is listed in the timeline for context only.

---

## 8. MITRE ATT&CK Mapping

| Technique | ID | Basis |
|-----------|----|-------|
| Ingress Tool Transfer | T1105 | EXE downloaded to the host |
| Non-Standard Port | T1571 | Download over TCP 9000 |
| Encrypted Channel | T1573 | C2 traffic on 443 that is not valid TLS |
| Dynamic Resolution (possible) | T1568 | One-off DoH session to `dns.google` right before C2 contact, with no other Google DNS use in the capture, and VirusTotal shows the sample contacting `dns.google`; **unconfirmed** |

Capabilities suggested by sandbox tags but **not observed** in this capture: sandbox evasion (T1497), WMI use (T1047), spreading.

---

## 9. Recommended Response

**Immediate**
- Isolate `10.10.1.128` from the network.
- Block `107.175.82.242` and `195.63.128.106` at the firewall and proxy.
- Reset the password for `bdiaz` and review domain controller logs for that account.

**Investigation**
- Search all hosts and firewall logs for connections to the two IPs and for the SHA-256.
- Preserve memory and disk from the host before wiping it.
- Check for lateral movement (SMB, WMI, RPC) from the host.

**Detection improvements**
- Alert on executable downloads over non-standard ports.
- Alert on `curl` (or other command-line) user agents downloading executables on workstations.
- Alert on workstations connecting to public DoH resolvers outside a browser.
- Alert on port 443 connections with no TLS handshake (for example with Suricata).
- Alert on new outbound connections to raw IP addresses shortly after a file download.

---

## 10. Limitations and Follow-Up

**Limitations**
- This is one capture. It shows what this host sent and received, so "no lateral movement observed" means none was seen here, not that none occurred.
- The C2 session is not valid TLS and its content is unreadable, so what the roughly 13.6 MB inbound transfer contained is unknown.
- The possible use of DNS-over-HTTPS to find the C2 is unconfirmed (finding 4).
- The malware family is unconfirmed, because antivirus vendors use different names.
- The sample was not executed or reverse engineered. Its behavior comes from the capture and from VirusTotal, whose results change over time (lookups dated 2026-11-27).
- No endpoint logs were available, so what launched `curl` is unknown.

**Follow-up**
- [x] Hashes verified on 2026-11-30: capture SHA-256 (`sha256sum`, matches Wireshark), MD5 and SHA-1 of the extracted file (match VirusTotal).
- [ ] Copy the imphash straight from VirusTotal's Details tab to be sure of every character.
- [x] Evidence screenshots added to `docs/` (PrtSc screenshots)
- [ ] Replace `docs/virustotal-detection.png` (a cropped phone photo) with a PrtSc screenshot of the Detection tab
- [ ] Optional: open the CAPE Sandbox and Yomi Hunter reports for their MITRE ATT&CK lists and any network section.
- [ ] If endpoint data is available: find the process that ran `curl` on 10.10.1.128 (for example Sysmon Event ID 1 with the parent process).

---

## Evidence Screenshots

Times are UTC.

**The infected host.** The first packet of the download connection (frame 23088, 19:30:36.732): a SYN from `10.10.1.128` (MAC `00:22:fb:ec:7e:e7`) to `107.175.82.242:9000`, followed by the handshake and the GET in frame 23091.

![The infected host and the start of the download](docs/victim.png)

**The hostname.** NBNS registrations from `10.10.1.128` naming `DESKTOP-4VGYQX7` and the NATUREFORCE domain, starting at 19:27:27.557 (frame 33). The packet details also show the capture's start: 14:27:27 local time is 19:27:27 UTC.

![NBNS registrations for DESKTOP-4VGYQX7](docs/hostname.png)

**The user and the Kerberos ticket.** The domain controller's reply in frame 40417: a ticket for user `bdiaz` in realm `NATUREFORCE.COM`, for the service `ldap/win-lekbu2oy51n.natureforce.com`, which is the controller's own LDAP service.

![Kerberos ticket for bdiaz](docs/kerberos-ticket.png)

**The download request.** Frame 23091: `GET /wilow/runner_ilove.exe` with `Host: 107.175.82.242:9000` and `User-Agent: curl/8.21.0`. Wireshark links the response to frame 24916.

![The download request](docs/get-request.png)

**The Google DNS session.** The host's short TLS session to 8.8.4.4 (victim port 63724). The Client Hello names `dns.google` (frame 24929, 19:30:44.083), and the whole session is 40 packets.

![TLS Client Hello with SNI dns.google](docs/dns-dnsgoogle.png)

**The start of the C2 connection.** A SYN to `195.63.128.106:443` at 19:30:44.329 (frame 24963). The data packets that follow are labelled SSLv2 "Encrypted Data" by Wireshark instead of showing a TLS handshake. The filter shows all 15,595 packets of the conversation.

![Start of the C2 connection](docs/c2-conversation.png)

**The busiest outside host.** Statistics > Endpoints for the whole capture. `195.63.128.106` appears in 15,595 packets (14 MB): it sent 10,197 packets (14 MB) and received 5,398 packets (434 kB).

![Endpoints list highlighting 195.63.128.106](docs/endpoints.png)

**VirusTotal, Behavior tab.** 41 of 60 vendors flag the file (last analysis 2026-11-17), with the behaviour tags and the six sandbox reports listed.

![VirusTotal Behavior tab](docs/virustotal-behavior.png)

**VirusTotal, Detection tab.** Popular threat label `trojan.capdoor/zusy`, with vendor names that include AsyncRAT, CapDoor and Zusy (lookup on 2026-11-27).

![VirusTotal Detection tab](docs/virustotal-detection.png)

---

## Appendix: Wireshark Filters Used

| Purpose | Filter |
|---------|--------|
| Find the victim | `ip.addr == 107.175.82.242 && tcp.port == 9000` |
| Find the user | `kerberos.CNameString && ip.addr == 10.10.1.128` |
| Find the hostname | `nbns && ip.addr == 10.10.1.128` |
| Busiest external hosts | Statistics > Endpoints > IPv4, sorted by packets |
| C2 conversation | `ip.addr == 195.63.128.106` |
| Connection endings | `tcp.flags.fin == 1 \|\| tcp.flags.reset == 1` |
| DNS before the C2 | `dns && frame.time_relative > 188 && frame.time_relative < 198` |
| The download request | `http.request && ip.dst == 107.175.82.242` |
| Google DNS session | `tcp.port == 63724`, and `ip.addr == 8.8.4.4 \|\| ip.addr == 8.8.8.8` |
| Lateral movement, outbound | `ip.src == 10.10.1.128 && ip.dst == 10.10.1.0/24 && frame.time_relative > 197` |
| Lateral movement, inbound | `ip.dst == 10.10.1.128 && ip.src == 10.10.1.0/24 && ip.src != 10.10.1.10` |
| Kerberos tickets | `kerberos`, then frame 40417 |
| Capture times | Statistics > Capture File Properties |

> Screenshots are in `docs/`. See `docs/README.md` for the list and for the two still to add.
