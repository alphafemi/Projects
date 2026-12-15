# Purpose of This Project

## What it is

A written investigation of a malware traffic exercise from Malware-Traffic-Analysis.net (the "Natureforce" exercise, dated 2026-10-01). Starting from two SOC alerts and a packet capture, I worked out what happened on one Windows workstation, when, and how sure I can be about each finding.

## Why I did it

My Wazuh home lab shows I can build detections. This project shows the other half of SOC work: starting from an alert, reading raw traffic, and writing up an incident that someone else can act on.

## Questions the report answers

- Which host was affected, and who was logged in?
- What was downloaded, from where, and how?
- Did the host connect to a command-and-control server, and for how long?
- Is there any sign the infection spread to other machines?
- What can be said with confidence, and what is still a guess?

## Skills it shows

- Packet analysis in Wireshark: display filters, Endpoints, Conversations, I/O graphs, following streams, reading hex.
- Identifying a victim host from NBNS and Kerberos traffic.
- Building a UTC timeline from packet times.
- Extracting a file from a capture and hashing it, then checking it against VirusTotal.
- Spotting unusual traffic: an executable over port 9000, a `curl` user agent, "encrypted" traffic on port 443 with no real TLS handshake, and a one-off Google DNS session just before the C2 contact.
- Writing indicators of compromise, ATT&CK mapping and recommended actions.
- Stating confidence honestly. Findings that are unconfirmed are labelled that way, and the limitations are listed.

## Safety and scope

- The malware sample was never executed or reverse engineered.
- All analysis was done inside a Kali Linux virtual machine.
- The `.exe` and the pcap are **not** in this repository. The report lists the file hashes, and the exercise can be downloaded from Malware-Traffic-Analysis.net (the zip password is on that site's "about" page).

## How to read this folder

| File | What it is |
|------|-----------|
| `README.md` | The full incident report: summary, timeline, findings, indicators, ATT&CK mapping, response, limitations |
| `PURPOSE.md` | This file |
| `docs/` | Screenshots used as evidence, with a list of any still to add |

## What I would do next

- Add network detection (for example Suricata) to my home lab and test it against traffic like this.
- Write a Wazuh rule for `curl.exe` downloading an executable, using Sysmon process-creation events.
- Run the sample in a controlled sandbox to see what the C2 session carried, if the exercise guidelines allow it.

## Credits

Exercise and capture: Malware-Traffic-Analysis.net. Tools: Wireshark and VirusTotal.
(https://malware-traffic-analysis.net/2026/10/01/index.html)
