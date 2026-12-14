# Screenshots

Evidence screenshots for the Natureforce incident report. The report in `../README.md` embeds all of them.

| File | What it shows |
|------|---------------|
| `victim.png` | The first packet of the download connection: SYN from 10.10.1.128 (MAC `00:22:fb:ec:7e:e7`) to 107.175.82.242:9000 |
| `hostname.png` | NBNS registrations naming `DESKTOP-4VGYQX7`, and the capture's UTC start time |
| `kerberos-ticket.png` | The Kerberos ticket for `bdiaz`, for `ldap/win-lekbu2oy51n.natureforce.com` |
| `get-request.png` | The download request: frame 23091, `GET /wilow/runner_ilove.exe`, `User-Agent: curl/8.21.0` |
| `dns-dnsgoogle.png` | The short TLS session to 8.8.4.4 with the Client Hello naming `dns.google` |
| `c2-conversation.png` | The start of the C2 connection to 195.63.128.106:443, shown as SSLv2 "Encrypted Data" |
| `endpoints.png` | Statistics > Endpoints: 195.63.128.106 in 15,595 packets (14 MB) |
| `virustotal-behavior.png` | VirusTotal Behavior tab: 41 of 60 vendors, tags, and sandbox reports |
| `virustotal-detection.png` | VirusTotal Detection tab: threat label and vendor names |

## Still to improve

| File | What to do |
|------|------------|
| `virustotal-detection.png` | This one is a cropped phone photo. Replace it with a PrtSc screenshot of the Detection tab, showing the threat label and the detection count. |

## Notes on taking screenshots

- Close extra windows and dialogs first, and keep file listings and personal folders out of the frame.
- Keep the filter bar and the selected packet visible so the screenshot explains itself.
