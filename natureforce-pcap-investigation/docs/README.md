# Screenshots

Evidence screenshots for the Natureforce incident report. The report in `../README.md` embeds the first five.

| File | What it shows |
|------|---------------|
| `get-request.png` | The download request: frame 23091, `GET /wilow/runner_ilove.exe`, `User-Agent: curl/8.21.0` |
| `dns-dnsgoogle.png` | The short TLS session to 8.8.4.4 with the Client Hello naming `dns.google` |
| `c2-conversation.png` | The start of the C2 connection to 195.63.128.106:443, shown as SSLv2 "Encrypted Data" |
| `endpoints.png` | Statistics > Endpoints, with 195.63.128.106 as the busiest outside host |
| `virustotal-detection.png` | VirusTotal Detection tab with the threat label and vendor names |

## Still to add

| File | What it should show |
|------|---------------------|
| `victim.png` | The first packets to 107.175.82.242:9000, showing the infected host 10.10.1.128 and its MAC |
| `user-hostname.png` | The NBNS registration for `DESKTOP-4VGYQX7` and the Kerberos ticket reply for `bdiaz` |

## Notes on taking them

- The current images are cropped phone photos. Replace them with real screenshots (PrtSc in Kali) when you can.
- Before capturing, close extra windows and dialogs, and keep file listings and personal folders out of the frame.
