# Tool Inventory — install method · version · source

Tool versions and installation methods for the deployment roles. The owning role and
`deployment/group_vars/all.yml` define the installed configuration.

Legend — **Method**: `apt` (Kali repo, pinned pkg=version) · `go` (`go install …@ver`) ·
`pipx` · `binary` (vendor release) · `git` (clone+build) · `nvm`.

## Recon / subdomain enumeration
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| subfinder | go | v2.14.0 | github.com/projectdiscovery/subfinder/v2 |
| amass | apt | 5.1.1-0kali1 | kali-rolling |
| assetfinder | go | v0.1.1 | github.com/tomnomnom/assetfinder |
| dnsx | go | v1.2.3 | github.com/projectdiscovery/dnsx |
| dnsrecon | apt | 1.3.1-3 | kali-rolling |
| dnsenum | apt | 1.3.2-1 | kali-rolling |
| fierce | apt | 1.6.0-2 | kali-rolling |
| theHarvester | apt | 4.10.1-0kali2 | kali-rolling (pkg `theharvester`) |
| recon-ng | apt | 5.1.2-2 | kali-rolling |
| spiderfoot | apt | 4.0-0kali5 | kali-rolling |

## HTTP probing / crawling / screenshot
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| httpx (ProjectDiscovery) | apt | 1.9.0-0kali2 | kali-rolling (pkg **`httpx-toolkit`**) |
| httpx (python lib CLI) | apt | 0.28.1-1 | kali-rolling (pkg `python3-httpx`) — *not* the PD scanner |
| katana | go | v1.6.1 | github.com/projectdiscovery/katana |
| hakrawler | go | v0.0.0-20241221204001-76152559a809 | github.com/hakluke/hakrawler |
| gau | go | v2.2.4 | github.com/lc/gau/v2 |
| waybackurls | go | v0.1.0 | github.com/tomnomnom/waybackurls |
| eyewitness | apt | 20230525.1+git20230720-0kali4 | kali-rolling (also ships geckodriver 0.33.0) |

## Content discovery / fuzzing
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| ffuf | apt | 2.1.0-1+b11 | kali-rolling |
| feroxbuster | apt | 2.13.1-0kali3 | kali-rolling |
| gobuster | apt | 3.8.2-1 | kali-rolling |
| dirsearch | pipx | 0.4.3.post1 | PyPI |
| dirb | apt | 2.22+dfsg-7 | kali-rolling |
| wfuzz | apt | 3.1.0-6 | kali-rolling |
| arjun | pipx | 2.2.7 | PyPI |

## Port scanning / network services
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| nmap | apt | 7.99+dfsg-1kali1 | kali-rolling |
| masscan | apt | 2:1.3.2+ds1-2 | kali-rolling |
| rustscan | apt | 2.3.0 | kali-rolling |
| enum4linux | apt | 0.9.1-0kali2 | kali-rolling |
| smbclient | apt | 2:4.24.3+dfsg-1 | kali-rolling (also provides `rpcclient`) |
| smbmap | apt | 1.10.7-1 | kali-rolling |
| rpcclient | apt | 2:4.24.3+dfsg-1 | kali-rolling (pkg `smbclient`) |
| nbtscan | apt | 1.7.2-3 | kali-rolling |
| ldapsearch | apt | 2.6.10+dfsg-1+b2 | kali-rolling (pkg `ldap-utils`) |
| onesixtyone | apt | 0.3.4-1 | kali-rolling |
| snmpwalk | apt | 5.9.5.2+dfsg-2.1+b1 | kali-rolling (pkg `snmp`) |
| snmp-check | apt | 1.9-0kali2 | kali-rolling (pkg `snmpcheck`) |
| ike-scan | apt | 1.9.5-2 | kali-rolling |

## Web fingerprint / scan
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| whatweb | apt | 0.6.4-1 | kali-rolling |
| nikto | apt | 1:2.6.0-0kali4 | kali-rolling |
| wpscan | apt | 3.8.28-0kali1 | kali-rolling |
| nuclei | apt | 3.8.0-0kali1 (engine v3.8.0) | kali-rolling |

## Web injection / exploitation
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| sqlmap | apt | 1.10.5-1 | kali-rolling |
| commix | apt | 4.1-0kali1 | kali-rolling |
| dalfox | go | v2.13.0 | github.com/hahwul/dalfox/v2 |
| crlfuzz | go | v1.4.1 | github.com/dwisiswant0/crlfuzz |
| jwt_tool | git + uv | 3bc7407 clone, venv `/opt/jwt_tool-venv` on uv python3.12 (pinned deps), PATH wrapper | github.com/ticarpi/jwt_tool (python3.14 configparser truncates its first-run config before `[argvals]`; release check removes such a config and decodes a token as the tools user) |
| corsy | git | 2985ae2 clone + PATH wrapper | github.com/s0md3v/Corsy (`cors` scanner; bare script repo, so pipx refuses it) |
| smuggler | git | 2be871e clone + PATH wrapper | github.com/defparam/smuggler (`smuggling` desync scanner) |
| h2csmuggler | git | 7ea573a clone + PATH wrapper + a Python 3.12 TLS patch | github.com/BishopFox/h2csmuggler. The `git_tools` role replaces the removed `ssl.wrap_socket` API with `SSLContext`, preserves the tool's certificate-verification policy, adds SNI and checks the patched connection function. |
| openredirex | git | 383aea0 clone + PATH wrapper | github.com/devanshbatham/OpenRedireX (`open-redirect` fuzzer; no PyPI distribution despite the name) |
| corscanner | pipx | 0.9.7 | PyPI `corscanner` (`cors` scanner; one URL at a time, no credential model) |
| php-filter-chains-oracle | git | b8105a9 clone + PATH wrapper | github.com/synacktiv/php_filter_chains_oracle_exploit (`file-inclusion` error-based blind read; release check leaks a file through a local `php -S` sink) |
| wrapwrap | git | 3884f3a clone + venv (`ten` 0.1.8) + PATH wrapper | github.com/ambionics/wrapwrap (`file-inclusion` prefix/suffix chain; no license file upstream; release check applies the chain with PHP) |
| gwtmap | git | 1e92122 clone + PATH wrapper | github.com/FSecureLABS/GWTMap (`google-web-toolkit` GWT-RPC method map; release check parses a served fixture permutation) |
| webcrack | npm | 2.16.0 into `/opt/webcrack-2.16.0`, wrapper on `/usr/bin/node` | npm `webcrack` (`mobile-app` deobfuscation; needs Node 22 or 24 — fails silently on Node 20; release check recovers a marker from an obfuscated fixture) |
| graphqler | git + uv | 8e87e41 clone, venv from upstream `uv.lock` on python3.12, read-only wrapper | github.com/omar2535/GraphQLer (`api-graphql-hunter`; the `graphqler` role's wrapper forces its shipped config and skips every mutation; release check counts mutations at a local fixture) |

## TLS / SSL
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| openssl | apt | 3.6.2-1 | kali-rolling |
| sslscan | apt | 2.1.5-1 | kali-rolling |
| sslyze | apt | 6.3.1-0kali1 | kali-rolling |

## Exploitation frameworks
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| metasploit (msfconsole/msfvenom) | apt | 6.4.133-0kali1 | kali-rolling |
| searchsploit | apt | 20260516-0kali1 | kali-rolling (pkg `exploitdb`) |

## Active Directory / Windows
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| netexec / nxc | apt | 1.5.1-0kali2 | kali-rolling (pkg `netexec`) |
| crackmapexec | — | not provisioned | `netexec` / `nxc` is provisioned for these operations |
| impacket suite (secretsdump/GetUserSPNs/…) | apt | 0.13.0+git20251120 / scripts 1.10 | kali-rolling (`python3-impacket`, `impacket-scripts`; Kali `impacket-*` names) |
| bloodhound-python | apt | 1.9.0-0kali1 | kali-rolling (pkg `bloodhound.py`) |
| certipy-ad | apt | 5.0.4-0kali3 | kali-rolling |
| responder | apt | 3.2.2.0-0kali1 | kali-rolling |
| evil-winrm | apt | 3.9-0kali2 | kali-rolling |
| mimikatz | apt | 2.2.0-git20220919-0kali1 | kali-rolling |
| pypykatz | apt | 0.6.13-0kali1 | kali-rolling (pkg `python3-pypykatz`) |

## Password attacks / cracking
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| hydra | apt | 9.7-1 | kali-rolling |
| medusa | apt | 2.3-3 | kali-rolling |
| patator | apt | 1.1.0-1 | kali-rolling |
| john | apt | 1.9.0-Jumbo-1+git20211102-0kali10 | kali-rolling |
| hashcat | apt | 7.1.2+ds1-4 | kali-rolling |
| pocl-opencl-icd | apt | 7.1-9 | kali-rolling (hashcat's CPU OpenCL platform; without it hashcat exits 255 having cracked nothing) |
| ophcrack | apt | 3.8.0-4 | kali-rolling |
| hashid | apt | 3.1.4-5 | kali-rolling |
| hash-identifier | apt | 1.2+git20180314-0kali3 | kali-rolling |
| cewl | apt | 6.2.1-1 | kali-rolling |
| crunch | apt | 3.6-3.1 | kali-rolling |

## Secrets / source review
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| trufflehog | binary | 3.95.3 | release tarball (sha256) → `/opt/trufflehog-3.95.3`; `/usr/local/bin/trufflehog` wrapper adds `--no-update` (its self-updater exits 1 for the tools user); release check scans a planted key as that user |
| gitleaks | go | v8.30.1 | github.com/zricethezav/gitleaks/v8 |
| semgrep | pipx | 1.163.0 | PyPI |
| bandit | pipx | 1.9.4 | PyPI |

## OSINT — people / email / username
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| holehe | pipx | 1.61 | PyPI |
| sherlock | pipx | 0.16.0 | PyPI (pkg `sherlock-project`) |
| maigret | pipx | 0.6.1 | PyPI |
| exiftool | apt | 13.55+dfsg-1 | kali-rolling (pkg `libimage-exiftool-perl`) |

## OSINT — breach / search engines / dark web
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| h8mail | pipx | 2.5.6 | PyPI |
| shodan | apt | 1.31.0-2 | kali-rolling (pkg `python3-shodan`) |
| censys | apt | 2.2.19-2 | kali-rolling (pkg `python3-censys`) |
| onionsearch | pipx | 1.3 | PyPI |
| tor | apt | 0.4.9.8-1 | kali-rolling |
| torsocks | apt | 2.5.0-6 | kali-rolling |

## Subdomain takeover / OOB
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| subzy | go | v1.2.1 | github.com/PentestPad/subzy |
| interactsh-client | go | v1.3.1 | github.com/projectdiscovery/interactsh |

## Proxies / intercept
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| Burp Suite | apt | 2026.3.2-0kali1 | kali-rolling (pkg `burpsuite`) |
| OWASP ZAP | apt | 2.17.0-0kali1 | kali-rolling (pkg `zaproxy`) |
| mitmproxy | apt | 12.2.3-0kali2 | kali-rolling |
| proxychains / proxychains4 | apt | 4.17-3.1 | kali-rolling (pkg `proxychains4`) |

## Anonymity / egress
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| protonvpn | apt | 1.0.1-1 | kali-rolling (pkg `proton-vpn-cli`) |
| openvpn | apt | 2.7.3-1 | kali-rolling |
| torghostng | git | vendor installer → /usr/bin/torghostng | github.com/SusmithKrishnan/torghostng |

## Pipeline / utility helpers
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| gf | go | v0.0.0-20200618134122-dcd4c361f9f5 | github.com/tomnomnom/gf |
| gf patterns | git (`go_tools`) | f686f06 → `~/.gf/*.json` | github.com/1ndianl33t/Gf-Patterns (MIT; idor/ssrf/sqli/redirect and more — gf ships none) |
| qsreplace | go | v0.0.3 | github.com/tomnomnom/qsreplace |
| anew | go | v0.1.1 | github.com/tomnomnom/anew |
| unfurl | go | v0.4.3 | github.com/tomnomnom/unfurl |
| notify (extra, not in list) | go | v1.0.7 | github.com/projectdiscovery/notify |

## Containers / runtimes
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| docker | apt | 28.5.2+dfsg4-2 | kali-rolling (pkg `docker-cli` + `docker.io` — client AND daemon) |
| gettext-base (envsubst) | apt | 0.26-1 | kali-rolling |
| chromium | apt | 148.0.7778.178-1 | kali-rolling |
| chromedriver | apt | 148.0.7778.178-1 | kali-rolling (pkg `chromium-driver`) — **matches chromium** |
| geckodriver | apt | 0.33.0 | kali-rolling (bundled in `eyewitness`) |
| node | nvm | v20.20.2 | nvm |
| python3 | apt | 3.13.12 | kali-rolling |
| go | apt | 1.26.3 | kali-rolling (`golang-go` 2:1.26~1) |
| ruby | apt | 3.3.8 | kali-rolling (`ruby` 1:3.3) |
| php | apt | 8.4.21 | kali-rolling (`php8.4-cli`) |
| java | apt | OpenJDK 25.0.3 (+ openjdk-21 21.0.11) | kali-rolling (`default-jre`) |

## Durable backup — provisioned by the PROJECT layer, not by site.yml
`site.yml` covers the OS and the security toolchain only, so these two are owned by the
`dast_backup` role (`deployment/roles/dast_backup`, applied by
`bootstrap.yml` on a workstation and by `site.yml` on the gateway host). They are listed here so
an inventory reconcile recognises them as managed elsewhere rather than as unmanaged drift.

| Tool | Method | Version | Source |
|------|--------|---------|--------|
| restic | apt (role `dast_backup`) | 0.19.1-1 | kali-rolling — the backup mechanism |
| rclone | apt (role `dast_backup`) | 1.69.3+dfsg-3 | kali-rolling — transport only (`rclone serve restic --stdio`) |

## Additional tool dependencies and compatibility

The owning roles install these dependencies and compatibility settings for scanner operations.

| Tool | Method | Source | Why it is here |
|------|--------|--------|----------------|
| `httpx` → `httpx-toolkit` | apt + symlink (`apt_tools`) | kali-rolling | Resolve the ProjectDiscovery prober through the `httpx` command instead of the unrelated Python library CLI. |
| libpostal-data | apt (`apt_tools`) | kali-rolling | Data dependency for the packaged amass wrapper. |
| seclists, wordlists | apt (`apt_tools`) | kali-rolling | Provide the scanner wordlist paths; decompress the packaged `rockyou.txt`. |
| testssl.sh | apt (`apt_tools`) | kali-rolling | The package installs the binary as `testssl`; the skills now call that name. |
| redis-tools, mosquitto-clients, swaks, ssh-audit | apt (`apt_tools`) | kali-rolling | Service clients: `redis-cli`, `mosquitto_sub`, `swaks`, `ssh-audit`. |
| poppler-utils, pandoc, skopeo | apt (`apt_tools`) | kali-rolling | `pdftotext`/`pdfinfo` for the PDF-render checks, pandoc for LaTeX injection, skopeo for image inspection in dependency confusion. |
| maven, phpggc | apt (`apt_tools`) | kali-rolling | Building a gadget PoC for the Java and PHP deserialization checks. |
| apktool, jadx, aapt, androguard, adb, radare2 | apt (`apt_tools`) | kali-rolling | APK analysis and Android device interaction. |
| cloud-enum, enum4linux-ng, massdns | apt (`apt_tools`) | kali-rolling | Named directly by the cloud, AD and subdomain checks. |
| git-dumper | pipx (`pipx_tools`) | PyPI | Exposed `.git` → source, for `secrets` and `source-review`. |
| apksigner, zipalign | apt (`apt_tools`) | kali-rolling | Align and re-sign an apktool-rebuilt APK for `mobile-app` (API 30+ needs 4-byte alignment); the role aligns, signs and verifies a throwaway APK. |
| uv | binary (`uv` role) | checksum-pinned release | Provides python3.12 to `plormber` and `graphqler`, whose dependencies stop at cp312. |
| setuptools<81 → dirsearch | pipx inject (`pipx_tools`) | PyPI | Retain `pkg_resources`, which dirsearch imports and setuptools 81 removed. |
| Playwright venv | venv + pip (`browser`) | PyPI 1.55.0 | `~/.dast-browser-venv`, driving apt Chromium through `executable_path` with a matching Python/Node Playwright distribution. |
| interactsh-client config | file (`go_tools`) | — | Select the configured callback server explicitly. |

## Added for fresh hosts (were hand-installed on the first production host)
| Tool | Method | Version | Source |
|------|--------|---------|--------|
| gh | apt (GitHub's signed repo, keyring pinned by sha256 in `group_vars/all.yml`) | repository current | cli.github.com/packages |
| gdb | apt | kali-rolling | kali-rolling |

## Tools the check corpus invokes (versions in `group_vars/all.yml` and the role vars)
Everything that is not an apt package lives under `/opt` (or the tools user's home); `/usr/local/bin`
carries only wrappers and links. Every entry has a release check in its role that runs the tool.

| Tool | Method | Version | Lands on disk | Source / integrity |
|------|--------|---------|---------------|--------------------|
| xsstrike, joomscan, dotdotpwn, routersploit, gvm-cli | apt (`apt_tools`) | 3.1.6-0kali1 / 0.0.7-0kali2 / 3.0.2-0kali4 / 3.4.7-0kali3 / gvm-tools 25.4.6-1 | /usr (apt) | kali-rolling, signed |
| ffmpeg/ffprobe, rsvg-convert, prips | apt (`apt_tools`) | 7:9.1-3 / librsvg2-bin 2.63.4+dfsg-4 / 1.4.0-1 | /usr (apt) | kali-rolling, signed |
| tesseract (+ English model) | apt (`apt_tools`) | tesseract-ocr 5.5.4-1, tesseract-ocr-eng 1:4.1.0-2 | /usr (apt) | kali-rolling, signed |
| pyinstxtractor (+ `pyinstxtractor.py` link) | apt (`apt_tools`) | 2026.07-0kali1 | /usr (apt) | kali-rolling, signed |
| php8.4-xml (XSLTProcessor) | apt (`apt_tools`) | = `ver_php_cli` | /usr (apt) | kali-rolling, signed |
| Saxon-HE (`saxon` wrapper) | apt (`apt_tools`) | libsaxonhe-java 9.9.1.5+dfsg-1 | /usr/share/java (apt) | kali-rolling, signed |
| Rscript + rmarkdown | apt (`apt_tools`) | r-base-core 4.6.2-2, r-cran-rmarkdown 2.32+dfsg-1 | /usr (apt) | kali-rolling, signed |
| SNMP MIBs | apt (`apt_tools`) + `snmp.conf` `mibs :` commented out | snmp-mibs-downloader 1.8 | /var/lib/mibs (apt postinst download) | kali non-free, signed; MIB text over TLS |
| arp-scan, dumpcap | apt (`apt_tools`) + `capabilities` | repository current | /usr (apt) | kali-rolling, signed |
| shortscan, actionlint, poutine, hakoriginfinder | go (`go_tools`) | v0.9.2 / v1.7.12 / v1.1.7 / pseudo-version 837a771 | ~/go/bin | Go checksum DB |
| octoscan | binary (`binary_tools`; its go.mod has a `replace`, which `go install` refuses) | v0.1.7 | /opt/octoscan-v0.1.7, link /usr/local/bin/octoscan | GitHub asset sha256 |
| wpprobe DB | `go_tools`, only with a `wordfence-api-key` store entry | live | ~/.config/wpprobe | Wordfence API (TLS) |
| gixy-ng, creds, PyRIT (+ `pyrit-python`), zizmor, gato-x | pipx (`pipx_tools`) | 0.2.71 / 0.5.4.0 / 1.2.1 / 1.33.1 / 1.4.0 | ~/.local/share/pipx | PyPI |
| droopescan, Neto | pipx on uv python3.11 (`pipx_tools`) | 1.45.1 / 0.6.2 | ~/.local/share/pipx | PyPI |
| DonPAPI | pipx on uv python3.12 (`pipx_tools`; dploot pins lxml 4.9.3, wheels only through cp312) + `setuptools<81` inject | 2.0.1 | ~/.local/share/pipx | PyPI |
| uv-managed CPython 3.11, 3.12 | `uv` role | resolved by uv 0.12.20 | /opt/uv-python | python-build-standalone, uv-verified |
| kr (kiterunner) + `.kite` corpora + apiroutes-260227 | binary (`binary_tools`) | 1.0.2 | /opt/kiterunner-1.0.2 (`/opt/kiterunner` link), ~/.cache/kiterunner | sha256 (release checksums; corpora self-computed) |
| snyk | binary (`binary_tools`) | 1.1310.0 | /opt/snyk-1.1310.0 | vendor sha256; needs operator `SNYK_TOKEN` |
| augustus, sj, dive, surf | binary (`binary_tools`) | 0.17.1 / 2.8.4 / 0.13.1 / 0.0.5 | /opt/<name>-<ver> | sha256 (surf self-computed) |
| jndi-injection-exploit, gadgetprobe, jboss-cli.sh | jar + `java -jar` wrapper (`binary_tools`) | 1.0 / 1.0 / wildfly-cli 34.0.1.Final | /opt/*.jar | sha256 (self-computed; wildfly matches Maven sha1) |
| dotnet (pack / nuget push) | vendor tarball (`binary_tools`) | SDK 10.0.405 | /opt/dotnet-10.0.405 | Microsoft-published sha512 |
| Eclipse MAT (`mat-parse-heap`) | vendor zip (`binary_tools`) | 1.16.1.20250109 | /opt/eclipse-mat-1.16.1.20250109 | eclipse.org sha512 |
| ART (`art-python`) | venv on uv python3.12 (`binary_tools`) | 1.20.1 | /opt/art-py3.12-venv | PyPI |
| surnet/alpine-wkhtmltopdf:3.20.0-0.12.6-small | docker pull by digest (`binary_tools`) | sha256:1cc4a5a5… | /var/lib/docker | registry digest |
| retire (+ local jsrepository-v5.json), pp-finder, promptfoo, wscat | npm (`git_tools`) | 6.1.3 / 2.0.1 / 0.128.0 / 6.1.0 | /opt/<name>-<ver> | npm sha512 integrity |
| depfuzzer, tplmap, promptmap, sjet | git (`git_tools`) | 4fbf3c5 / 616b0e5 (uv py3.11) / 432e072 (uv py3.12) / dd2a4e6 (jython) | /opt/<repo>, /opt/<repo>-venv | pinned commit + pinned deps |
| magic-hashes, Loose-Compare-Tables | git (`git_tools`), read-only data | 3156a9d / 1193db4 | /opt/magic-hashes, /opt/Loose-Compare-Tables | pinned commit |
| SSRFmap loot dir | `git_tools` | — | /opt/ssrfmap/loot (tools user, 0750) | — |
| Playwright ffmpeg | `browser` | revision 1011 | ~/.cache/ms-playwright/ffmpeg-1011 | sha256 (self-computed) |
| selenium | pip into `~/.dast-browser-venv` (`browser`) | 4.55.0 | tools home | PyPI; Selenium Manager offline |
| dast-chromium-cdp (nuclei `-headless -cdpe`) | file (`browser`) | — | /usr/local/bin wrapper, ~/.cache/dast-chromium-cdp | sandboxed apt Chromium; `~/.cache/rod/browser` root-owned 0555 |
