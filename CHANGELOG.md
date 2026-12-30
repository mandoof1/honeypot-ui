# Changelog

## Unreleased

- **The shell is rebuilt and held to a real Ubuntu 20.04.** One parser and
  one executor replace pattern matching on whole lines: pipes, redirections,
  loops, functions, substitutions, `awk`, `sed`, jobs and signals behave as
  bash's do. The disk, `/etc`, the package database and the usage texts of
  1,271 programs are recorded from the real release. 1,670 command lines with
  the real server's answers are part of the tests. Over SSH, answers to
  held-out lines of real attackers are consistent with a server for 98.6% of
  them, from 39.1%. That is measured one command at a time and without a
  terminal; `docs/evaluation/real-attacks` says what it leaves out.
- A session with a terminal behaves like one, over SSH and Telnet: line
  editing, history, tab completion, Ctrl-C, Ctrl-Z and jobs, `sudo` and `su`
  asking for a password, and `vi`, `nano`, `less`, `top` and `watch` on the
  whole screen. A password typed at such a prompt is reported as
  `credential_entered`.
- `wget`, `curl` and BusyBox's `wget` say what the real ones say, with or
  without a terminal, and follow their options for names, directories, logs,
  headers and `-w`. A bot used to be shown the progress bar that only a
  terminal gets.
- `busybox` has the 263 applets Ubuntu builds and no others. `tftp` and
  `ftpget` exist only there; the address is recorded even when the command is
  not found.
- Error text goes to standard error over SSH. It went to standard output,
  which any client could see.
- Files sent down the connection (`cat > x`, `tee`, `tar x`, `scp -t`) are
  kept as evidence, and still are when the connection drops half way. So is
  any file holding a visitor's text, however it was written, and a line that
  was typed but not finished (`unfinished_line`).
- A visitor who comes back from the same address finds the machine as they
  left it for `HONEYPOT_ACCEPTED_LOGIN_TTL`: files, accounts, passwords, SSH
  keys and scheduled jobs. Coming in with a key or a password planted earlier
  is reported (`returning_visitor`) and counts as persistence.
- A downloaded file holds something that fits its name, so that every program
  says the same about it. `crontab` and `/etc/cron.d` jobs run, the system
  logs and `/proc/uptime` follow the visitor, and history expansion (`!!`)
  and `htop` work.
- SFTP and `scp` answer as OpenSSH's do: modes, times, appending, renaming,
  and the messages for what is refused.
- What one visitor can use is bounded: memory and channels per connection,
  compressed data that expands, endless lines, and the disk
  (`HONEYPOT_CAPTURE_MAX_BYTES`, `HONEYPOT_UPLOAD_MAX_BYTES`).
- All connections of one address are on one machine while they are open: a
  second window sees the first one's files, jobs, services and terminals, and
  can end them. FTP shows `/srv/ftp` of that machine, and the web server sends
  what is in its web root and writes `access.log` there.
- One address can no longer take the engine's time from the others. Its
  shells share one turn, and each gives way after a few milliseconds: with 40
  endless loops from one address, the longest wait for a web page fell from
  18.9 s to 0.7 s.
- The password in the web application's `.env` and in the shell history opens
  a MySQL server with that application's tables. Queries, dumps, new users
  and a dropped database behave as on the real one, and what was done is
  still there at the next visit. Every statement is recorded.
- What a visitor stores in MySQL is kept as a database, not as a list of
  statements to repeat: coming back costs nothing, one visitor can store
  2 MiB and all together 32 MiB. `ALTER TABLE` and `RENAME TABLE` work.
- A host has the packages of the services it runs: `dpkg -l`, `dpkg -L`,
  `dpkg.log`, `/etc/nginx`, `/etc/apache2` and `/etc/php` are the real
  packages', Apache serves the distribution's start page and icons, and `php`
  runs small scripts.
- Each host has one to four accounts of its own. `/etc/passwd` used to list
  the names that brute-force lists try; such a name now exists only for the
  visitor who logged in with it.
- `/proc/<pid>` is complete for every process and refuses other users what
  the kernel refuses them. `/var/log` holds the rotated logs of the last days
  and weeks, with strangers' failed logins in `auth.log`.
- The shell's engine and the website's engine of the server deployment show
  one host: each knows what the other serves (`HONEYPOT_HOST_PROTOCOLS`), and
  changes below `/var/www` and the web server's `access.log` are shared
  through a small volume (`HONEYPOT_SHARED_DIR`).
- While the backend hangs, at most 48 MiB of finished sessions wait in memory;
  the rest wait on the disk, where all of them already were.
- What a file inside an archive talks to is reported for the archive and
  reaches the indicator feed. Padding, a corrupt member or a cut-off upload no
  longer hides the script beside it, and the report says how many files were
  not looked into. Patterns over a script's text take time in proportion to
  its length. A script that kills a miner is no longer called one.
- `deploy/node/bootstrap.sh` moves SSH on Ubuntu 24.04, where systemd holds
  the port, and checks that the new port answers before it goes on. The
  package names for Docker Compose are the ones Debian and Ubuntu use.
- `openssl enc` encrypts and decrypts, so a packed loader unpacks and is
  read. `zip`, `gzip -l`, `stty`, `time`, `nginx -T`, `apache2ctl -S`,
  `mysqldump`, `mysqladmin` and `snap` answer as the real ones do; `find` and
  `grep -r` cover the whole disk and say what they may not read; `dmesg`
  shows a full start of this machine.
- `curl` and `wget` follow redirects, ranges and compression work, and about
  thirty well-known sites answer as they do. Every other site used to be
  "Welcome to nginx!".
- A Telnet client that ignores the opening options is shown the login prompt
  after `HONEYPOT_TELNET_PATIENCE` seconds. It was shown nothing.
- Requests that exploit a web application (code injection, deserialisation,
  known vulnerable paths) are recognised as attacks and mapped to ATT&CK.
  They were classed as benign.
- Addresses and names that belong to everyday services are no longer
  reported as indicators, and are not in the CEF and STIX exports. The CEF
  header is escaped as the format asks.
- Passwords in commands and evidence are masked for accounts that may not
  read credentials.
- A program in Python, Perl, PHP or awk that needs something of the host is
  run again from the start with the answer. Each run is now told what the
  first was, also about files the program has changed since, so nothing is
  fetched, written or reported twice. Such a program is held to 96 MiB of
  growth as well as to its time.
- A session whose commands or uploads hold bytes that are no text is
  delivered. The backend used to refuse it for ever.
- The small PHP has functions, `switch`, `try`, files, `list()`, references
  and the real one's warnings and parse errors, checked against 28 programs
  run by the packaged PHP 7.4.
- Processes a visitor starts show the file they run from, their directory and
  their own number: `/proc/$!/exe`, `$PPID` in a script, `getppid()`.
- `/lib/modules`, `modinfo`, `modprobe`, `insmod`, `rmmod` and `lsmod` know
  the modules of Ubuntu's kernel. A module a visitor brings is refused.
  `strace` and `ltrace` are refused too, and `ptrace_scope` says why.
- Every host is a guest of KVM. Some claimed VMware or a cloud beside disks
  and drivers only KVM has.
- `chattr +a` lets a file grow and nothing else; `lsattr` shows both marks.
- `mysqlshow`, `SHOW TABLE STATUS`, `SHOW FULL COLUMNS`, `^` and division
  answer as MySQL's do.
- What a page, report or transcript leaves out of a long session is stated,
  and a payload's page lists the files analysed inside it.
- The volume the two engines of the server share is now two, each written by
  one engine and read-only for the other.
- `HONEYPOT_BANNER_ROTATION` is gone. Nothing read it.
- `crontab`, `dpkg`, `apt`, `date`, `kill` and `python -c`/`perl -e`
  one-liners are answered from the emulated host's own state. Nothing a
  visitor sends is executed.
- A connection opened from the shell (`/dev/tcp`) is reported to the backend
  as `outbound_connection_attempt`: evidence of a reverse shell, an indicator,
  and a line in the console.
- The rules recognise files received over the connection, programs run from
  unusual places, killed processes, shutdowns, deleted tools and software
  checks. Against sessions labelled by outside experts, pooled F1 on held-out
  campaigns rose from 0.68 to 0.79; for Defense Evasion alone it fell from
  0.41 to 0.38.
- The behaviour clusters use what a session did, not only how long it took.
  On real sessions the old ones put 97% in one group.
- A script fetched and handed to a shell is recognised however it is
  written, and an administrator's ordinary work is no longer shown as high
  severity.
- `independent_findings` counts each finding once.
- New: `tools/real_attacks`, `app.tools.eval_expert_tactics` and
  `app.tools.eval_behaviour`, with results in `docs/evaluation/real-attacks`.
- PostgreSQL refuses TLS versions older than 1.3
  (`ssl_min_protocol_version=TLSv1.3`). Plaintext connections were already
  rejected by `pg_hba.conf`, and every client already negotiated TLS 1.3.
- The dashboard image's two base images (`node:22-alpine` for the build,
  `caddy:2-alpine` for serving) are pinned by digest, so every image the
  server runs is now pinned.
- The console uses react-router-dom 7.18.7, past the advisories published
  for earlier 7.x releases (GHSA-2rq8-3rm6-2w8f, GHSA-qhgm-jj2j-75wj,
  GHSA-mjj8-rxh9-q8f5); `npm audit --omit=dev` reports nothing.
- The backend Dockerfile states why hadolint's DL3006 and DL3008 do not
  apply: the base image comes from a digest-pinned build argument, and gcc
  exists only in the build stage.
- The investigation report (PDF and Word) is rebuilt. Its cover carries a
  threat level gauge in the console's four colours (low green, medium
  yellow, high orange, critical red), a 0-100 threat index, the
  classification (TLP:AMBER, or TLP:RED for the administrator export), the
  report ID, when it was generated, how long it took, and a QR code with the
  report ID and the SHA-256 of the evidence snapshot. The level is the most
  severe session's console severity; the index places the report inside
  that level's band from six factors, each printed with its points.
- New front matter for review: document control, a transmittal memo (to,
  from, copy, subject), handling note, contents with page numbers and PDF
  bookmarks, and a review-and-approval table with signature lines. Names and
  addresses come from the new `REPORT_*` settings; the contact defaults to
  the requesting user's address.
- New sections: key metrics with charts (timeline, categories, protocols,
  sources, usernames, analysis-quality rates), ATT&CK tactic coverage,
  consolidated indicators, the narrative model's card read from the model
  server (file, quantization, parameters, context, runtime build),
  generation telemetry (tokens, tokens/s, model time), the validation gates
  with what each checked, the analysis modules as they stand on the
  selected sessions, methodology, limitations and a glossary. A final page
  records the time of each step: evidence snapshot, model queue, AI
  analysis, document rendering, and the total.
- Fixed in the report: the inventory's case and protocol columns wrapped a
  letter per line; timestamps were raw ISO strings; the page header showed
  the rendering time beside a different generation time; the report never
  said when the selection had been cut to the newest 100 sessions; Word
  left a blank page when a section ended at the bottom of a page.
- The console's report tray shows the threat level and the report ID as
  soon as the report is accepted.

- 1.0.0 is deployed on the reference server: the installer, the image
  builds, the migrations on the existing data and the firewall probe all
  passed on the first run, and the controlled end-to-end test stores sessions
  through the new ingest path.
- The first fingerprint comparison with the real daemons is recorded in
  `docs/evaluation/fingerprint/`. Checks that match: OpenSSH 26 of 38,
  telnetd 3 of 10, vsftpd 24 of 29, ProFTPD 17 of 29, Apache 58 of 86,
  nginx 82 of 86. The SSH algorithm lists match; the replies to a malformed
  client identification, random padding in unencrypted packets and the
  absence of a delay after a wrong password do not.
- The Telnet reference image lacked `/etc/services` and listened on nothing;
  the controlled test removed its engine before the web session was
  delivered. Both fixed.
- The differences that comparison found are fixed where they are the server's
  behaviour: the SSH decoy pads unencrypted packets with zeros, answers a
  malformed client identification and a bad first packet as OpenSSH does,
  advertises OpenSSH's signature algorithms and pauses after a wrong
  password; the Telnet decoy negotiates options, prints its banner, echoes
  and pauses as telnetd does; the FTP decoy's replies, limits and failed
  logins follow vsftpd and ProFTPD; HTTP/0.9 requests, `POST` to a static
  page and the 501 page follow Apache and nginx. Left as they are, on
  purpose: the decoy still lets a client in after a few wrong passwords, and
  it serves its own page rather than the distribution's default one.
- Measured again after those fixes, against the same real daemons: OpenSSH
  36 of 38, telnetd 9 of 10, vsftpd 29 of 29, ProFTPD 27 of 29, Apache 65 of
  86, nginx 86 of 86. What remains is the deliberate let-in after wrong
  passwords, the host's own name and address in two FTP replies and the
  Apache error pages, the size of the decoy's own page, and the order of
  methods in Apache's `Allow` header. Both runs are in
  `docs/evaluation/fingerprint/`.
- An SSH connection that leaves before trying to log in (a banner grab, a
  scanner's probe) is now recorded as a session. It used to leave nothing,
  which the controlled-traffic check showed.
- Backup, restore and key rotation have now been run on the reference
  server: a fresh backup restored into a throwaway database with matching
  row counts, a transcript that decrypts with the key from the same set, and
  the trained models; `rotate_key` re-sealed the 209 blobs written before
  binding existed.

## 1.0.0

The hardening pass before the system's first exposure to the internet. Up to
this release it has recorded only the team's own controlled test traffic.

Released 2026-11-11.

**What was verified, and what was not.** The engine, backend and console
test suites, the PostgreSQL-only tests, the migrations from an empty
database, the compose files and the firewall rules (with real connections in
network namespaces) run in CI on every push. Not verified: `install.sh`, the
image builds, backup and restore have not been run end to end since these
changes, because the reference server was offline when the release was cut;
the fingerprint comparison against real daemons has not been run; and the
system has still seen no traffic from the internet.

### Containment

- The host firewall now covers every bridge of the deployment, not only the
  decoy bridge: a container may answer connections and may not open one to
  the host or to another network, for IPv4 and IPv6. Before, an engine could
  reach every service the host listened on through its internal bridges.
- The rules are two nftables tables loaded in one transaction, checked
  against the Docker networks, re-checked every five minutes with an alert
  when they were missing, and tested with real connections in network
  namespaces (`deploy/server/tests/egress-netns-test.sh`).
- Engines can reach only the ingest service, which serves only the
  engine-facing routes (`API_ROLE=ingest`). The dashboard API is no longer
  on a network an engine shares in a way it can use.
- One ingest token per engine, bound to its node name, and a separate
  control token.
- Every service: no capabilities, `no-new-privileges`, read-only root,
  memory, process and log limits. The API image has no compiler and does not
  own its code. Postgres runs as its own user.

### Deployment and operations

- `install.sh` verifies what it starts: one git revision in every container,
  networks matching the firewall, and a connection test from inside the
  engines. It reloads the firewall instead of restarting Docker.
- `backend` and `ingest` are one build and are recreated together.
- The administrator's password is shown once and no longer stored.
- Backups include the models and the shop's source, can be encrypted and
  copied off the machine, and fail loudly; restore is one transaction;
  `restore-drill.sh` rehearses it.
- A host heartbeat pings an external dead man's switch while everything is
  healthy; failed host jobs raise dashboard alerts.
- Each model service has its own profile and is enabled only when its file
  is present and verified. GeoIP refreshes weekly.
- `deploy/node` rebuilt as a hardened sensor kit for a public VPS;
  `deploy/cowrie-baseline` added for the comparison with a stock Cowrie.
- The development stack binds to loopback and has no built-in token.
- The Render and Vercel files moved to `deploy/legacy`, unmaintained.

### Supply chain and CI

- Base images pinned by digest (Python, Postgres, llama.cpp);
  `scripts/pin-images.sh` for the rest and for updates.
- Python dependencies installed from hashed lock files
  (`scripts/lock-requirements.sh`); the spaCy model by URL and hash; the
  decision model and the GeoIP database checked against published checksums.
- CI: engine and backend tests on the locked dependencies, a Postgres job
  with migrations, the console checks, ruff, shellcheck, compose validation
  against the address plan, and report-only audit, lint and secret-scan jobs.
- `passlib` removed (unused). Version 1.0.0 in the console, API and engine.

### Backend security

- Per-node engine tokens (a token used for another node is refused), a
  control token, an ingest-only API role, and a body limit on the engine
  routes.
- Encryption-key rotation (`ENCRYPTION_KEY_PREVIOUS`,
  `python -m app.core.rotate_key`).
- `X-Forwarded-For` is read only from a trusted proxy.
- Sign-in limits per source address; a cap on one-time codes; sign-up and
  password reset answer 503 where no mail provider exists.
- An allowlist for the blocklist feed; an audit-log route.

### Engine

Safety of the engine itself:

- A pattern an attacker gives to the emulated `grep` is matched with a time
  budget instead of on the event loop without one; one command could freeze
  every decoy.
- What one session may hold in memory is bounded (stored output, transcript,
  uploads), with counters for what was cut; Telnet sessions free their files.
- A finished session is written to the spool before it is sent and removed
  on success. A session the backend refuses goes to a dead-letter directory
  after a few attempts instead of blocking every session behind it.
- Retention deletes captures only; it used to delete the host's identity
  file after seven days.
- The engine refuses to start on the published default token. Isolation
  checks test what they name, repeat, and travel in the heartbeat.

What is captured:

- `sh`, `bash`, pipe-to-shell and commands given by absolute path are run by
  the emulator and recorded as executions; they used to answer "command not
  found". Download URLs are parsed with their options.
- A password that was accepted once is accepted again from the same source,
  so a returning loader gets in. Commands are recorded before they are
  emulated.
- HTTP: refused requests (over-long lines, oversized bodies, bad chunking)
  are recorded, chunked bodies are decoded, and every request keeps its
  headers (credentials in them masked), so header-borne attacks are visible.
- Client fingerprints: SSH client version, HASSH and hasshServer, the Telnet
  option sequence, JA3 and JA4 from the TLS ClientHello, HTTP header order.
- SSH forwarding requests and connections refused by the rate limits are
  recorded.
- Honeytokens: per-deployment fake secrets planted in the decoy's files and
  its `/.env`; a login that uses one raises `honeytoken_used` on any protocol.
- An AI-agent canary in the shell and on the web decoy: bait only an
  automated assistant would act on; acting on it raises
  `ai_canary_triggered`.

How it looks to a client:

- The shell understands variables, command substitution, simple loops and
  the common forms of `awk`, `sed`, `grep`, `top`, `netstat` and `ss`. One
  seeded filesystem is shared by `ls`, `cat`, `cd` and SFTP, so listings are
  stable and listed files can be read. A terminal gets CRLF and control keys;
  a non-interactive command gets no banner or prompt.
- Values that were identical on every deployment now derive from the host
  identity. The SSH host-key algorithm order follows the imitated release.
- FTP speaks the dialect of the daemon its banner claims; listings, sizes
  and downloads agree; a client sees its own changes.
- HTTP answers `HEAD`, write methods and closes as the claimed server does,
  with its header order and stock pages. Reply jitter defaults to 1–6 ms and
  never changes a banner.
- The stock texts were written from knowledge of the real daemons and have
  not yet been compared with them; that comparison is what
  `tools/fingerprint_audit` is for.

### Analysis

- The rule layer sets a session's category. The flow classifier is advisory:
  it produced no attack verdict on any stored session, so its output is kept
  for study and decides nothing.
- Severity and alerts follow the evidence that set the category; they used
  to take the flow classifier's confidence in "benign".
- ATT&CK techniques are checked against a catalog built from the official
  bundle (version 20.1). An id that is not in it is shown as unverified and
  never counted; names and tactics come from the catalog.
- Rules read what a command does, not what it mentions; web signatures see
  URL-decoded input and request headers; matching is linear-time and the
  input is bounded. De-obfuscation covers more encodings.
- Both models read the same window of a transcript: its start, its end and
  every line the rules flagged, with omissions marked and delimiter
  look-alikes neutralised. Their findings can raise or escalate an alert,
  and disagreement with the rules is recorded.
- The anomaly detector flags nothing until it has been fitted on captured
  sessions (`python -m ml.fit_anomaly`, also scheduled); before that the
  console says "not calibrated". Clustering is fitted on a schedule, reloads
  when refitted, and back-fills stored sessions.
- Alerts group by source and category with every contributing session
  listed, and a later, more serious session updates the alert. A scanner's
  address quiets alerts only when the session also behaves like a scan.
- An address that only appears in typed text is stored as `referenced_ip`
  and never reaches the blocklist feed.
- Models load at start-up and the unused language pass is off, so the
  200 ms budget is no longer spent on loading.
- Tools: `eval_pipeline` and `label_sessions` (per-layer confusion matrices
  on labelled sessions), `eval_injection` (robustness of the model stages to
  padding and steering text), `export_dataset` (anonymised research export),
  `compare_cowrie` (comparison with a stock Cowrie log),
  `build_attack_catalog`, and `reanalyze --attack-catalog`. Evaluation
  outputs record the code revision.
- Not built: a classifier trained on the honeypot's own sessions. It needs
  labelled captured sessions, which do not exist yet.

### Console

- Session replay with timing, an ATT&CK matrix with a Navigator-layer
  download, trends over 7, 30 and 90 days, an audit-log viewer, blocking and
  unblocking an address, client fingerprints and signals on sessions and
  attacker profiles, saved searches, a light high-contrast theme, a
  presentation mode that masks secrets, and a UTC/local switch.
- A failed load no longer looks like "nothing there"; the open session
  refreshes; a stale response cannot overwrite a newer page.
- Each verdict is labelled with the layer that produced it, tactics are
  named, and nothing uncalibrated is shown as a probability.
- Sign-up and password reset are offered only where mail can be sent;
  signing out in one tab signs out the others; downloading a captured
  sample asks first.

### Found by an independent review of this release, and fixed in it

- Planted secrets and the canary token were derived from the host identity
  seed, which was 31 bits and could be recovered offline from one value the
  decoy prints. They now derive from a separate 256-bit secret
  (`HONEYPOT_DECOY_SECRET`); new identity seeds are 63 bits.
- The engine's cap on events could discard the canary, honeytoken and
  download events that alerts depend on; they now have their own allowance,
  and a planted login is noticed past the login-attempt cap.
- An engine that had not yet registered, or whose token was refused, sent
  its sessions to the dead-letter directory. They are now kept until it has
  registered again.
- One command line could hold the engine's event loop for seconds. A line
  now has a bounded share of it and yields between pipeline stages.
- Stored commands, transcripts and credentials were not bound to their row
  and column, so a blob moved to another column still opened. They are bound
  at ingest; `ENCRYPTION_REQUIRE_CONTEXT` refuses the unbound ones once
  older rows have been re-sealed.
- Payload analysis ran inside the ingest workers, next to a process holding
  every secret. It now runs only in the single-process dashboard API, which
  polls the queue; ingest mounts the models read-only.
- Model files are unpickled, and the analysis child could have replaced one.
  They are now signed with a key the child does not have and nothing unsigned
  is loaded (`python -m app.ai.provenance sign` for a model trained
  elsewhere).
- Alert folding under concurrent ingest workers could lose a count; list
  fingerprints were dropped at ingest; what the engine truncated was not
  stored; the evaluation tool could print a headline for a layer that
  answered few sessions.

The review did not reach everything: the firewall rules under a live Docker,
backup and restore, key rotation, and the SSH, Telnet and FTP emulators in
depth were not examined.

### Evaluation tools

- `tools/fingerprint_audit`: sends the same probes to a decoy and to the
  real daemon it imitates and reports what differs, for SSH, FTP, HTTP and
  Telnet.
- `tools/controlled_traffic`: produces labelled, controlled test traffic
  against a throwaway engine on loopback, for `eval_pipeline`.
- A first controlled check of the pipeline with it is recorded in
  `docs/evaluation/controlled/`: on about ninety labelled sessions of the
  team's own test traffic the rule layer stored 62% under their label; the
  three gaps that exposed (a guessed login, sensitive-path probes, a
  Shellshock header) were fixed, and a second run with a different seed
  gave 79%. The rest are mostly scan probes, which one session at a time
  cannot be told from an empty connection. It also showed that an SSH banner
  grab leaves no record at all, which is open.

### Documentation

- New: threat model, data handling, exposure runbook, evaluation plan,
  configuration reference, security policy, this changelog.
- Corrected: every claim found not to match the code or the evidence files,
  in the README, the deployment guides, the technical reference and the
  evaluation page. Figures with no evidence file were removed; each
  evaluation result now carries its threats to validity.
