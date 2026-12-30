# Measuring the decoy against real attacks

[Back to the project overview](../../README.md) ·
[Results](../../docs/evaluation/real-attacks/README.md)

The decoy has never been exposed, but other people's honeypots have, and some
of them publish what they caught. These tools use those captures, and a real
Ubuntu 20.04, to answer one question: **when a real attacker's command
arrives, does the decoy answer the way the server it claims to be would?**

| Tool | What it does |
|---|---|
| `build.py` | Reads the public captures into one file of distinct attacks. |
| `parity.py` | Runs each distinct command line on real Ubuntu and on the decoy, and compares. `--ssh HOST:PORT` asks any other SSH honeypot instead. |
| `golden.py` | Runs the lines in `cases/` on real Ubuntu and stores the answers, which `honeypot/tests/test_golden.py` then holds the emulator to. |
| `oracle.py`, `internet.py` | The sandbox, what may run in it, and the servers it finds there. |
| `record.py` | Records what a stock Ubuntu says about itself into [`honeypot/core/recorded/`](../../honeypot/core/recorded/README.md). |
| `services.py` | The same for the services a host may run: installs their packages on a copy of the filesystem and records what they brought. |
| `php_answers.py` | Runs the programs in `cases/php` with the packaged PHP 7.4 and stores what they print, for `honeypot/tests/test_installed_services.py`. |
| `kernel_modules.py` | Records the file list and `modinfo` of Ubuntu's kernel modules package. |
| `sessions.py` | Turns the captures into sessions in the backend's format, for `app.tools.eval_behaviour`. |

## Safety

The captures are hostile text. Nothing here executes a program of an
attacker's, and nothing contacts an attacker's server:

- `oracle.refusal` allows only named programs and simple writes, and refuses
  every other line unseen. A line bash cannot parse only goes to `bash -n`.
- What is allowed runs in a bubblewrap sandbox with no network, no devices,
  its own process table and a throwaway overlay of the filesystem.
- `wget`, `curl` and `tftp` are allowed because of `internet.py`: servers
  inside the sandbox to which every name and address leads, and which answer
  every request with the same harmless script. The sandbox has no way out, and
  the rights needed to set this up are dropped before the line runs.
- A line may run a file it has downloaded, since that is the harmless script,
  but only where the line itself cannot have written into it.

## Data

None of it is in this repository. Fetch it yourself, keep it outside the
checkout, and mind the terms:

| Source | Contents | Terms |
|---|---|---|
| [CyberLab honeynet](https://zenodo.org/records/3687527) | Cowrie logs of about 50 nodes, May 2019 to February 2020 | CC BY 4.0 |
| Cowrie Honeypot TTY Sessions | 2,311 terminal recordings, April to July 2026 | CC0 |
| [CTU-HONEY-LLM-2](https://zenodo.org/records/21108705) | Commands sent to an LLM honeypot | CC BY 4.0 |
| LogPrécis supervised corpus | 359 sessions with expert ATT&CK labels | Labels CC BY 4.0; **the session text is under the HaaS terms and must not be redistributed** |
| Ubuntu 20.04 server root filesystem | The reference | Ubuntu's own licences |

## Running it

```sh
# Needs bubblewrap. ROOTFS is the unpacked Ubuntu 20.04 server filesystem.
python -m tools.real_attacks.build  --help
python -m tools.real_attacks.parity --attacks attacks.jsonl --root ROOTFS --out parity.json --show 20

# Another honeypot, asked over SSH. Give it no network: a honeypot may
# really fetch what the attackers' lines name.
python -m tools.real_attacks.parity --attacks attacks.jsonl --root ROOTFS --ssh 127.0.0.1:2222 --hostname svr04

# After changing or adding lines in cases/, or the recordings:
python -m tools.real_attacks.golden --help
python -m tools.real_attacks.record --root ROOTFS
```

## Rules

- **Three lines in ten are held out**, chosen by a hash. `--show` hides them,
  and `--held-out` shows them and spoils the split. Fix what the development
  lines show; report the held-out figure beside it.
- **Count attacks, not only sessions.** One botnet's script is nine sessions
  in ten. Figures are given both ways.
- **A line in `cases/` is written by hand**, never copied from a capture.
- `KNOWN` in `golden.py` lists the few lines whose answer rightly differs,
  each with its reason. It is not a place to park failures.
- **Nothing the sandbox cannot answer is counted.** A line about services or
  other state it lacks is "not comparable" when it says nothing there, and
  `agrees` rather than `same` when only its status and streams can be judged.
