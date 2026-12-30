# Recorded facts about a stock Ubuntu 20.04 server

The decoy claims to be Ubuntu 20.04.6. These files are what that release says
about itself, so the emulator does not have to be written from memory.

| File | What it holds | Where it came from |
|---|---|---|
| `program_texts.json.gz` | For 1,271 programs: the output and exit status of running them with no arguments, `--help`, `--version`, `-V` and `-h`, and of the command lines in `tools/real_attacks/invocations.txt` | Each run once in a sandbox with no network, on the official Ubuntu 20.04 server root filesystem |
| `options.json.gz` | The options each program knows and what it says to one it does not, the same for bash's builtins, and `help` for each builtin | Each run with an unknown option in the same sandbox |
| `stock_files.json.gz` | The file tree outside the program directories: names, sizes, modes and link targets, with the text of most configuration files in `/etc` | The same filesystem |
| `stock_programs.txt.gz` | Names, sizes, modes and link targets in `/usr/bin`, `/usr/sbin` and `/usr/games` | The same filesystem |
| `libraries.json.gz` | The shared libraries `ldd` lists for the 770 programs that have any | `ldd` run on each in the same sandbox |
| `dpkg_status.gz` | The package database, `/var/lib/dpkg/status` | The same filesystem |
| `service_files.json.gz` | The files of the services a host may run (nginx, Apache, PHP, MySQL, vsftpd, ProFTPD, telnetd), with their entries in the package database: names, sizes, modes, link targets, and the text of configuration files, unit files and scripts | The distribution's packages, installed on a copy of the same filesystem |
| `package_lists.json.gz` | What `dpkg -L` lists for every package, and which files each has in `/var/lib/dpkg/info` | The same filesystem and copy |
| `apache_icons.tar.xz` | The icons Apache serves under `/icons/` | The `apache2-data` package |
| `command_not_found.txt.gz` | Which package provides which command (47,000 rows) | `/var/lib/command-not-found/commands.db` on the same filesystem |
| `php_functions.txt` | The names of PHP 7.4's own functions, so that an undefined one is told from one that is not imitated | The packaged `php7.4-cli` |
| `kernel_modules.txt.gz` | The files below `/lib/modules/RELEASE` and what `modinfo` says of each module, without signatures; the release is written `@` | The package `linux-modules-5.4.0-216-generic`; `tools/real_attacks/kernel_modules.py` |

Answers that describe the machine they ran on rather than the program (disks,
processors, sockets, sessions, dates) are left out: the decoy derives those
from its own identity. Rebuild everything with
`python -m tools.real_attacks.record --root ROOTFS`.

The texts are the programs' own and stay under those programs' licences.
