"""What is in ``/lib/modules`` of a server with Ubuntu's 5.4 kernel, and what ``modinfo`` says of it.

A container image has no kernel, so this comes from the package of one:

    python -m tools.real_attacks.kernel_modules --root ROOTFS --modules UNPACKED/lib/modules/5.4.0-216-generic

The root filesystem's own ``depmod`` and ``modinfo`` are run on it, without a
network and in a file system that is thrown away. The release is written as
``@``. Signatures are left out, as each build has others, and a module's
aliases when there are more than ``ALIASES``.
"""

from __future__ import annotations

import argparse
import gzip
import subprocess
from pathlib import Path

KEPT = Path(__file__).resolve().parents[2] / "honeypot" / "core" / "recorded" / "kernel_modules.txt.gz"
ALIASES = 40

_ASK = r"""
cd /lib/modules/$1 && depmod $1
find . -mindepth 1 -printf '%y %s %P\n' | LC_ALL=C sort -k3
echo ==
{ find . -name '*.ko' -printf '%f\n' | sed 's/\.ko$//'; sed 's/.*\///; s/\.ko$//' modules.builtin; } | LC_ALL=C sort -u | while read -r name; do
  modinfo -k $1 "$name" 2>/dev/null
  echo ==
done
"""


def cleaned(text: str) -> str:
    """One module's account, without its signature."""
    lines = [line for line in text.splitlines() if line and not line.startswith(("sig", "\t"))]
    aliases = [line for line in lines if line.startswith("alias:")]
    dropped = set(aliases) if len(aliases) > ALIASES else set()
    return "\n".join(line for line in lines if line not in dropped)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, required=True, help="unpacked Ubuntu 20.04 server root filesystem")
    parser.add_argument("--modules", type=Path, required=True, help="the directory of one release, from linux-modules-*-generic")
    args = parser.parse_args()
    root, modules = args.root.expanduser().resolve(), args.modules.expanduser().resolve()
    release = modules.name
    done = subprocess.run([
        "bwrap", "--unshare-all", "--die-with-parent", "--new-session", "--uid", "0", "--gid", "0", "--overlay-src", str(root), "--tmp-overlay", "/",
        "--overlay-src", str(modules), "--tmp-overlay", f"/usr/lib/modules/{release}", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
        "--chdir", "/root", "--clearenv", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "bash", "-c", _ASK, "bash", release],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=100, check=True)
    files, _line, accounts = done.stdout.replace(release, "@").partition("\n==\n")
    kept = [files, *(cleaned(text) for text in accounts.split("==\n") if text.strip())]
    KEPT.write_bytes(gzip.compress("\n==\n".join(kept).encode(), 9, mtime=0))
    print(f"{len(files.splitlines())} files, {len(kept) - 1} modules, {KEPT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
