"""What the packaged PHP 7.4 of Ubuntu 20.04 prints for the code in ``cases/php``.

The decoy does not run PHP: ``honeypot/core/mini_php.py`` works programs out by
itself, and ``honeypot/tests/test_installed_services.py`` holds it to what is
recorded here. Recording needs the layer ``services.py`` makes:

    python -m tools.real_attacks.php_answers --root ROOTFS --work WORK

The programs are ours and run without a network, in a file system that is
thrown away.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path

CASES = Path(__file__).parent / "cases" / "php"


def programs() -> list[str]:
    return (CASES / "code.txt").read_text(encoding="utf-8").rstrip("\n").split("\n====\n")


def is_file(code: str) -> bool:
    """Whether it is a script; the rest is given to ``php -r``."""
    return code.startswith(("<?php\n", "#!"))


def answer(root: Path, layer: Path, code: str) -> list:
    script = "cat > /tmp/t.php; php /tmp/t.php 2>&1" if is_file(code) else 'php -r "$1" 2>&1'
    done = subprocess.run([
        "unshare", "--user", "--map-root-user", "--map-auto", "--mount", "bwrap", "--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
        "--die-with-parent", "--new-session", "--hostname", "srv", "--overlay-src", str(root), "--overlay-src", str(layer / "upper"),
        "--tmp-overlay", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run", "--chdir", "/root", "--clearenv",
        "--setenv", "HOME", "/root", "--setenv", "PATH", "/usr/sbin:/usr/bin:/sbin:/bin", "sh", "-c", script, "sh", code],
        input=code.encode() if is_file(code) else b"", capture_output=True, timeout=60, check=False)
    return [done.returncode, done.stdout.decode("utf-8", "surrogateescape")]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, required=True, help="unpacked Ubuntu 20.04 server root filesystem")
    parser.add_argument("--work", type=Path, required=True, help="where services.py keeps its layers")
    args = parser.parse_args()
    root, layer = args.root.expanduser().resolve(), args.work.expanduser().resolve() / "run" / "php"
    found = {code: answer(root, layer, code) for code in programs()}
    (CASES / "answers.json").write_text(json.dumps(found, indent=1) + "\n", encoding="utf-8")
    print(f"{len(found)} programs")


if __name__ == "__main__":
    main()
