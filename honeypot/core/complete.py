"""What the Tab key offers: commands in first place, paths after that."""

from __future__ import annotations

import posixpath
import re

from honeypot.core.commands import _BUILTINS
from honeypot.core.shell_state import ShellState
from honeypot.core.shell_syntax import resolve_path
from honeypot.core.terminal import Choices
from honeypot.core.vfs import PROGRAMS, FsView

_KEYWORDS = ("case", "coproc", "do", "done", "elif", "else", "esac", "fi", "for", "function", "if", "in", "select",
             "then", "time", "until", "while")
_SPECIAL = re.compile(r"([\s'\"\\$&|;<>()*?\[\]{}!`#~])")
MAX_NAMES = 4000


def complete(shell: ShellState, username: str, is_root: bool, before: str) -> tuple[Choices, list[str]]:
    """The choices for the word that ends ``before``, and the names to list."""
    word = re.search(r"(?:\\.|[^\s;|&<>()'\"])*$", before).group()
    ahead = before[: len(before) - len(word)].rstrip()
    first = not ahead or ahead[-1] in ";|&(" or re.search(r"(?:^|[\s;|&])(?:sudo|then|do|else|exec|nohup|time)$", ahead)
    if word.startswith("$"):
        names = sorted(n for n in {*shell.variables, *shell.env, "HOME", "PATH", "PWD", "USER", "SHELL"}
                       if n.startswith(word[1:]))
        return Choices(word, [f"${n} " for n in names]), names
    if first and "/" not in word:
        names = sorted({n for n in (*PROGRAMS, *_BUILTINS, *_KEYWORDS, *shell.aliases, *shell.functions)
                        if n.startswith(word)})
        return Choices(word, [n + " " if len(names) == 1 else n for n in names]), names
    typed = re.sub(r"\\(.)", r"\1", word)
    folder, _slash, start = typed.rpartition("/")
    fs = FsView(shell, username, is_root)
    directory = resolve_path(shell.cwd, folder + "/" if folder or typed.startswith("/") else ".", shell.home)
    found = []
    if fs.is_dir(directory) and (is_root or fs.can_list(fs.lookup(directory))):
        only_folders = re.search(r"(?:^|[\s;|&])(?:cd|pushd|rmdir)$", ahead.split("|")[-1].strip().split(" ")[0] or "")
        for name, entry in fs.listdir(directory)[:MAX_NAMES]:
            if name.startswith(start) and (start or not name.startswith(".")):
                folderish = entry.kind == "dir" or entry.kind == "link" and fs.is_dir(posixpath.join(directory, name))
                if folderish or not only_folders:
                    found.append((name, folderish))
    head = word[: len(word) - len(_SPECIAL.sub(r"\\\1", start))] if start else word
    words = [head + _SPECIAL.sub(r"\\\1", n) + ("/" if d else " " if len(found) == 1 else "") for n, d in found]
    return Choices(word, words), [n + ("/" if d else "") for n, d in found]
