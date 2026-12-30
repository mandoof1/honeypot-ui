"""Programs that take over the screen: ``vi``, ``nano``, ``less``, ``top``.

Enough of each for a visitor to do what they opened it for — write a script,
change a line, page through a file and leave — with the screen a real one
draws. What is typed into an editor and saved is captured like any other file
they write, and until now was the one way to write one that was not.
"""

from __future__ import annotations

import re
import time
from typing import TYPE_CHECKING, Optional

from honeypot.core import hostfacts, htop, streams
from honeypot.core.program_texts import recorded
from honeypot.core.shell_syntax import resolve_path
from honeypot.core.streams import err

if TYPE_CHECKING:
    from honeypot.core.modes import ModeHandler, _Line

Answer = tuple[str, int]
MAX_LINES = 5000
MAX_WIDTH = 4096
ENTER, LEAVE = "\x1b[?1049h\x1b[H\x1b[2J", "\x1b[?1049l"
_UP, _DOWN, _RIGHT, _LEFT = ("\x1b[A", "\x1bOA"), ("\x1b[B", "\x1bOB"), ("\x1b[C", "\x1bOC"), ("\x1b[D", "\x1bOD")
_HOME, _END = ("\x1b[H", "\x1b[1~", "\x1bOH"), ("\x1b[F", "\x1b[4~", "\x1bOF")
_PAGE_UP, _PAGE_DOWN, _DELETE = ("\x1b[5~",), ("\x1b[6~",), ("\x1b[3~",)


class Page:
    """The text being edited, the cursor in it and the part that is shown."""

    def __init__(self, text: str, columns: int, rows: int) -> None:
        self.lines = text.split("\n")[:MAX_LINES] or [""]
        if len(self.lines) > 1 and not self.lines[-1]:
            self.lines.pop()
        self.x = self.y = self.top = 0
        self.columns, self.rows = columns, rows
        self.changed = False

    def text(self) -> str:
        return "\n".join(self.lines) + "\n" if self.lines != [""] else ""

    def clamp(self, past_end: bool = True) -> None:
        self.y = max(0, min(self.y, len(self.lines) - 1))
        self.x = max(0, min(self.x, len(self.lines[self.y]) - (0 if past_end else 1)))
        self.top = min(self.top, self.y) if self.y < self.top + self.rows else self.y - self.rows + 1

    def insert(self, char: str) -> None:
        line = self.lines[self.y]
        if char == "\n":
            if len(self.lines) < MAX_LINES:
                self.lines[self.y:self.y + 1] = [line[: self.x], line[self.x:]]
                self.y, self.x = self.y + 1, 0
        elif len(line) < MAX_WIDTH:
            self.lines[self.y] = line[: self.x] + char + line[self.x:]
            self.x += 1
        self.changed = True

    def backspace(self) -> None:
        line = self.lines[self.y]
        if self.x:
            self.lines[self.y] = line[: self.x - 1] + line[self.x:]
            self.x -= 1
        elif self.y:
            self.y -= 1
            self.x = len(self.lines[self.y])
            self.lines[self.y: self.y + 2] = [self.lines[self.y] + line]
        self.changed = True

    def delete(self) -> None:
        line = self.lines[self.y]
        if self.x < len(line):
            self.lines[self.y] = line[: self.x] + line[self.x + 1:]
        elif self.y + 1 < len(self.lines):
            self.lines[self.y: self.y + 2] = [line + self.lines[self.y + 1]]
        self.changed = True

    def move(self, key: str) -> bool:
        """Follow a cursor key; False when it is some other key."""
        for keys, across, down in ((_UP, 0, -1), (_DOWN, 0, 1), (_LEFT, -1, 0), (_RIGHT, 1, 0),
                                   (_PAGE_UP, 0, 2 - self.rows), (_PAGE_DOWN, 0, self.rows - 2)):
            if key in keys:
                self.x, self.y = self.x + across, self.y + down
                return True
        if key in _HOME:
            self.x = 0
        elif key in _END:
            self.x = len(self.lines[self.y])
        else:
            return False
        return True

    def shown(self, filler: str) -> str:
        """The text area, drawn from the top left corner."""
        out = []
        for row in range(self.rows):
            number = self.top + row
            text = self.lines[number].expandtabs(8)[: self.columns] if number < len(self.lines) else filler
            out.append("".join(c if c.isprintable() else "?" for c in text) + "\x1b[K")
        return "\x1b[H" + "\n".join(out)

    def cursor(self, offset: int = 0) -> str:
        across = len(self.lines[self.y][: self.x].expandtabs(8))
        return f"\x1b[{self.y - self.top + 1 + offset};{min(across, self.columns - 1) + 1}H"


async def typing(tty, page: Page) -> None:
    """Take the plain text of a paste in one go, without drawing each key."""
    while tty.typed_ahead:
        key = await tty.key()
        if key in ("\r", "\n"):
            page.insert("\n")
        elif key == "\t" or len(key) == 1 and key >= " " and key != "\x7f":
            page.insert(key)
        else:
            tty.put_back(key)
            break
        page.clamp()


def _load(line: "_Line", name: str) -> tuple[Optional[str], str, str]:
    """A file for an editor: (its text, its path, what is wrong with it)."""
    path = resolve_path(line.shell.cwd, name, line.shell.home)
    entry = line.fs.lookup(path)
    if entry is None:
        return None, path, ""
    if entry.kind == "dir":
        return None, path, "dir"
    data = line.fs.read(path, 1 << 20)
    return (None, path, "denied") if data is None else (data.decode("utf-8", "surrogateescape"), path, "")


def _save(handler: "ModeHandler", line: "_Line", path: str, text: str, program: str) -> str:
    """Write the text out; why not, or ``""``."""
    reason = handler._cannot_write(line, path)
    if not reason:
        line.data.update(given=True, by=program)
        handler._store(line, path, text.encode("utf-8", "surrogateescape"), False)
    return reason


def without_terminal(line: "_Line", base: str, args: list[str]) -> Answer:
    """An editor started where there is no terminal, as by ``ssh host vim x``."""
    if base in ("nano", "pico", "editor"):
        return err("Error opening terminal: unknown.\n"), 1
    names = [a for a in args if not a.startswith(("-", "+"))]
    if not names and not args:
        known = recorded("vim")
        if known is not None:
            return known
    name = names[0] if names else ""
    text, _path, wrong = _load(line, name) if name else (None, "", "")
    warnings = err("Vim: Warning: Output is not to a terminal\nVim: Warning: Input is not from a terminal\n")
    screen = "\x1b[m\x1b[m\x1b[0m\x1b[H\x1b[2J"
    if any(a in ("+q", "+q!", "+wq", "+x") for a in args):
        return f"{warnings}{screen}\x1b[24;1H\x1b[24;1H", 0
    lines = (text or "").split("\n")[:23] if text else []
    if lines and not lines[-1]:
        lines.pop()
    read_only = " [readonly]" if base == "view" or "-R" in args else ""
    size = len((text or "").encode("utf-8", "surrogateescape"))
    what = (f'"{name}" is a directory' if wrong == "dir" else f'"{name}" [Permission Denied]' if wrong else "" if not name else
            f'"{name}" [New File]' if text is None else f'"{name}"{read_only} {(text or "").count(chr(10))}L, {size}C')
    first = len(lines) + 1 if lines else 2
    body = ("\x1b[1;1H" + "\r\n".join(part[:80] for part in lines) + "\r\n\x1b[1m\x1b[34m" if lines else "\x1b[2;1H\x1b[1m\x1b[34m")
    tildes = [f"~{' ' * 79}" for _row in range(first, 24)]
    body += "".join(tilde if row == first else f"\x1b[{row};1H{tilde}" for row, tilde in enumerate(tildes, first))
    where = "1,1\x1b[11C" if lines else "0,0-1\x1b[9C"
    ending = "Vim: Error reading input, exiting...\nVim: Finished.\n\x1b[24;1H\r\n"
    more = f"{len(names)} files to edit\n" if len(names) > 1 else ""
    return f"{warnings}{screen}\x1b[24;1H{what}{body}\x1b[0m\x1b[24;63H{where}All\x1b[1;1H\x1b[24;1H{ending}{more}", 1


async def edit(handler: "ModeHandler", line: "_Line", base: str, args: list[str]) -> Answer:
    names = [a for a in args if not a.startswith(("-", "+"))]
    if base in ("nano", "pico"):
        await _nano(handler, line, names[0] if names else "")
    else:
        await _vi(handler, line, names[0] if names else "", base == "view" or "-R" in args)
    return "", 0


async def _vi(handler: "ModeHandler", line: "_Line", name: str, read_only: bool) -> None:
    tty = line.tty
    columns, rows = tty.size()
    text, path, wrong = _load(line, name) if name else (None, "", "")
    page = Page(text or "", columns, rows - 1)
    count = len(page.lines) if text else 0
    status = (f'"{name}" is a directory' if wrong == "dir" else f'"{name}" [Permission Denied]' if wrong else
              f'"{name}" [New File]' if text is None and name else f'"{name}" {count} line{"" if count == 1 else "s"}, {len(text or "")} characters' if name else "")
    inserting, pending, yanked, undo, search = False, "", [""], [], ""
    await tty.write(ENTER)

    def remember() -> None:
        undo.append((list(page.lines), page.x, page.y))
        del undo[:-50]

    while True:
        page.clamp(inserting)
        if inserting:
            await typing(tty, page)
        ruler = f"{page.y + 1},{page.x + 1 if page.lines[page.y] else '0-1'}"
        place = "All" if len(page.lines) <= page.rows else "Top" if not page.top else "Bot" if page.top + page.rows >= len(page.lines) else f"{100 * page.top // (len(page.lines) - page.rows)}%"
        foot = "-- INSERT --" if inserting else status
        await tty.write(page.shown("~") + f"\n{foot[: columns - 20]:<{columns - 18}}{ruler:<14}{place}\x1b[K" + page.cursor())
        key = await tty.key()
        if page.move(key):
            pending = ""
            continue
        if inserting:
            if key == "\x1b":
                inserting, status = False, ""
                page.x -= 1
            elif key in ("\r", "\n"):
                page.insert("\n")
            elif key in ("\x7f", "\x08"):
                page.backspace()
            elif key in _DELETE:
                page.delete()
            elif key == "\t" or len(key) == 1 and key >= " ":
                page.insert(key)
            elif key == "\x03":
                inserting = False
            continue
        if key == ":":
            await tty.write(f"\x1b[{rows};1H\x1b[K")
            command = await tty.line(":")
            status, done = _command(handler, line, page, (command or "").strip(), path, name, undo, read_only)
            if done:
                await tty.write(LEAVE)
                return
            continue
        if key in ("/", "?"):
            await tty.write(f"\x1b[{rows};1H\x1b[K")
            search = await tty.line(key) or search
            key = "n"
        if key == "n" and search:
            order = [(page.y + i + 1) % len(page.lines) for i in range(len(page.lines))]
            found = next((n for n in order if search in page.lines[n]), None)
            if found is None:
                status = f"E486: Pattern not found: {search}"
            else:
                page.y, page.x, status = found, page.lines[found].find(search), f"/{search}"
            continue
        whole, pending = pending + key, ""
        number = re.match(r"([1-9]\d{0,4})?(.*)", whole, re.S)
        times, verb = int(number.group(1) or 1), number.group(2)
        if not verb or verb in ("d", "y", "g", "Z", "c", "r"):
            pending = whole
            continue
        if verb == "ZZ" or verb == "ZQ":
            if verb == "ZZ" and page.changed and path:
                _save(handler, line, path, page.text(), "vi")
            await tty.write(LEAVE)
            return
        if verb == "u":
            if undo:
                page.lines, page.x, page.y = undo.pop()
                status = "1 change; before #1"
            else:
                status = "Already at oldest change"
        elif verb in "iaoOIA" or verb in ("cc", "C", "s", "S"):
            remember()
            if verb == "a":
                page.x += 1
            elif verb == "A":
                page.x = len(page.lines[page.y])
            elif verb == "I":
                page.x = len(page.lines[page.y]) - len(page.lines[page.y].lstrip())
            elif verb in "oO":
                page.y += verb == "o"
                page.lines.insert(page.y, "")
                page.x, page.changed = 0, True
            elif verb in ("cc", "S"):
                page.lines[page.y], page.x, page.changed = "", 0, True
            elif verb == "C":
                page.lines[page.y] = page.lines[page.y][: page.x]
            elif verb == "s":
                page.delete()
            inserting = True
        elif verb in "hjkl\x7f \r":
            across = {"h": -1, "\x7f": -1, "l": 1, " ": 1}.get(verb, 0)
            page.x += across * times
            page.y += {"j": 1, "\r": 1, "k": -1}.get(verb, 0) * times
        elif verb in ("0", "^", "$"):
            page.x = len(page.lines[page.y]) if verb == "$" else 0
        elif verb in ("w", "b", "e"):
            line_text = page.lines[page.y]
            starts = [m.start() if verb != "e" else m.end() - 1 for m in re.finditer(r"\w+|[^\w\s]+", line_text)]
            after = [s for s in starts if (s > page.x if verb != "b" else s < page.x)]
            if after:
                page.x = after[0] if verb != "b" else after[-1]
            else:
                page.y, page.x = page.y + (1 if verb != "b" else -1), 0
        elif verb == "G" or verb == "gg":
            page.y = min(times, len(page.lines)) - 1 if number.group(1) or verb == "gg" else len(page.lines) - 1
        elif verb in ("\x04", "\x06", "\x15", "\x02"):
            page.y += (page.rows // 2 if verb in "\x04\x15" else page.rows - 2) * (1 if verb in "\x04\x06" else -1)
        elif verb == "x" or verb in _DELETE:
            remember()
            for _ in range(min(times, len(page.lines[page.y]) - page.x)):
                page.delete()
        elif verb in ("dd", "yy", "dG", "D", "dw", "d$"):
            remember()
            end = len(page.lines) if verb == "dG" else page.y + times
            if verb in ("D", "d$"):
                page.lines[page.y] = page.lines[page.y][: page.x]
            elif verb == "dw":
                page.lines[page.y] = page.lines[page.y][: page.x] + re.sub(r"^(\w+|[^\w\s]+)?\s*", "", page.lines[page.y][page.x:])
            else:
                yanked = page.lines[page.y:end]
                if verb != "yy":
                    del page.lines[page.y:end]
                    page.lines = page.lines or [""]
                if len(yanked) > 2:
                    status = f"{len(yanked)} {'lines yanked' if verb == 'yy' else 'fewer lines'}"
            page.changed = page.changed or verb != "yy"
        elif verb in "pP":
            remember()
            at = page.y + (verb == "p")
            if len(page.lines) + len(yanked) <= MAX_LINES:
                page.lines[at:at] = yanked
                page.y, page.x, page.changed = at, 0, True
        elif verb == "J" and page.y + 1 < len(page.lines):
            remember()
            page.lines[page.y: page.y + 2] = [page.lines[page.y] + " " + page.lines[page.y + 1].lstrip()]
            page.changed = True
        elif verb == "\x03":
            status = "Type  :qa  and press <Enter> to exit Vim"


def _command(handler, line: "_Line", page: Page, command: str, path: str, name: str, undo: list,
             read_only: bool) -> tuple[str, bool]:
    """An ex command: what the last line says, and whether vi is done."""
    match = re.fullmatch(r"(w|wq|x|q|wqa|qa|wa|xa)(!?)(?:\s+(\S+))?", command)
    if match:
        verb, force, other = match.groups()
        if "w" in verb or verb in ("x", "xa") and page.changed:
            target = resolve_path(line.shell.cwd, other, line.shell.home) if other else path
            if not target:
                return "E32: No file name", False
            if read_only and not force:
                return "E45: 'readonly' option is set (add ! to override)", False
            new = not line.fs.exists(target)
            reason = _save(handler, line, target, page.text(), "vi")
            if reason:
                return f'"{other or name}" E212: Can\'t open file for writing', False
            page.changed = False
            if verb in ("w", "wa"):
                return (f'"{other or name}"{" [New]" if new else ""} {len(page.lines)}L, {len(page.text())}C written', False)
        elif page.changed and not force:
            return "E37: No write since last change (add ! to override)", False
        return "", True
    if command.isdecimal():
        page.y = int(command[:6]) - 1
        return "", False
    swap = re.fullmatch(r"(%|\d+(?:,(?:\d+|\$))?)?s(\W)((?:\\.|(?!\2).)*)\2((?:\\.|(?!\2).)*)(?:\2(g?)\w*)?", command)
    if swap:
        where, _mark, old, new, every = swap.groups()
        first, _comma, last = (where or "").partition(",")
        start = 0 if where == "%" else int(first) - 1 if first.isdecimal() else page.y
        end = len(page.lines) if where == "%" or last == "$" else int(last) if last.isdecimal() else start + 1
        undo.append((list(page.lines), page.x, page.y))
        plain, changed = re.sub(r"\\(.)", r"\1", old), 0
        for number in range(max(0, start), min(end, len(page.lines))):
            if plain and plain in page.lines[number]:
                page.lines[number] = page.lines[number].replace(plain, re.sub(r"\\(.)", r"\1", new), -1 if every else 1)[:MAX_WIDTH]
                changed += 1
        page.changed = page.changed or bool(changed)
        return ("" if changed else f"E486: Pattern not found: {old}"), False
    if command.startswith("set ") or command in ("", "syntax on", "noh"):
        return "", False
    if command.startswith("!"):
        return "", False
    return f"E492: Not an editor command: {command[:60]}", False


async def _nano(handler: "ModeHandler", line: "_Line", name: str) -> None:
    tty = line.tty
    columns, rows = tty.size()
    text, path, wrong = _load(line, name) if name else (None, "", "")
    page = Page(text or "", columns, max(3, rows - 5))
    said = (f"[ \"{name}\" is a directory ]" if wrong == "dir" else f"[ Error reading {name}: Permission denied ]" if wrong else
            "[ New File ]" if text is None and name else
            f"[ Read {len(page.lines)} line{'' if len(page.lines) == 1 else 's'} ]" if text else "")
    await tty.write(ENTER)
    keys = [("^G Get Help", "^O Write Out", "^W Where Is", "^K Cut Text", "^J Justify", "^C Cur Pos"),
            ("^X Exit", "^R Read File", "^\\ Replace", "^U Paste Text", "^T To Spell", "^_ Go To Line")]
    foot = "\n".join("".join(f"\x1b[7m{k.split(' ', 1)[0]}\x1b[0m {k.split(' ', 1)[1]:<{max(1, columns // 6 - 3)}}" for k in row) + "\x1b[K"
                     for row in keys)
    cut: list[str] = []

    async def ask(question: str) -> Optional[str]:
        await tty.write(f"\x1b[{rows - 2};1H\x1b[7m{question}\x1b[K")
        answer = ""
        while True:
            key = await tty.key()
            if key in ("\r", "\n"):
                await tty.write("\x1b[0m")
                return answer
            if key == "\x03":
                await tty.write("\x1b[0m")
                return None
            if key in ("\x7f", "\x08") and answer:
                answer = answer[:-1]
                await tty.write("\x08 \x08")
            elif len(key) == 1 and key >= " " and len(answer) < 255:
                answer += key
                await tty.write(key)

    async def write_out() -> str:
        nonlocal path, name
        typed = await ask(f"File Name to Write: {name}")
        if typed is None:
            return "[ Cancelled ]"
        name = name + typed if name else typed
        path = resolve_path(line.shell.cwd, name, line.shell.home) if name else ""
        if not path:
            return "[ Cancelled ]"
        # The empty line nano keeps at the end is not in the file.
        text = page.text()
        reason = _save(handler, line, path, text[:-1] if text.endswith("\n\n") or text == "\n" else text, "nano")
        if reason:
            return f"[ Error writing {name}: {reason} ]"
        page.changed = False
        return f"[ Wrote {len(page.lines)} line{'' if len(page.lines) == 1 else 's'} ]"

    while True:
        page.clamp()
        if tty.typed_ahead and not said:
            # In the middle of a paste: the screen is drawn at the end of it.
            await typing(tty, page)
        title = name or "New Buffer"
        head = f"  GNU nano 4.8{title:^{max(0, columns - 28)}}{'Modified' if page.changed else '':<14}"[:columns]
        drawn = page.shown("").removeprefix("\x1b[H")
        await tty.write(f"\x1b[H\x1b[7m{head}\x1b[0m\n{drawn}\n{said.center(columns - 1)}\x1b[K\n\n{foot}" + page.cursor(1))
        said = ""
        key = await tty.key()
        if page.move(key):
            continue
        if key == "\x18":
            if page.changed:
                await tty.write(f"\x1b[{rows - 2};1H\x1b[7mSave modified buffer?\x1b[K\n Y Yes\x1b[K\n N No           ^C Cancel\x1b[K\x1b[0m")
                answer = (await tty.key()).lower()
                if answer == "y":
                    said = await write_out()
                    if page.changed:
                        continue
                elif answer != "n":
                    said = "[ Cancelled ]"
                    continue
            await tty.write(LEAVE)
            return
        if key in ("\x0f", "\x13"):
            said = await write_out()
        elif key in ("\r", "\n"):
            page.insert("\n")
        elif key in ("\x7f", "\x08"):
            page.backspace()
        elif key in _DELETE or key == "\x04":
            page.delete()
        elif key == "\x0b":
            cut = [*cut, page.lines.pop(page.y)] if len(page.lines) > 1 else [page.lines[0]]
            page.lines = page.lines if cut != page.lines else [""]
            page.x, page.changed = 0, True
        elif key == "\x15" and len(page.lines) + len(cut) <= MAX_LINES:
            page.lines[page.y:page.y] = cut
            page.y, page.changed = page.y + len(cut), True
        elif key == "\x01":
            page.x = 0
        elif key == "\x05":
            page.x = len(page.lines[page.y])
        elif key in ("\x16", "\x19"):
            page.y += (page.rows - 2) * (1 if key == "\x16" else -1)
        elif key == "\x17":
            wanted = await ask("Search: ")
            order = [(page.y + i + 1) % len(page.lines) for i in range(len(page.lines))]
            found = next((n for n in order if wanted and wanted.lower() in page.lines[n].lower()), None)
            if found is not None:
                page.y = found
            elif wanted:
                said = f'[ "{wanted}" not found ]'
        elif key == "\x03":
            said = (f"[ line {page.y + 1}/{len(page.lines)} ({100 * (page.y + 1) // len(page.lines)}%), "
                    f"col {page.x + 1}/{len(page.lines[page.y]) + 1} ]")
        elif key == "\t" or len(key) == 1 and key >= " ":
            page.insert(key)


async def page(handler: "ModeHandler", line: "_Line", base: str, args: list[str], username: str,
               is_root: bool, stdin: Optional[bytes] = None) -> Optional[Answer]:
    """``less``, ``man``, ``top`` and ``watch``: one screen at a time."""
    tty = line.tty
    columns, rows = tty.size()
    if base in ("top", "htop", "watch"):
        return await _refreshed(handler, line, base, args, username, is_root)
    text, status = handler._emulate(line, [base, *args], line.shell, username, is_root, stdin, True)
    shown = streams.only(text or "", streams.STDOUT)
    lines = shown.split("\n")[:-1] if shown.endswith("\n") else shown.split("\n")
    if status or len(lines) < rows and base == "more" or not shown:
        return text, status
    name = next((a for a in args if not a.startswith("-")), "")
    if base == "more":
        at, step = 0, rows - 1
        while at < len(lines):
            await tty.write("\n".join(lines[at:at + step]) + "\n")
            at += step
            if at >= len(lines):
                break
            await tty.write(f"\x1b[7m--More--({100 * at // len(lines)}%)\x1b[27m")
            key = await tty.key()
            await tty.write("\r\x1b[K")
            if key in ("q", "Q", "\x03"):
                break
            step = 1 if key in ("\r", "\n") else rows - 1
        return "", 0
    await tty.write(ENTER)
    top, search, said = 0, "", ""
    most = max(0, len(lines) - rows + 1)
    while True:
        body = [cells[:columns] for cells in lines[top:top + rows - 1]]
        body += ["~"] * (rows - 1 - len(body))
        end = top >= most
        prompt = said or (f"\x1b[7mManual page {name}(1) line {top + 1} (press h for help or q to quit)\x1b[27m" if base == "man" else
                          "\x1b[7m(END)\x1b[27m" if end else f"\x1b[7m{name}\x1b[27m" if not top and name else ":")
        await tty.write("\x1b[H" + "".join(cells + "\x1b[K\n" for cells in body) + prompt + "\x1b[K")
        said = ""
        key = await tty.key()
        if key in ("q", "Q"):
            break
        if key in ("/", "?"):
            await tty.write("\r\x1b[K")
            search = await tty.line(key) or search
            key = "n"
        if key == "n" and search:
            found = next((n for n in range(top + 1, len(lines)) if search in lines[n]), None)
            said = "" if found is not None else "\x1b[7mPattern not found  (press RETURN)\x1b[27m"
            top = top if found is None else found
        elif key in (" ", "f", "\x06", *_PAGE_DOWN):
            top += rows - 1
        elif key in ("b", "\x02", *_PAGE_UP):
            top -= rows - 1
        elif key in ("d", "\x04", "u", "\x15"):
            top += rows // 2 * (1 if key in "d\x04" else -1)
        elif key in ("\r", "\n", "j", "e", *_DOWN):
            top += 1
        elif key in ("k", "y", *_UP):
            top -= 1
        elif key in ("G", ">", *_END):
            top = most
        elif key in ("g", "<", *_HOME):
            top = 0
        top = max(0, min(top, most))
    await tty.write(LEAVE)
    return "", 0


async def _htop(handler: "ModeHandler", line: "_Line", args: list[str], username: str, is_root: bool) -> Optional[Answer]:
    """``htop`` until ``q`` or F10."""
    from honeypot.core.terminal import Interrupted

    tty = line.tty
    if any(a.startswith(("-h", "-v", "--help", "--version")) for a in args):
        return None
    chosen, first = 0, True
    while True:
        columns, rows = tty.size()
        listed, _status = handler._emulate(line, ["ps", "-eo", htop.COLUMNS], line.shell, username, is_root, None)
        table = htop.table(streams.plain(listed or ""))
        identity = line.emulator.identity
        memory, load = hostfacts.memory(identity), hostfacts.load_average(identity)
        # What each program uses, dealt out over the processors.
        busy = [max(0.0, 100 * load[0] / identity.cpu_cores + (n * 7 + int(time.time())) % 5 / 4) for n in range(identity.cpu_cores)]
        for number, row in enumerate(row for row in table if float(row[7]) >= 5):
            left = float(row[7])
            for place in range(identity.cpu_cores):
                share = min(left, 100 - busy[(number + place) % identity.cpu_cores])
                busy[(number + place) % identity.cpu_cores] += share
                left -= share
        host = htop.Host(identity.cpu_cores, tuple(busy), memory.total, memory.used, memory.buffers, memory.cached,
                         memory.swap_total, memory.swap_used, load, int(time.time() - identity.boot_time))
        chosen = min(chosen, max(0, len(table) - 1))
        await tty.write((htop.START if first else "") + htop.draw(host, table, columns, rows, chosen))
        first = False
        try:
            key = await tty.key_within(2.0 if line.allowance.work_left > 0 else 3600.0)
        except Interrupted:
            key = "q"
        if key in ("q", "\x03", "\x1b[21~"):
            break
        chosen = max(0, chosen + {"\x1b[A": -1, "\x1bOA": -1, "\x1b[B": 1, "\x1bOB": 1, "\x1b[5~": -rows, "\x1b[6~": rows}.get(key, 0))
    await tty.write(f"\x1b[{rows};1H{htop.END}")
    return "", 0


async def _refreshed(handler: "ModeHandler", line: "_Line", base: str, args: list[str], username: str,
                     is_root: bool) -> Optional[Answer]:
    """``top`` until ``q``, ``watch`` until Ctrl-C."""
    from honeypot.core.shell_voice import COMMAND, Voice
    from honeypot.core.terminal import Interrupted

    tty = line.tty
    if base == "htop":
        return await _htop(handler, line, args, username, is_root)
    if base == "top" and any(a.startswith("-") and set(a) & set("bnhv") for a in args):
        return None
    every, words = 2.0 if base == "watch" else 3.0, list(args)
    while words and words[0].startswith("-"):
        option = words.pop(0)
        value = option[2:] or (words.pop(0) if option in ("-n", "-d") and words else "")
        if option[:2] in ("-n", "-d") and re.fullmatch(r"\d{1,4}(\.\d+)?", value):
            every = max(0.5, float(value))
    if base == "watch" and not words:
        return None
    first = True
    while True:
        columns, rows = tty.size()
        if base == "top":
            text, _status = handler._emulate(line, ["top", "-b", "-n1"], line.shell, username, is_root, None, True)
        else:
            text, _status = await handler._run_script(
                line, " ".join(words).encode("utf-8", "surrogateescape"), Voice("sh", COMMAND, dash=True), [], username, is_root,
                capture=first)
            when, _code = handler._emulate(line, ["date", "+%a %b %e %H:%M:%S %Y"], line.shell, username, is_root, None)
            title = f"Every {every:.1f}s: {' '.join(words)}"
            right = f"{line.emulator.identity.hostname}: {(when or '').strip()}"
            text = f"{title[: columns - len(right) - 1]:<{columns - len(right)}}{right}\n\n" + (text or "")
        body = streams.plain(text or "").split("\n")[: rows - 1]
        await tty.write((("\x1b[?1h\x1b=" if base == "top" else ENTER) if first else "") + "\x1b[H" + "".join(
            cells[:columns] + "\x1b[K\n" for cells in body) + "\x1b[J")
        first = False
        if line.allowance.work_left <= 0:
            # Left open for long: the picture stays as it is.
            every = 3600.0
        try:
            key = await tty.key_within(every)
        except Interrupted:
            key = "q"
        if key in ("q", "\x03"):
            break
    await tty.write("\x1b[?1l\x1b>\n" if base == "top" else LEAVE)
    return "", 0
