"""The shell against a real one: every recorded line must answer the same.

``tools/real_attacks/cases/answers.json`` holds what bash and the programs of
a stock Ubuntu 20.04 printed for each line. Nothing here needs that system.
"""

import json

import pytest

from honeypot.core.config import config
from honeypot.core.identity import _store as identity_store
from tools.real_attacks import golden

ANSWERS = json.loads(golden.ANSWERS.read_text(encoding="utf-8"))
#: Lines per test: few enough to find a fault, enough to be quick.
GROUP = 20


def _groups():
    for path in golden.case_files():
        lines = golden.lines_of(path)
        for start in range(0, len(lines), GROUP):
            yield pytest.param(lines[start:start + GROUP], id=f"{path.stem}-{start}")


@pytest.mark.parametrize("lines", _groups())
async def test_answers_as_a_real_host_does(lines):
    wrong = {}
    for line in lines:
        found = golden.differences(ANSWERS[line], await golden.decoy_answer(line))
        if found and not golden.expected_to_differ(line):
            wrong[line] = found
    assert not wrong


@pytest.mark.parametrize("seed", (4611686018427387911, 4611686018427387923, 4611686018427387967))
async def test_the_answers_do_not_depend_on_which_host_it_is(seed, monkeypatch, tmp_path):
    """The other tests all run as one host; the decoy is a different one each time."""
    monkeypatch.setenv("HONEYPOT_IDENTITY_SEED", str(seed))
    monkeypatch.setattr(config, "session_capture_dir", str(tmp_path))
    identity_store.reset()
    try:
        wrong = {line for path in golden.case_files() for line in golden.lines_of(path)[seed % 5::5]
                 if not golden.expected_to_differ(line) and golden.differences(ANSWERS[line], await golden.decoy_answer(line))}
    finally:
        identity_store.reset()
    assert not wrong


def test_every_exception_is_still_a_case():
    assert set(golden.KNOWN) <= set(ANSWERS)
