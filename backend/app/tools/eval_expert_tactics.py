"""Score the rule layer's ATT&CK tactics against labels experts gave.

    python -m app.tools.eval_expert_tactics --corpus full_supervised_corpus.json \\
        --out ../docs/evaluation/expert-tactics-<date>.json

The corpus is the supervised part of LogPrécis (Boffa et al.): 359 SSH shell
sessions captured by CZ.NIC's Honeypot as a Service, in which a team of
experts gave every statement one MITRE ATT&CK tactic. Nobody on this project
chose the sessions or the labels. The labels are CC BY 4.0; the session text
is not redistributable, so it is read from a local copy and never printed
into the report.

What is compared, per session and per tactic, is whether the tactic occurs
in it. The two sides name some things differently, and the mapping is fixed
here rather than adjusted to the result:

* the corpus has no Command and Control tactic and labels the fetching of a
  tool Execution, where ATT&CK files T1105 under Command and Control;
* ATT&CK has since split Defense Evasion in two; both halves count as it;
* ``Harmless`` and ``Other`` are no tactic. Sessions with nothing else are
  the ones a rule can be wrong on by saying anything.

Where ATT&CK files a behaviour under one tactic and the corpus consistently
under another (``chmod +x`` is Defense Evasion in ATT&CK and Execution in the
corpus), the rule layer follows ATT&CK. Every figure is therefore given
twice: ``as_attack_files_it``, and ``as_the_corpus_files_it`` with the
handful of findings in ``FILED_ELSEWHERE`` counted where the corpus puts
them. That list was drawn up from development sessions only.

**Development and held-out sessions.** Many sessions are one campaign's
script with another password in it. They are grouped by the programs they
run, in order, and whole groups are assigned by a hash of that list: two
groups in five are held out. Rules may be improved on the rest; ``--show``
never prints anything from a held-out session.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

TACTICS = ("Discovery", "Execution", "Persistence", "Defense Evasion", "Impact")
#: ATT&CK tactic ids as the corpus's authors would have named them.
AS_LABELLED = {
    "TA0007": "Discovery", "TA0002": "Execution", "TA0011": "Execution", "TA0003": "Persistence",
    "TA0005": "Defense Evasion", "TA0112": "Defense Evasion", "TA0040": "Impact",
}
#: Findings the corpus's authors file under another tactic than ATT&CK does.
FILED_ELSEWHERE = {
    "make_executable": "Execution", "decode": "Execution", "decode_execute": "Execution", "obfuscation": "Execution",
    "firewall_disable": "Impact",
}
_SEPARATOR = re.compile(r"\s*(?:;|\|\||&&|\|)\s*")


def statements(session: str) -> List[str]:
    return [part for part in _SEPARATOR.split(session) if part]


def labels_of(text: str) -> List[Tuple[int, str]]:
    """``"Discovery - 2 -- Execution - 4"`` as (last statement, tactic)."""
    found = []
    for part in text.split(" -- "):
        tactic, _dash, last = part.rpartition(" - ")
        found.append((int(last), tactic.strip()))
    return found


def family(session: str) -> str:
    """The programs a session runs, in order: what its campaign's script is."""
    names = [re.sub(r"\d+", "#", (statement.split() or [""])[0].rsplit("/", 1)[-1]) for statement in statements(session)]
    return " ".join(name if len(name) < 16 else "~" for name in names)


def held_out(session: str) -> bool:
    return hashlib.sha256(family(session).encode()).digest()[0] < 102


def predicted(session: str) -> Tuple[Set[str], Set[str], List[Dict]]:
    """The tactics the rule layer files a session under, those as the corpus
    would file the same findings, and the findings."""
    from app.ai.mitre_mapper import MitreAttckMapper
    from app.ai.nlp_engine import nlp_engine
    from app.ai.verdict import collect_evidence

    data = {"commands": [session], "protocol": "ssh"}
    evidence = collect_evidence(nlp_engine.analyze_commands([session], protocol="ssh"), data)
    mapper = MitreAttckMapper()

    def tactics(found: List[Dict]) -> Set[str]:
        return {AS_LABELLED[i] for i in mapper.map_evidence(found)["tactic_ids"] if i in AS_LABELLED}

    refiled = {FILED_ELSEWHERE[e["key"]] for e in evidence if e["key"] in FILED_ELSEWHERE}
    return tactics(evidence), tactics([e for e in evidence if e["key"] not in FILED_ELSEWHERE]) | refiled, evidence


def scores(pairs: List[Tuple[Set[str], Set[str]]]) -> Dict:
    """Per tactic and pooled precision, recall and F1 over sessions."""
    table: Dict[str, Dict] = {}
    pooled = Counter()
    for tactic in TACTICS:
        hit = sum(tactic in truth and tactic in said for truth, said in pairs)
        wrong = sum(tactic not in truth and tactic in said for truth, said in pairs)
        missed = sum(tactic in truth and tactic not in said for truth, said in pairs)
        pooled.update(hit=hit, wrong=wrong, missed=missed)
        table[tactic] = {"support": hit + missed, **_prf(hit, wrong, missed)}
    table["all tactics pooled"] = {"support": pooled["hit"] + pooled["missed"], **_prf(**pooled)}
    known = [table[t]["f1"] for t in TACTICS if table[t]["support"]]
    return {
        "sessions": len(pairs), "per_tactic": table, "macro_f1": round(sum(known) / len(known), 3) if known else None,
        "sessions_exactly_right": round(sum(truth == said for truth, said in pairs) / len(pairs), 3) if pairs else None,
    }


def _prf(hit: int, wrong: int, missed: int) -> Dict:
    precision = hit / (hit + wrong) if hit + wrong else None
    recall = hit / (hit + missed) if hit + missed else None
    f1 = 2 * hit / (2 * hit + wrong + missed) if hit + wrong + missed else 0.0
    return {
        "precision": None if precision is None else round(precision, 3),
        "recall": None if recall is None else round(recall, 3), "f1": round(f1, 3),
    }


def interval(rows: List[Tuple[str, Set[str], Set[str]]], times: int = 1000) -> Optional[List[float]]:
    """95% bootstrap interval of the pooled F1, resampling whole campaigns."""
    groups: Dict[str, List] = defaultdict(list)
    for name, truth, said in rows:
        groups[name].append((truth, said))
    if len(groups) < 10:
        return None
    rng, names, found = random.Random(7), sorted(groups), []
    for _ in range(times):
        sample = [pair for name in rng.choices(names, k=len(names)) for pair in groups[name]]
        found.append(scores(sample)["per_tactic"]["all tactics pooled"]["f1"])
    found.sort()
    return [found[int(times * 0.025)], found[int(times * 0.975)]]


def revision() -> Optional[str]:
    try:
        return subprocess.run(
            ["git", "describe", "--tags", "--always", "--dirty"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def evaluate(corpus: Iterable[Dict]) -> Dict:
    rows: Dict[str, List] = {"development": [], "held_out": []}
    for entry in corpus:
        session = entry["session"]
        truth = {tactic for _last, tactic in labels_of(entry["labels"])} & set(TACTICS)
        rows["held_out" if held_out(session) else "development"].append((family(session), truth, *predicted(session), session))
    report: Dict = {}
    for part, found in [*rows.items(), ("all", rows["development"] + rows["held_out"])]:
        report[part] = {"campaigns": len({row[0] for row in found})}
        for view, column in (("as_attack_files_it", 2), ("as_the_corpus_files_it", 3)):
            report[part][view] = {
                **scores([(row[1], row[column]) for row in found]),
                "pooled_f1_95ci": interval([(row[0], row[1], row[column]) for row in found]),
            }
    report["_development_rows"] = rows["development"]
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--show", type=int, default=0, help="print this many development sessions that are wrong")
    args = parser.parse_args()
    corpus = json.loads(args.corpus.read_text(encoding="utf-8"))
    report = evaluate(corpus.values() if isinstance(corpus, dict) else corpus)
    wrong = [row for row in report.pop("_development_rows") if row[1] != row[3]]
    for _family, truth, _attack, said, evidence, session in wrong[: args.show]:
        print(f"missed {sorted(truth - said)} wrong {sorted(said - truth)}\n   {session[:600]}\n   {sorted({e['key'] for e in evidence})}\n")
    result = {
        "git_revision": revision(), "corpus": "LogPrécis supervised corpus (HaaS sessions, expert labels)",
        "corpus_sha256": hashlib.sha256(args.corpus.read_bytes()).hexdigest(), **report,
    }
    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    for part in ("development", "held_out", "all"):
        for view in ("as_attack_files_it", "as_the_corpus_files_it"):
            table = result[part][view]
            print(f"{part}, {view}: pooled F1 {table['per_tactic']['all tactics pooled']['f1']} {table['pooled_f1_95ci']}, "
                  f"macro F1 {table['macro_f1']}, exactly right {table['sessions_exactly_right']} of {table['sessions']}")
            for tactic, row in table["per_tactic"].items():
                print(f"   {tactic:20} {row}")


if __name__ == "__main__":
    main()
