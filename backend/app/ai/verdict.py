"""From findings to a verdict: category, confidence, severity.

One place decides, for the ingest pipeline, the reanalysis tool and the
evaluation tools alike:

* which evidence a session carries (what the rule layer found in its
  commands, plus what the session itself shows: logins, uploads, the decoy's
  own flags);
* the category that evidence supports, and how sure the rules are of it;
* how the flow classifier's opinion relates to that (it does not decide);
* the severity, from the evidence that set the category.

No database and no model objects, so it can be run on a file of sessions.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from app.ai.common_hosts import is_service
from app.ai.config import get_analysis_settings
from app.ai.rules import BENIGN, EXFIL, EXPLOIT, RECON, STAGE_RANK, drop_path

#: What an ``outbound_connection_attempt`` was made with, when it was a client
#: for logging in elsewhere or for moving files, and not a bare socket.
LOGIN_TOOLS = frozenset({"ssh", "telnet"})
TRANSFER_TOOLS = frozenset({"ftp", "rsync"})

#: Tool categories and intents as stages, for analysis results that carry
#: labels but no evidence list (older stored results, hand-built inputs).
_RECON_SIGNALS = {
    "scanner", "directory_enum", "vulnerability_scanner", "reconnaissance", "path_traversal",
}
_EXPLOIT_SIGNALS = {
    "sql_injection", "xss", "command_injection", "log4shell", "lfi_rfi",
    "webshell", "code_injection", "exploit_endpoint", "ssrf", "exploitation_framework", "reverse_shell", "c2_framework",
    "credential_theft", "password_cracker", "privilege_modification",
    "persistence", "lateral_movement", "web_proxy", "cryptomining", "iot_botnet",
}
_EXFIL_SIGNALS = {"exfiltration"}
_EXPLOIT_INTENTS = {
    "credential_harvesting", "privilege_escalation", "lateral_movement",
    "persistence", "ransomware", "botnet", "defacement", "denial_of_service",
    "web_exploitation", "cryptomining",
}

#: Offensive frameworks whose use raises the severity on its own. The rule
#: layer marks the same set on its findings (``Finding.critical``); this copy
#: serves rows stored before sessions carried their evidence.
CRITICAL_TOOLS = frozenset({"metasploit", "mimikatz", "cobalt_strike", "empire"})

#: Intents that describe a goal beyond the category itself.
_HIGH_IMPACT_INTENTS = ("credential_harvesting", "lateral_movement", "data_exfiltration")

#: Confidence of a rule verdict. Deliberately not 1.0: strong heuristics over
#: recorded text, not proof. Higher when independent findings agree.
#: Below one half when everything it rests on is what administrators do too.
CONFIDENCE_EVERYDAY = 0.45
CONFIDENCE_SINGLE = 0.75
CONFIDENCE_CORROBORATED = 0.9

SEVERITY_LEVELS = ("low", "medium", "high", "critical")
#: Looking around that only a bot does: asking BusyBox for an applet that does
#: not exist.
_TELLING_RECON = frozenset({"iot_bot_probe"})
#: The highest score of a session that did nothing but everyday things.
EVERYDAY_CEILING = 4.9


def _item(key: str, stage: str, origin: str, label: str, everyday: bool = False) -> Dict:
    return {"key": key, "stage": stage, "origin": origin, "label": label, "line": -1, "everyday": everyday}


def _text(event: Dict, field_name: str) -> str:
    """A text field of an engine event, or "" when it is anything else."""
    value = event.get(field_name)
    return value if isinstance(value, str) else ""


def is_loopback(host: object) -> bool:
    """Whether a connection there never leaves the decoy: a port check."""
    name = str(host or "").strip("[]").lower()
    try:
        address = ipaddress.ip_address(name)
        return address.is_loopback or address.is_unspecified
    except ValueError:
        return name in ("", "localhost", "ip6-localhost", "localhost.localdomain")


def session_evidence(session_data: Dict) -> List[Dict]:
    """What the session shows apart from its commands."""
    evidence: List[Dict] = []
    session_data = session_data or {}

    brute = brute_force_key(session_data)
    if brute is not None:
        failed = int(session_data.get("failed_logins") or 0)
        evidence.append(_item(brute, EXPLOIT, "logins", f"{failed} failed logins (brute force)"))

    upload_count = len(session_data.get("uploads") or [])
    if upload_count:
        # Writing a file is not an attack; what is in it is judged apart.
        evidence.append(_item("upload", EXPLOIT, "uploads", f"{upload_count} file upload(s)", everyday=True))

    probe_count = sum(
        1
        for packet in (session_data.get("packets") or [])
        if isinstance(packet, dict) and packet.get("type") == "attack_detected"
    )
    if probe_count:
        # The decoy flagged a probe whose kind isn't forwarded in detail; a
        # recon floor is the honest minimum (the rules catch the specific ones).
        evidence.append(_item("decoy_probe", RECON, "probe", f"{probe_count} flagged attack probe(s)"))

    events = [e for e in (session_data.get("events") or []) if isinstance(e, dict)]
    diversion = next((e for e in events if e.get("event_type") == "http_diversion"), None)
    if diversion:
        # The client gave itself away earlier, maybe on another connection,
        # so this session can look like plain browsing on its own.
        reason = str(diversion.get("reason") or "earlier attack")[:120]
        evidence.append(_item(
            "diversion", RECON, "event:http_diversion",
            f"diverted to the decoy application ({reason})",
        ))
    forwards = sum(1 for e in events if e.get("event_type") == "direct_tcpip")
    if forwards:
        # An SSH client asking the host to open connections for it is using
        # the host as a relay.
        evidence.append(_item(
            "ssh_forward", EXPLOIT, "event:direct_tcpip",
            f"{forwards} forwarded connection request(s)",
        ))
    # What the engine saw run, after expanding what the text only hints at. A
    # fetch handed to an interpreter and a fetched file that was started are
    # the acts the rules look for in the text, so they share their origin.
    loaded = [e for e in events if e.get("event_type") == "file_download" and e.get("piped_to_shell")]
    ran = [e for e in events if e.get("event_type") == "payload_execution"]
    if loaded or any(_text(e, "source_url") for e in ran):
        evidence.append(_item(
            "download_execute", EXPLOIT, "rule:download_execute", "ran what it had downloaded",
        ))
    elif ran:
        # One's own script in one's own directory is a day's work.
        evidence.append(_item(
            "payload_run", EXPLOIT, "rule:run_dropped_file", "ran a file it had put there",
            everyday=not any(drop_path(_text(e, "path")) for e in ran),
        ))
    if any(e.get("event_type") == "file_download" and e not in loaded
           and not (_text(e, "host") and (is_loopback(e["host"]) or is_service(e["host"]))) for e in events):
        # One that went straight into a shell is counted there, and asking
        # google.com whether there is a way out brings nothing in.
        evidence.append(_item(
            "download", EXPLOIT, "rule:download", "downloaded a file", everyday=True,
        ))
    outward = [
        e for e in events
        if e.get("event_type") == "outbound_connection_attempt" and not is_loopback(_text(e, "host"))
    ]
    onward = sorted({_text(e, "via") for e in outward} & LOGIN_TOOLS)
    if onward:
        # Using this host to log in to the next one. The text says so too, and
        # the rule for lateral movement reads it there: one act, one origin.
        evidence.append(_item(
            "remote_login", EXPLOIT, "rule:remote_login",
            f"used the host to reach another one ({', '.join(onward)})", everyday=True,
        ))
    if any(_text(e, "via") not in LOGIN_TOOLS | TRANSFER_TOOLS for e in outward):
        # The shell opened a socket itself. The engine saw where to after
        # expanding every variable, which the text alone may not show.
        evidence.append(_item(
            # The rule's own origin: the text and the event are one act.
            "reverse_shell", EXPLOIT, "rule:reverse_shell",
            "opened a connection from the shell to another host",
        ))
    back = next((e for e in events if e.get("event_type") == "returning_visitor" and e.get("kind")), None)
    if back:
        # Nobody but an intruder set that key or password: the machine is a
        # decoy, and this is their way back in.
        evidence.append(_item(
            "planted_access", EXPLOIT, "event:returning_visitor",
            f"came back with a {'key' if back.get('kind') == 'key' else 'password'} planted earlier",
        ))
    if any(e.get("event_type") == "honeytoken_used" for e in events):
        evidence.append(_item(
            "honeytoken_use", EXPLOIT, "event:honeytoken_used", "used a planted honeytoken",
        ))
    return evidence


def brute_force_key(session_data: Dict) -> Optional[str]:
    """Which brute-force finding the logins support, or None.

    A count of failures alone used to be enough at three. It now takes
    BRUTE_FORCE_MIN_FAILED_LOGINS, and when the attempts themselves were
    recorded they must differ: a person retyping one password is not a
    dictionary attack.
    """
    if _guessed_its_way_in(session_data):
        return "password_guessing"
    failed = int((session_data or {}).get("failed_logins") or 0)
    if failed < get_analysis_settings().BRUTE_FORCE_MIN_FAILED_LOGINS:
        return None
    attempts = [
        (str(c.get("username") or ""), str(c.get("password") or ""))
        for c in (session_data.get("credentials") or [])
        if isinstance(c, dict) and not c.get("success")
    ]
    if not attempts:
        return "brute_force"
    if len(set(attempts)) < 3:
        return None
    usernames = {u for u, _ in attempts}
    passwords = {p for _, p in attempts}
    if len(usernames) == 1 and len(passwords) >= 3:
        return "password_guessing"
    if len(passwords) == 1 and len(usernames) >= 3:
        return "password_spraying"
    return "brute_force"


def _guessed_its_way_in(session_data: Dict) -> bool:
    """Two or more different wrong passwords, then one that was accepted.

    The failure threshold alone cannot see this: the decoy lets a client in
    after a few attempts, so a guessing run that succeeds never reaches the
    count, and was being stored as benign. Measured on controlled traffic,
    2026-11-11: twelve guessing sessions of twelve were called benign. One
    wrong attempt before a success is left alone, as a mistyped password.
    """
    wrong = set()
    for attempt in (session_data or {}).get("credentials") or []:
        if not isinstance(attempt, dict):
            continue
        pair = (str(attempt.get("username") or ""), str(attempt.get("password") or ""))
        if attempt.get("success"):
            return len(wrong) >= 2
        wrong.add(pair)
    return False


def _label(key: str) -> str:
    if key.startswith("web:"):
        return key[4:].replace("_", " ") + " signature"
    if key.startswith("ua:"):
        return key[3:] + " user agent"
    return key.replace("_", " ")


def _labelled_evidence(nlp_result: Dict) -> List[Dict]:
    """The rule layer's findings, in the shape used here.

    A finding's origin is the finding itself: the same thing seen in three
    commands is one piece of evidence, and two different findings from one
    command are two.
    """
    items = (nlp_result or {}).get("evidence")
    if isinstance(items, list):
        out = []
        for item in items:
            if not isinstance(item, dict) or item.get("stage") not in STAGE_RANK:
                continue
            key = str(item.get("key") or "")
            out.append({
                "key": key, "stage": item["stage"], "origin": f"rule:{key}",
                "label": _label(key), "line": int(item.get("line", -1)), "everyday": bool(item.get("everyday")),
            })
        if (nlp_result or {}).get("is_obfuscated"):
            out.append(_item("obfuscation", BENIGN, "rule:obfuscation", "obfuscated commands"))
        return out

    # Labels only: fold them onto stages the way the pipeline always has.
    out = []
    categories = set((nlp_result or {}).get("categories") or [])
    intents = set((nlp_result or {}).get("detected_intents") or [])
    for name in sorted(categories):
        if name in _EXFIL_SIGNALS:
            out.append(_item(f"category:{name}", EXFIL, f"category:{name}", "data-exfiltration behaviour"))
        elif name in _EXPLOIT_SIGNALS:
            out.append(_item(f"category:{name}", EXPLOIT, f"category:{name}", name.replace("_", " ")))
        elif name in _RECON_SIGNALS:
            out.append(_item(f"category:{name}", RECON, f"category:{name}", name.replace("_", " ")))
    for name in sorted(intents):
        if name == "data_exfiltration":
            out.append(_item(f"intent:{name}", EXFIL, f"intent:{name}", "data-exfiltration behaviour"))
        elif name in _EXPLOIT_INTENTS:
            out.append(_item(f"intent:{name}", EXPLOIT, f"intent:{name}", name.replace("_", " ")))
        elif name == "reconnaissance":
            out.append(_item(f"intent:{name}", RECON, f"intent:{name}", "reconnaissance"))
    return out


def collect_evidence(nlp_result: Dict, session_data: Dict) -> List[Dict]:
    """All of a session's evidence: the rule layer's and the session's own."""
    return _labelled_evidence(nlp_result) + session_evidence(session_data)


@dataclass
class RuleVerdict:
    category: str = BENIGN
    confidence: float = 0.0
    reason: str = ""
    evidence: List[Dict] = field(default_factory=list)
    #: Distinct findings that support the category.
    supporting: List[str] = field(default_factory=list)
    #: Nothing in the session is more than an administrator's day holds too.
    everyday: bool = False


def rule_verdict(nlp_result: Dict, session_data: Dict) -> RuleVerdict:
    """The category the evidence supports, how sure, and why.

    The category is the furthest stage any finding reaches. Confidence rises
    only when *different* findings reach it: ``sudo -l`` used to score 0.9
    because two rules fired on the same command. It stays low when all of
    them are things administrators do every day (``Finding.everyday``): the
    category says what was done, the confidence how far that is an attack.
    """
    evidence = collect_evidence(nlp_result, session_data)
    top = max((STAGE_RANK[item["stage"]] for item in evidence), default=0)
    if top == 0:
        return RuleVerdict(evidence=evidence)

    category = next(stage for stage, rank in STAGE_RANK.items() if rank == top)
    telling = {
        item["origin"] for item in evidence
        if not item.get("everyday")
        and (STAGE_RANK[item["stage"]] >= STAGE_RANK[EXPLOIT] or item["key"] in _TELLING_RECON)
    }
    supporting = {item["origin"] for item in evidence if item["stage"] == category}
    everyday = top >= STAGE_RANK[EXPLOIT] and not telling and not _delivered({item["key"] for item in evidence})
    if everyday:
        confidence = CONFIDENCE_EVERYDAY
    else:
        confidence = CONFIDENCE_CORROBORATED if len(supporting | telling) > 1 else CONFIDENCE_SINGLE

    # The most serious findings first; labels only, never the command text
    # (the reason is stored unencrypted beside the encrypted transcript).
    labels: List[str] = []
    for item in sorted(evidence, key=lambda e: -STAGE_RANK[e["stage"]]):
        if STAGE_RANK[item["stage"]] > 0 and item["label"] not in labels:
            labels.append(item["label"])
    return RuleVerdict(
        category=category,
        confidence=confidence,
        reason="; ".join(labels[:6]),
        evidence=evidence,
        supporting=list(dict.fromkeys(item["key"] for item in evidence if item["stage"] == category)),
        everyday=everyday,
    )


def _delivered(keys: set) -> bool:
    """A file fetched or sent, made executable and run: each step is routine,
    and the three together are how a payload arrives."""
    return {"make_executable", "run_dropped_file"} <= keys and bool(keys & {"download", "file_receive", "upload"})


def reconcile(flow_result: Optional[Dict], rules: RuleVerdict) -> Dict:
    """The stored verdict, and the flow classifier's place beside it.

    Precedence, stated once:

    1. The category is the rule layer's. Rule evidence is the only thing
       that moves a session off benign.
    2. The flow classifier's output is advisory. Its class distribution is
       stored verbatim (``class_probabilities``) and its label is reported
       beside the verdict, flagged when it disagrees, but it never sets the
       category: not above rule evidence, and not in its absence.

    The second half is the conservative reading of what the model is. It was
    trained on CIC-IDS2017 flows whose attack classes (DoS floods for
    "exploitation", botnet traffic for "exfiltration") do not resemble decoy
    sessions, its exfiltration precision on that set's own test split is
    0.47, and on the deployment's stored sessions it has never produced a
    non-benign label. A model trained on labelled sessions of this system
    (``app.tools.label_sessions`` produces the labels) would be the
    replacement; this is the function to revisit when one exists.
    """
    flow_result = flow_result or {}
    flow_category = str(flow_result.get("category") or BENIGN)
    if flow_category not in STAGE_RANK:
        flow_category = BENIGN
    return {
        "category": rules.category,
        "confidence": rules.confidence,
        "source": "rules",
        "flow": {
            "role": "advisory",
            "category": flow_category,
            "confidence": float(flow_result.get("confidence") or 0.0),
            "model_source": flow_result.get("model_source"),
            "disagrees": STAGE_RANK[flow_category] > STAGE_RANK[rules.category],
        },
    }


def severity_score(
    category: str,
    confidence: float,
    intents: Optional[List[str]] = None,
    critical_tools: Optional[List[str]] = None,
    anomalous: bool = False,
    everyday: bool = False,
) -> float:
    """The number the severity level is cut from.

    Driven by what set the category: its stage and the rule layer's
    confidence in it. The classifier's confidence used to be added here even
    after the rules had replaced its verdict, so a session the rules called
    exploitation was scored on how sure the forest was that it was benign;
    and the anomaly score was added whether or not the detector had ever
    been fitted on real sessions.

    ``anomalous`` is only ever true from a calibrated detector. ``everyday``
    is ``RuleVerdict.everyday``: a reboot, a copied backup or one's own script
    is worth a look on a decoy, and is not what should wake anybody up.
    """
    score = {BENIGN: 0.0, RECON: 2.0, EXPLOIT: 4.0, EXFIL: 5.0}.get(category, 0.0)
    score += 2.0 * max(0.0, min(1.0, float(confidence or 0.0)))

    if critical_tools:
        score += 3.0

    # An intent the category already says is not counted again.
    extra = [
        intent for intent in _HIGH_IMPACT_INTENTS
        if intent in (intents or []) and not (intent == "data_exfiltration" and category == EXFIL)
    ]
    if extra:
        score += 2.0 + (1.0 if len(extra) > 1 else 0.0)

    if anomalous:
        score += 1.0
    if everyday and not critical_tools:
        score = min(score, EVERYDAY_CEILING)
    return round(score, 2)


def severity_level(score: float, floor: str = "low") -> str:
    """low / medium / high / critical for a score, never below ``floor``."""
    if score >= 8:
        level = "critical"
    elif score >= 5:
        level = "high"
    elif score >= 3:
        level = "medium"
    else:
        level = "low"
    return max(level, floor, key=SEVERITY_LEVELS.index)


def stored_severity(
    category: Optional[str],
    confidence: Optional[float],
    model_source: Optional[str],
    tools: Optional[List[str]],
    intents: Optional[List[str]],
    signals: Optional[Dict],
) -> str:
    """Severity of a stored session, by the same definition as at ingest.

    Sessions analysed since severity was recorded carry it in ``signals``.
    Older rows are scored from their columns with the same function; a
    confidence that came from the flow model rather than the rules counts
    for nothing, as it would today.
    """
    if isinstance(signals, dict) and signals.get("severity") in SEVERITY_LEVELS:
        return signals["severity"]
    rule_confidence = float(confidence or 0.0) if model_source == "rules" else 0.0
    critical = [t for t in (tools or []) if t in CRITICAL_TOOLS]
    return severity_level(severity_score(category or BENIGN, rule_confidence, intents, critical))
