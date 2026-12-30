# Measured against real attacks (30 December 2026)

[Back to the evaluation results](../README.md) ·
[How to run these tools](../../../tools/real_attacks/README.md)

The deployment has still not been exposed, and **nothing here was captured by
it**. These figures use attacks that other people's honeypots recorded and
published, a real Ubuntu 20.04, and labels given by outside experts. They say
how the software treats real attackers' input. They do not say what this
deployment would attract.

## 1. Does the shell answer like the server it claims to be?

37,754 sessions that ran commands, from three public captures, reduce to 446
distinct attacks and 667 distinct command lines. Each line that could safely
be run was run on real Ubuntu 20.04 and sent to the honeypot by the stock
OpenSSH client. An answer *contradicts* a server when it is silent where the
server speaks, speaks where it is silent, returns another exit status, or
sends errors down the output stream.

| Held-out lines only | Before this work | Cowrie 3.1.14 | **Now** |
|---|---|---|---|
| Ordinary commands (108) | 47.2% | 87.0% | **98.1%** |
| Downloads (6) | 2 of 6 | not a fair test | **6 of 6** |
| Lines bash cannot parse (24) | 1 of 24 | not a fair test | **24 of 24** |
| All of them (138) | 39.1% | not a fair test | **98.6%** |

| Development and held-out lines | Before this work | Cowrie 3.1.14 | **Now** |
|---|---|---|---|
| Ordinary commands (372) | 52.4% | 88.2% | **99.2%** |
| All of them (479) | 42.8% | not a fair test | **99.4%** |
| Ordinary commands, weighted by sessions | 87.3% | 99.4% | 100.0% |

Quote the first table. Weighted by sessions there is little to tell apart: a
few scripts make up nearly all traffic, and Cowrie answers those well.

The tables were measured on 30 December 2026. The engine has changed since and
has not been measured over SSH again. Asked directly, in process, the version
of 31 December answers 97.9% of all lines and 97.1% of the held-out ones
consistently with a server.

**"Held out" is weaker than it sounds.** The split is by command line, and
attackers copy each other: most held-out lines have the words, or at least the
set of programs, of some development line. Only 33 of the 138 have neither.
The engine answers 32 of those 33 (97.0%) consistently with a server.

What the figures leave out:

- **It is a test of single commands.** Each line is one login over SSH that
  runs one command without a terminal, from an address of its own. Sessions
  at a prompt, Telnet, file transfers and coming back later are covered by
  tests only. Lines that touch files under `/dev` were not compared.
- **117 of the 667 lines were not compared**, because running them might run
  something of the attacker's, or takes a program that is not on the list of
  safe ones. The largest campaign of all is among them: 14,286 sessions
  piping a base64 script into bash. The engine does answer these, and tests
  cover them, but no figure here vouches for it.
- **71 of the 550 compared lines have no verdict.** They ask about state a
  sandbox lacks, such as running services. A further 80 are judged on whether
  there is an answer, its status and its stream, but not on its words, because
  those describe another machine.
- **Most of what was wrong before was one fault.** 200 of the 274
  contradictions are error text on standard output. Without that fault the
  engine before this work would have reached at most 84.6% of all lines.
- **"Consistent" is not "identical".** 374 of the 479 answers have the same
  words as the real server's, once numbers and the host's name are masked.

| Threat to validity | Effect |
|---|---|
| Most captures come from Cowrie | An attack that failed on Cowrie may never have sent its next line. This favours Cowrie. |
| 189 of the 479 lines come only from an LLM honeypot (CTU) | Nobody has seen them used against a server. On the 290 lines a conventional honeypot recorded, the figures are 39.7% before and 100% now. |
| Cowrie imitates another system | It plays a newer Debian. That bash returns 2 for a line it cannot parse, where Ubuntu 20.04 returns 1, so those lines say nothing against it. A few of the remaining contradictions (no `/root/.ssh`, no `ss`) are also differences a real Debian could show. |
| Cowrie really downloads | It had no network here, so its downloads failed. On a deployment they would not. |
| The engine was improved on seven lines in ten of this corpus | Hence the held-out table. |
| The reference's downloads come from a server in the sandbox | Every address answers with the same harmless file, so what a real attacker's server would have said is not known. |
| One line per login, each from its own address | State carried between lines or visits is covered by tests, not by this figure. |

Files: `parity-*.json`.

## 2. Do the rules name the tactics experts name?

359 sessions from CZ.NIC's Honeypot as a Service, in which the LogPrécis
authors gave every statement one ATT&CK tactic. Two campaigns in five are held
out; the rules were improved on the others only.

| Held-out sessions (145) | Before | Now |
|---|---|---|
| Pooled F1, tactics as ATT&CK files them | 0.68 (0.62 to 0.74) | **0.79** (0.73 to 0.84) |
| Pooled F1, as the corpus files them | 0.73 (0.66 to 0.79) | **0.88** (0.84 to 0.91) |
| Sessions with every tactic right, as the corpus files them | 44% | **70%** |
| Defense Evasion alone (20 sessions), as ATT&CK files it | 0.41 | **0.38, worse** |
| Defense Evasion alone, as the corpus files it | 0.43 | **0.71** |

The brackets are 95% intervals from resampling whole campaigns.

| Threat to validity | Effect |
|---|---|
| The corpus and ATT&CK disagree | `chmod +x` and decoding are Defense Evasion in ATT&CK and Execution in the corpus; stopping a firewall is Impact there. The rules follow ATT&CK, so both figures are given. The five refiled findings were chosen on development sessions. |
| The interval overlaps | On ATT&CK's filing the two intervals just touch. The same sessions are in both, so the improvement is firmer than that suggests, but it was not tested separately. |
| Weakest: Defense Evasion | The rules report it for `chmod +x` and for decoding, as ATT&CK does and the corpus does not. They now find more of both, so on ATT&CK's filing its precision fell from 0.29 to 0.26. |
| The halves are not strangers | A campaign is a distinct masked script, and the split is by script. 33 of the 145 held-out sessions run the same set of programs as some development session, and a few malware file names occur in both halves. The held-out figure is therefore somewhat flattering. |
| Tactics per session, not per statement | Finding the right tactic for the wrong reason counts as right. |

Files: `expert-tactics*.json`. They hold scores only: the session text may
not be redistributed.

## 3. Do the behaviour models see anything?

Both models were fitted by the production code on the first 6,000 sessions of
3 December 2019, in a published 12% sample of that day, and judged on as many
from two later days. They are judged against campaigns, which they are never
told about.

| | 6 December | 8 December |
|---|---|---|
| Clusters against campaigns, adjusted Rand index, before | 0.10 | 0.16 |
| **now** | **0.69** | **0.66** |
| Anomaly detector: share of all sessions flagged | 2.1% | 2.6% |
| Share of sessions from never-seen campaigns flagged | 2 of 2 | 45 of 46 |

The clusterer used to put 97% of sessions in one group. The anomaly detector
was not changed, apart from speed.

| Threat to validity | Effect |
|---|---|
| Few new campaigns | 2 and 5 on the two days. "45 of 46" is mostly one campaign. Weighing campaigns equally, the detector ranks new ones little better than chance (AUC 0.55 and 0.63). **It finds campaigns that behave differently, not new ones as such.** |
| Another honeypot's sessions, from 2019 | A model fitted here must be fitted on this deployment's own sessions, which the scheduler does. |
| A campaign is defined by its masked script | Two scripts by one author count as two. |
| Clusters and campaigns come from the same commands | The clusterer sees counts drawn from the commands that define the campaign, so sessions of one campaign look alike by construction. The figures show that it no longer lumps campaigns together, not that it finds something the scripts do not already say. |
| The clusterer was designed on October days | 3, 6 and 8 December were not used for that, except that the old clusterer had been measured on 8 December first. |

Files: `behaviour*.json`.

## About the files

The measurements were taken before the work was committed, so the tools could
only record a modified checkout. The `code` and `measured` fields at the top
of each file were written by hand in place of that; everything below them is
as the tool wrote it. Run the tools again on a released version before
quoting a figure for it.
