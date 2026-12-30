"""Measure the anomaly detector and the clusterer on real sessions.

    python -m app.tools.eval_behaviour --fit day1.jsonl --test day2.jsonl day3.jsonl \\
        --dataset-description "CyberLab honeynet, 12% of each day" --out ../docs/evaluation/behaviour-<date>.json

Both models are fitted by the code that fits them in production, on the
first file alone, and then see later days as ingest would. Sessions come
from ``tools/real_attacks/sessions.py``, which gives each a ``campaign``: the
script it ran with everything variable masked, or, when it ran none, how it
went (only connected, only failed to log in, only opened tunnels). Neither
model sees that; it is what they are judged against.

**The anomaly detector** claims to say how unusual a session is. Two things
are unusual by construction, whatever the detector thinks:

* a campaign that had never been seen when it was fitted (``new``);
* a campaign with under one session in a thousand on the day (``rare``).

For each, the area under the ROC curve of the score: 0.5 is a coin, 1.0
ranks every such session above every other. And of the sessions it *flags*,
how many are such sessions, against their share of all sessions.

**The clusterer** claims sessions that behave alike share a cluster. The
adjusted Rand index and V-measure compare its clusters with the campaigns:
0 is chance, 1 is identical grouping. With at most a handful of clusters for
hundreds of campaigns completeness matters more than homogeneity: one
campaign should not be scattered.

Volume is one botnet's. Every figure is given over sessions and again with
each campaign weighing the same.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, Sequence

import numpy as np

RARE = 1e-3


def read(path: str, limit: Optional[int] = None) -> List[Dict]:
    out = []
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            out.append(json.loads(line))
            if limit and len(out) >= limit:
                break
    return out


def auc(scores: Sequence[float], positive: Sequence[bool], weight: Sequence[float]) -> Optional[float]:
    from sklearn.metrics import roc_auc_score

    if not any(positive) or all(positive):
        return None
    return round(float(roc_auc_score(positive, scores, sample_weight=weight)), 3)


def per_campaign_weight(campaigns: Sequence[str]) -> np.ndarray:
    counts = Counter(campaigns)
    return np.array([1.0 / counts[c] for c in campaigns])


def features(sessions: List[Dict]) -> Dict[str, list]:
    """What each model is given, built by the code ingest uses."""
    from app.ai.anomaly_detector import features_from_session
    from app.ai.clustering import default_features, extract
    from app.ai.session_view import run_rules

    names = default_features()
    vectors, rows, known = [], [], {}
    for session in sessions:
        text = json.dumps([session["protocol"], session["commands"]])
        # Sessions of one campaign often repeat to the byte.
        if text not in known:
            known[text] = run_rules(session)
        vectors.append(extract(session, known[text], names))
        rows.append(features_from_session(session))
    return {"cluster": vectors, "anomaly": rows}


def judge_anomaly(detector, rows: List[Dict], campaigns: List[str], seen: set) -> Dict:
    results = detector.detect_batch(rows)
    scores = [r["anomaly_score"] for r in results]
    flagged = np.array([r["is_anomalous"] for r in results])
    counts, total = Counter(campaigns), len(campaigns)
    truth = {
        "new": np.array([c not in seen for c in campaigns]),
        "rare": np.array([counts[c] / total < RARE for c in campaigns]),
    }
    even, equal = np.ones(total), per_campaign_weight(campaigns)
    report: Dict = {"flagged_share": round(float(flagged.mean()), 4)}
    for name, positive in truth.items():
        report[name] = {
            "sessions": int(positive.sum()), "campaigns": len({c for c, p in zip(campaigns, positive) if p}),
            "share_of_all": round(float(positive.mean()), 4),
            "share_of_flagged": round(float(positive[flagged].mean()), 4) if flagged.any() else None,
            "found": round(float(flagged[positive].mean()), 4) if positive.any() else None,
            "auc": auc(scores, positive, even), "auc_campaigns_equal": auc(scores, positive, equal),
        }
    return report


def judge_clusters(labels: Sequence[int], campaigns: List[str]) -> Dict:
    from sklearn.metrics import adjusted_rand_score, homogeneity_completeness_v_measure

    homogeneity, completeness, v_measure = homogeneity_completeness_v_measure(campaigns, labels)
    largest, agree = Counter(campaigns), []
    for campaign, count in largest.items():
        if count >= 5:
            inside = Counter(label for label, c in zip(labels, campaigns) if c == campaign)
            agree.append(inside.most_common(1)[0][1] / count)
    return {
        "clusters_used": len(set(labels)), "campaigns": len(largest),
        "adjusted_rand": round(float(adjusted_rand_score(campaigns, labels)), 3),
        "homogeneity": round(float(homogeneity), 3), "completeness": round(float(completeness), 3),
        "v_measure": round(float(v_measure), 3),
        # Of a campaign's sessions, how many are in the cluster most of them
        # are in; the mean over campaigns with five sessions or more.
        "campaign_kept_together": round(float(np.mean(agree)), 3) if agree else None,
    }


def evaluate(fit: List[Dict], tests: Dict[str, List[Dict]]) -> Dict:
    from app.ai.anomaly_detector import AnomalyDetector
    from app.ai.clustering import BehaviouralClusterer, default_features

    seen = {s["campaign"] for s in fit}
    built = features(fit)
    with tempfile.TemporaryDirectory() as folder:
        detector = AnomalyDetector(str(Path(folder) / "anomaly.pkl"))
        clusterer = BehaviouralClusterer(str(Path(folder) / "clusters.pkl"))
        fitted = detector.fit(built["anomaly"])
        grouped = clusterer.fit(np.array(built["cluster"]), default_features())
        report: Dict = {
            "fit": {
                "sessions": len(fit), "campaigns": len(seen), "contamination_assumed": fitted["contamination"],
                "clusters": grouped["k"], "silhouette": grouped["silhouette"], "cluster_sizes": grouped["sizes"],
            },
            "test": {},
        }
        for name, sessions in tests.items():
            built = features(sessions)
            campaigns = [s["campaign"] for s in sessions]
            assigned = [clusterer.assign(v) for v in built["cluster"]]
            report["test"][name] = {
                "sessions": len(sessions),
                "anomaly": judge_anomaly(detector, built["anomaly"], campaigns, seen),
                "clusters": {
                    **judge_clusters([a["cluster"] for a in assigned], campaigns),
                    "called_outliers": round(float(np.mean([a["is_outlier"] for a in assigned])), 4),
                },
            }
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    from app.ai.provenance import git_revision

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fit", required=True)
    parser.add_argument("--test", nargs="+", required=True)
    parser.add_argument("--limit", type=int, help="read at most this many sessions of each file")
    parser.add_argument("--dataset-description", required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    report = {
        "git_revision": git_revision(), "dataset": args.dataset_description,
        "fit_file": Path(args.fit).name, "limit_per_file": args.limit,
        **evaluate(read(args.fit, args.limit), {Path(p).stem: read(p, args.limit) for p in args.test}),
    }
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        args.out.write_text(text, encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
