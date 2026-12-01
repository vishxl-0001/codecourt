"""Train the LEARNED MODERATOR: a model that predicts whether a candidate issue is a real bug.

  python train_verifier.py

Data: every court_* run logged by benchmark.py (agent findings + static analysis + moderator verdict + ground truth).
Validation: GROUPED cross-validation (all samples from one bug family stay in the same fold), so the model is always
tested on bug types it was not trained on. Output: models/verifier.joblib + models/verifier_report.json (+ database row)."""
import json
import os
import sys
import time

import joblib
import numpy as np
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, brier_score_loss, roc_auc_score
from sklearn.model_selection import GroupKFold, cross_val_predict
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

import db
import features as F

HERE = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.getenv("CODECOURT_MODELS", os.path.join(HERE, "models"))
MODELS = {"logreg": lambda: make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000)),
          "gboost": lambda: GradientBoostingClassifier(n_estimators=120, max_depth=2, learning_rate=0.08, random_state=0)}


def load():
    runs = db.rows("SELECT r.id run, r.static_json, s.id sid, s.grp, s.is_clean FROM runs r JOIN samples s ON s.id=r.sample_id "
                   "WHERE r.system LIKE 'court%' AND r.error IS NULL")
    cands, infos = [], []
    for r in runs:
        comments = db.rows("SELECT agent, round, line, severity, stance, reply_to FROM findings WHERE run_id=?", (r["run"],))
        v = db.rows("SELECT issues_json FROM verdicts WHERE run_id=?", (r["run"],))
        issues = json.loads(v[0]["issues_json"]) if v else []
        bugs = [b["line"] for b in db.rows("SELECT line FROM bugs WHERE sample_id=?", (r["sid"],))]
        infos.append({"run": r["run"], "bugs": bugs, "clean": r["is_clean"]})
        for k in F.build(comments, json.loads(r["static_json"] or "[]"), issues):
            cands.append({"run": r["run"], "grp": r["grp"], "x": k["x"], "y": F.label(k, bugs), "line": k["line"]})
    return cands, infos


def prf(y, pred):
    tp, fp, fn = int(((y == 1) & (pred == 1)).sum()), int(((y == 0) & (pred == 1)).sum()), int(((y == 1) & (pred == 0)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def calibration(y, p, bins=10):
    out, ece = [], 0.0
    idx = np.minimum((p * bins).astype(int), bins - 1)
    for b in range(bins):
        m = idx == b
        if m.any():
            out.append({"bin": f"{b/bins:.1f}-{(b+1)/bins:.1f}", "predicted": float(p[m].mean()), "actual": float(y[m].mean()), "n": int(m.sum())})
            ece += m.mean() * abs(p[m].mean() - y[m].mean())
    return out, float(ece)


def system_level(cands, infos, keep):
    pred = {i["run"]: [] for i in infos}
    for c, k in zip(cands, keep):
        if k:
            pred[c["run"]].append(c["line"])
    tp = fp = fn = alarm = clean = 0
    for i in infos:
        a, b, c = F.match_counts(pred[i["run"]], i["bugs"])
        tp += a; fp += b; fn += c
        if i["clean"]:
            clean += 1; alarm += 1 if pred[i["run"]] else 0
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0,
            "false_alarm": alarm / clean if clean else None}


def learning_curve(make, X, y, groups, fracs=(0.1, 0.2, 0.4, 0.6, 0.8, 1.0), seed=0):
    """How does performance on UNSEEN bug families change as the training set grows? (the answer to 'what does more data do?')"""
    rng = np.random.RandomState(seed)
    splits = list(GroupKFold(n_splits=min(5, len(set(groups)))).split(X, y, groups))
    out = []
    for f in fracs:
        rocs, prs, ns = [], [], []
        for tr, te in splits:
            idx = rng.choice(tr, size=min(max(20, int(len(tr) * f)), len(tr)), replace=False)
            if len(set(y[idx])) < 2 or len(set(y[te])) < 2:
                continue
            p = make().fit(X[idx], y[idx]).predict_proba(X[te])[:, 1]
            rocs.append(roc_auc_score(y[te], p)); prs.append(average_precision_score(y[te], p)); ns.append(len(idx))
        if rocs:
            out.append({"frac": f, "n_train": int(np.mean(ns)), "roc_auc": float(np.mean(rocs)), "pr_auc": float(np.mean(prs))})
    return out


def main(log=print):
    log("Loading logged reviews from the database...")
    cands, infos = load()
    if not cands:
        log("No court_* reviews in the database yet. Run: python benchmark.py --systems court_r1"); return None
    X = np.array([c["x"] for c in cands], float)
    y = np.array([c["y"] for c in cands])
    groups = [c["grp"] for c in cands]
    ng, pos = len(set(groups)), int(y.sum())
    log(f"{len(y)} candidate issues from {len(infos)} reviews | {pos} real bugs, {len(y)-pos} false alarms | {ng} bug families")
    if ng < 3 or pos < 10 or len(y) - pos < 10:
        log("Not enough data to train safely (need >=3 bug families and >=10 examples of each class). Review more samples first."); return None
    cv, res, oof = GroupKFold(n_splits=min(5, ng)), {}, {}
    for name, make in MODELS.items():
        log(f"Cross-validating {name} (it is always tested on bug families it never saw in training)...")
        try:
            p = cross_val_predict(make(), X, y, groups=groups, cv=cv, method="predict_proba")[:, 1]
        except ValueError as e:
            log(f"skipped {name}: {e}"); continue
        oof[name] = p
        res[name] = {"roc_auc": float(roc_auc_score(y, p)), "pr_auc": float(average_precision_score(y, p)),
                     "brier": float(brier_score_loss(y, p)), "ece": calibration(y, p)[1]}
    best = max(res, key=lambda n: res[n]["pr_auc"])
    log(f"Selected {best} (highest PR-AUC). Choosing the decision threshold...")
    p = oof[best]
    thr = float(max(np.linspace(0.05, 0.95, 19), key=lambda t: prf(y, (p >= t).astype(int))[2]))   # tuned on out-of-fold predictions
    mk, n_ag = X[:, F.FEATURES.index("mod_kept")] == 1, X[:, F.FEATURES.index("n_agents")]
    methods = {"moderator_only": mk, "any_agent": X[:, 0] > 0, "two_agents": n_ag >= 2, "verifier": p >= thr, "moderator_verifier": mk & (p >= thr)}
    log("Measuring the effect on whole reviews: does the verifier remove false alarms without losing real bugs?")
    sysl = {m: system_level(cands, infos, k) for m, k in methods.items()}
    clu = {m: dict(zip(("precision", "recall", "f1"), prf(y, k.astype(int)))) for m, k in methods.items()}
    log("Learning curve: training on 10% ... 100% of the data and testing on unseen bug families...")
    curve = learning_curve(MODELS[best], X, y, groups)
    log("Fitting the final model on all data and saving it...")
    final = MODELS[best]().fit(X, y)
    est = final.named_steps["logisticregression"].coef_[0] if best == "logreg" else final.feature_importances_
    top = sorted(zip(F.FEATURES, map(float, est)), key=lambda t: -abs(t[1]))[:6]
    cal, ece = calibration(y, p)
    os.makedirs(MODELS_DIR, exist_ok=True)
    path = os.path.join(MODELS_DIR, "verifier.joblib")
    joblib.dump({"model": final, "features": F.FEATURES, "threshold": thr, "name": best}, path)
    report = {"name": best, "trained_at": time.time(), "n_candidates": len(y), "n_positive": pos, "n_runs": len(infos), "groups": ng,
              "folds": min(5, ng), "threshold": thr, "cv": res, "ece": ece, "calibration": cal, "top_features": top,
              "system_level": sysl, "cluster_level": clu, "learning_curve": curve}
    json.dump(report, open(os.path.join(MODELS_DIR, "verifier_report.json"), "w"), indent=2)
    db.save_model(best, report, path)
    log(f"Done. Best model: {best}, threshold {thr:.2f}, grouped {min(5, ng)}-fold CV.")
    for n, r in res.items():
        log(f"  {n}: ROC-AUC {r['roc_auc']:.3f} | PR-AUC {r['pr_auc']:.3f} | Brier {r['brier']:.3f} | calibration error {r['ece']:.3f}")
    for m, r in sysl.items():
        log(f"  {m}: precision {100*r['precision']:.1f}% | recall {100*r['recall']:.1f}% | F1 {r['f1']:.2f}")
    log("Saved: " + path)
    return report


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
