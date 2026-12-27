import copy
import os
import sys
import joblib
import numpy as np
import xgboost as xgb
from sklearn.metrics import f1_score

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from common.config import load
from common.storage import bump, mark, samples
from detect.gatekeeper import FEATURES, ISO_PATH, LABELS_PATH, MODELS_DIR, XGB_PATH

ANCHOR_PATH = os.path.join(MODELS_DIR, 'anchor.npz')


def swap(obj, path):
    tmp = f"{path}.tmp"
    joblib.dump(obj, tmp)
    os.replace(tmp, path)


def save_anchor(x, y, path=ANCHOR_PATH, per_class=200, seed=42):
    rng = np.random.RandomState(seed)
    xs, ys = [], []
    x_arr = np.asarray(x, dtype=np.float32)
    y_arr = np.asarray(y, dtype=np.int32)

    for cls in sorted(np.unique(y_arr)):
        idx = np.where(y_arr == cls)[0]
        if len(idx) > per_class:
            idx = rng.choice(idx, size=per_class, replace=False)
        xs.append(x_arr[idx])
        ys.append(y_arr[idx])

    out_x = np.vstack(xs) if xs else np.empty((0, len(FEATURES)), dtype=np.float32)
    out_y = np.concatenate(ys) if ys else np.empty((0,), dtype=np.int32)
    np.savez_compressed(path, x=out_x, y=out_y)
    return out_x, out_y


def load_anchor(path=ANCHOR_PATH):
    if not path or not os.path.exists(path):
        return None, None
    data = np.load(path)
    return data["x"].astype(np.float32), data["y"].astype(np.int32)


def _predict(model, x):
    arr = np.asarray(x, dtype=np.float32)
    dmat = xgb.DMatrix(arr, feature_names=FEATURES)
    probs = np.asarray(model.predict(dmat), dtype=np.float64)
    if probs.ndim == 2:
        return np.argmax(probs, axis=1)
    return probs.astype(np.int32)


def train_xgb(prev, x_new, y_new, x_anc, y_anc, num_class, cfg=None):
    dist = (cfg or load()).get("distillation", {})
    rounds = int(dist.get("boost_rounds", 20))
    weight_new = float(dist.get("pseudo_weight", 1.0))

    x_mix = np.vstack([x_anc, x_new]).astype(np.float32)
    y_mix = np.concatenate([y_anc, y_new]).astype(np.int32)

    # Balance class weights gently so newly discovered drift classes overcome prior logit deficit
    counts = np.bincount(y_mix, minlength=int(num_class)).astype(np.float64)
    nonzero = counts[counts > 0]
    target = float(np.median(nonzero)) if len(nonzero) else 1.0
    cls_w = np.ones(int(num_class), dtype=np.float32)
    for c in range(int(num_class)):
        if counts[c] > 0:
            cls_w[c] = float(np.clip(target / counts[c], 0.5, 5.0))

    base_w = np.concatenate([
        np.ones(len(y_anc), dtype=np.float32),
        np.full(len(y_new), weight_new, dtype=np.float32)
    ])
    weights = base_w * cls_w[y_mix]

    dtrain = xgb.DMatrix(x_mix, label=y_mix, weight=weights, feature_names=FEATURES)
    params = {
        "objective": "multi:softprob",
        "num_class": int(num_class),
        "max_depth": 6,
        "learning_rate": 0.1,
        "subsample": 0.8,
        "colsample_bytree": 0.8,
        "tree_method": "hist",
        "eval_metric": "mlogloss",
        "seed": 42
    }

    # Detect collapsed-logit novel classes (unseen during initial training -> margin ~ -10)
    novel = False
    if prev is not None and len(x_new) > 0:
        anc_set = set(np.unique(y_anc).tolist())
        new_set = set(np.unique(y_new).tolist())
        if new_set - anc_set:
            novel = True
        else:
            p_old = np.asarray(prev.predict(xgb.DMatrix(x_new, feature_names=FEATURES)), dtype=np.float64)
            if p_old.ndim == 2:
                for cls in new_set:
                    if float(np.mean(p_old[y_new == cls, cls])) < 0.01:
                        novel = True
                        break

    if novel:
        return xgb.train(params, dtrain, num_boost_round=max(rounds, 100))

    return xgb.train(
        params,
        dtrain,
        num_boost_round=rounds,
        xgb_model=prev
    )


def tune_iso(iso, x_benign, alpha=0.2, pct=10.0):
    if iso is None or x_benign is None or len(x_benign) < 5:
        return iso, False
    clone = copy.deepcopy(iso)
    scores = clone.score_samples(np.asarray(x_benign, dtype=np.float32))
    target = float(np.percentile(scores, pct))
    old = float(getattr(clone, "offset_", target))
    clone.offset_ = round((1.0 - alpha) * old + alpha * target, 6)
    return clone, True


def validate(old_xgb, new_xgb, x_val, y_val, min_delta=-0.005):
    old_pred = _predict(old_xgb, x_val)
    new_pred = _predict(new_xgb, x_val)
    old_f1 = float(f1_score(y_val, old_pred, average="macro", zero_division=0))
    new_f1 = float(f1_score(y_val, new_pred, average="macro", zero_division=0))
    delta = round(new_f1 - old_f1, 6)
    return {
        "accepted": bool(delta >= min_delta),
        "old_f1": round(old_f1, 6),
        "new_f1": round(new_f1, 6),
        "delta_f1": delta
    }


def _split(x, y, frac=0.2, seed=42):
    rng = np.random.RandomState(seed)
    tr_idx, va_idx = [], []
    for cls in sorted(np.unique(y)):
        idx = np.where(y == cls)[0]
        rng.shuffle(idx)
        cut = max(1, int(len(idx) * frac)) if len(idx) >= 2 else 0
        va_idx.extend(idx[:cut])
        tr_idx.extend(idx[cut:])
    if not va_idx:
        return x, y, x, y
    return x[tr_idx], y[tr_idx], x[va_idx], y[va_idx]


def run(
    db_path=None,
    anchor_path=ANCHOR_PATH,
    xgb_path=XGB_PATH,
    iso_path=ISO_PATH,
    labels_path=LABELS_PATH,
    cfg=None
):
    conf = cfg or load()
    dist = conf.get("distillation", {})
    min_n = int(dist.get("min_samples", 50))
    min_delta = float(dist.get("min_delta_f1", -0.005))

    rows = samples(unused=True, path=db_path) if db_path else samples(unused=True)
    if len(rows) < min_n:
        return {
            "status": "skipped",
            "reason": f"Need {min_n} verified samples, got {len(rows)}"
        }

    enc = joblib.load(labels_path)
    prev_xgb = joblib.load(xgb_path)
    prev_iso = joblib.load(iso_path) if iso_path and os.path.exists(iso_path) else None

    x_anc, y_anc = load_anchor(anchor_path)
    if x_anc is None or len(y_anc) == 0:
        return {
            "status": "error",
            "reason": "Missing anchor replay buffer"
        }

    known = set(enc.classes_)
    xs, ys, ids = [], [], []
    for row in rows:
        lbl = str(row.get("label", "") or "").strip()
        vec = row.get("features") or []
        if lbl in known and len(vec) == len(FEATURES):
            xs.append(vec)
            ys.append(lbl)
            ids.append(row["id"])

    if len(xs) < min_n:
        return {
            "status": "skipped",
            "reason": f"Only {len(xs)} usable 26-feature samples"
        }

    x_new = np.asarray(xs, dtype=np.float32)
    y_new = enc.transform(ys).astype(np.int32)

    x_tr, y_tr, x_va, y_va = _split(x_anc, y_anc)
    new_xgb = train_xgb(
        prev_xgb,
        x_new,
        y_new,
        x_tr,
        y_tr,
        num_class=len(enc.classes_),
        cfg=conf
    )

    gate = validate(prev_xgb, new_xgb, x_va, y_va, min_delta=min_delta)
    if not gate["accepted"]:
        try:
            if db_path:
                bump("distill_rollbacks", 1.0, path=db_path)
            else:
                bump("distill_rollbacks", 1.0)
        except Exception:
            pass
        return {
            "status": "rollback",
            "samples": len(ids),
            **gate
        }

    swap(new_xgb, xgb_path)

    iso_updated = False
    if prev_iso is not None and "Benign" in known:
        benign_id = int(enc.transform(["Benign"])[0])
        x_ben = x_new[y_new == benign_id]
        if len(x_ben) >= 5:
            new_iso, iso_updated = tune_iso(prev_iso, x_ben)
            if iso_updated:
                swap(new_iso, iso_path)

    if db_path:
        mark(ids, path=db_path)
        bump("distill_runs", 1.0, path=db_path)
        bump("distill_samples", float(len(ids)), path=db_path)
    else:
        mark(ids)
        bump("distill_runs", 1.0)
        bump("distill_samples", float(len(ids)))

    return {
        "status": "updated",
        "samples": len(ids),
        "iso_updated": iso_updated,
        **gate
    }
