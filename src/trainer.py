import gc
import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
import xgboost as xgb
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, classification_report, f1_score, matthews_corrcoef

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detect.gatekeeper import FEATURES
from src.distill import ANCHOR_PATH, save_anchor

DATA_DIR = os.path.join(ROOT, 'data', 'divided')
MODELS_DIR = os.path.join(ROOT, 'models')
os.makedirs(MODELS_DIR, exist_ok=True)


def _pick(name):
    pq_p = os.path.join(DATA_DIR, f'{name}.parquet')
    csv_p = os.path.join(DATA_DIR, f'{name}.csv')
    return pq_p if os.path.exists(pq_p) else csv_p


TRAIN_PATH = _pick('train')
VAL_PATH = _pick('val')
TEST_PATH = _pick('test')

try:
    import torch
    DEVICE = 'cuda' if torch.cuda.is_available() else 'cpu'
except Exception:
    DEVICE = 'cpu'


def stream(path, chunksize=2000000):
    if path.endswith('.parquet'):
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=chunksize):
            yield batch.to_pandas()
    else:
        sample = pd.read_csv(path, nrows=1)
        dtypes = {col: np.float32 for col in sample.columns if col != 'Label'}
        dtypes['Label'] = np.int16
        for chunk in pd.read_csv(path, chunksize=chunksize, dtype=dtypes, low_memory=False):
            yield chunk


def weights(y, num_class):
    """Clipped inverse-frequency sample weights (train split ONLY)."""
    counts = np.bincount(y, minlength=int(num_class)).astype(np.float64)
    nz = counts[counts > 0]
    med = float(np.median(nz)) if len(nz) else 1.0
    cls_w = np.ones(int(num_class), dtype=np.float32)
    for c in range(int(num_class)):
        if counts[c] > 0:
            cls_w[c] = float(np.clip(med / counts[c], 0.5, 10.0))
    return cls_w[y]


def load_train(path=TRAIN_PATH, cap=200000, seed=42):
    """Under-sample majority classes on TRAIN ONLY (never balance val/test)."""
    t = time.time()
    rng = np.random.RandomState(seed)

    if path.endswith('.parquet'):
        df_labels = pd.read_parquet(path, columns=['Label'])
        mask = np.zeros(len(df_labels), dtype=bool)
        for lbl in sorted(df_labels['Label'].unique()):
            idx = np.where(df_labels['Label'].values == lbl)[0]
            chosen = rng.choice(idx, size=cap, replace=False) if len(idx) > cap else idx
            mask[chosen] = True
            print(f"[*] Train class {lbl:2d}: {len(chosen):>7,} flows")
        del df_labels
        gc.collect()

        parts, off = [], 0
        pf = pq.ParquetFile(path)
        for batch in pf.iter_batches(batch_size=2000000):
            n = len(batch)
            bm = mask[off:off + n]
            if np.any(bm):
                parts.append(batch.take(np.where(bm)[0]).to_pandas())
            off += n
        df = pd.concat(parts, ignore_index=True)
    else:
        df = pd.concat(list(stream(path)), ignore_index=True)
        parts = []
        for _, grp in df.groupby('Label'):
            parts.append(grp.sample(n=cap, random_state=seed) if len(grp) > cap else grp)
        df = pd.concat(parts, ignore_index=True)

    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    y = df.pop('Label').to_numpy(dtype=np.int32)
    x = df[FEATURES].to_numpy(dtype=np.float32)
    print(f"[+] Train loaded: {len(x):,} flows | {len(np.unique(y))} classes in {time.time() - t:.2f}s")
    return x, y


def load_split(path, cap=None, seed=42):
    if not path or not os.path.exists(path):
        return None, None
    parts = list(stream(path))
    if not parts:
        return None, None
    df = pd.concat(parts, ignore_index=True)
    if cap and len(df) > cap:
        df = df.sample(n=cap, random_state=seed)
    y = df.pop('Label').to_numpy(dtype=np.int32)
    x = df[FEATURES].to_numpy(dtype=np.float32)
    return x, y


def train_xgb(num_class):
    print(f"\n[*] Training XGBoost (device={DEVICE.upper()}, leakage-free early stopping)")
    t = time.time()
    x_tr, y_tr = load_train(TRAIN_PATH, cap=200000)
    save_anchor(x_tr, y_tr, path=ANCHOR_PATH, per_class=350, seed=42)

    w_tr = weights(y_tr, num_class)
    dtrain = xgb.DMatrix(x_tr, label=y_tr, weight=w_tr, feature_names=FEATURES)

    x_va, y_va = load_split(VAL_PATH, cap=300000)
    evals = [(dtrain, 'train')]
    early = None
    if x_va is not None and len(y_va) > 0:
        dval = xgb.DMatrix(x_va, label=y_va, feature_names=FEATURES)
        evals.append((dval, 'val'))
        early = 25

    params = {
        'objective': 'multi:softprob',
        'num_class': num_class,
        'max_depth': 8,
        'learning_rate': 0.1,
        'subsample': 0.8,
        'colsample_bytree': 0.8,
        'tree_method': 'hist',
        'device': DEVICE,
        'eval_metric': 'mlogloss',
        'seed': 42
    }

    booster = xgb.train(
        params,
        dtrain,
        num_boost_round=500,
        evals=evals,
        early_stopping_rounds=early,
        verbose_eval=50
    )

    out = os.path.join(MODELS_DIR, 'XGBoost.pkl')
    joblib.dump(booster, out)
    print(f"[+] Saved XGBoost ({booster.best_iteration + 1 if early else 500} rounds): {out} in {time.time() - t:.2f}s")
    return booster


def train_iso(enc):
    print("\n[*] Training IsolationForest (Benign train flows only, pure numpy)")
    t = time.time()
    benign_id = int(enc.transform(['Benign'])[0]) if 'Benign' in enc.classes_ else 0
    x_tr, y_tr = load_train(TRAIN_PATH, cap=200000)
    x_ben = x_tr[y_tr == benign_id]
    if len(x_ben) > 100000:
        idx = np.random.RandomState(42).choice(len(x_ben), size=100000, replace=False)
        x_ben = x_ben[idx]

    model = IsolationForest(
        n_estimators=200,
        contamination='auto',
        random_state=42,
        n_jobs=-1
    )
    model.fit(x_ben)
    model.offset_ = float(np.percentile(model.score_samples(x_ben), 10))

    out = os.path.join(MODELS_DIR, 'IsolationForest.pkl')
    joblib.dump(model, out)
    print(f"[+] Saved IsolationForest ({len(x_ben):,} benign flows, offset={model.offset_:.4f}): {out} in {time.time() - t:.2f}s")
    return model


def evaluate(model, enc, name='XGBoost'):
    print(f"\n[*] Evaluating {name} on held-out test set: {TEST_PATH}")
    t = time.time()
    benign_id = int(enc.transform(['Benign'])[0]) if 'Benign' in enc.classes_ else 0
    preds, y_true = [], []

    for chunk in stream(TEST_PATH, chunksize=2000000):
        yc = chunk.pop('Label').to_numpy(dtype=np.int32)
        xc = chunk[FEATURES].to_numpy(dtype=np.float32)
        if name == 'XGBoost':
            probs = model.predict(xgb.DMatrix(xc, feature_names=FEATURES))
            preds.append(np.argmax(probs, axis=1))
            y_true.append(yc)
        else:
            preds.append((model.predict(xc) == -1).astype(np.int32))
            y_true.append((yc != benign_id).astype(np.int32))

    yt = np.concatenate(y_true)
    yp = np.concatenate(preds)

    if name == 'XGBoost':
        present = sorted(np.unique(yt).tolist())
        yt_b = (yt != benign_id).astype(int)
        yp_b = (yp != benign_id).astype(int)
        fp = int(np.sum((yt_b == 0) & (yp_b == 1)))
        tn = int(np.sum((yt_b == 0) & (yp_b == 0)))
        print(classification_report(yt, yp, labels=present, target_names=[str(enc.classes_[i]) for i in present], zero_division=0))
        print(
            f"[+] Summary: Acc={accuracy_score(yt, yp):.4f} | "
            f"Macro-F1={f1_score(yt, yp, labels=present, average='macro', zero_division=0):.4f} | "
            f"Bin-F1={f1_score(yt_b, yp_b, zero_division=0):.4f} | "
            f"MCC={matthews_corrcoef(yt_b, yp_b):.4f} | "
            f"FPR={fp / max(fp + tn, 1):.4f} ({time.time() - t:.2f}s)"
        )
    else:
        print(classification_report(yt, yp, target_names=['Benign', 'Anomaly'], zero_division=0))
        print(f"[+] MCC={matthews_corrcoef(yt, yp):.4f} ({time.time() - t:.2f}s)")


def main():
    t0 = time.time()
    enc = joblib.load(os.path.join(MODELS_DIR, 'labels.pkl'))
    num_class = len(enc.classes_)
    print(f"[*] Train: {TRAIN_PATH} | Val: {VAL_PATH} | Test: {TEST_PATH} | Classes: {num_class}")

    xgb_model = train_xgb(num_class)
    evaluate(xgb_model, enc, name='XGBoost')

    iso_model = train_iso(enc)
    evaluate(iso_model, enc, name='IsolationForest')
    print(f"[+] FINISH in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
