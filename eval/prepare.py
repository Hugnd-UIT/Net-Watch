import argparse
import glob
import os
import sys
import joblib
import numpy as np
import pandas as pd

ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detect.gatekeeper import FEATURES, LABELS_PATH
from src.parser import LABELS
from src.distill import ANCHOR_PATH, save_anchor

RAW_DIR = os.path.join(ROOT, 'data', 'raw')
OUT_PATH = os.path.join(ROOT, 'eval', 'bundle.npz')


def _clean_label(series):
    txt = (
        series.astype(str)
        .str.strip()
        .str.replace('\ufffd', '-', regex=False)
        .str.replace('–', '-', regex=False)
        .str.replace('—', '-', regex=False)
    )
    return txt.map(LABELS).fillna(txt)


def _sample_csv(path, cap, known, rng):
    needed = set(FEATURES + ['Label'])
    rows = []
    seen = 0
    try:
        chunks = pd.read_csv(
            path,
            usecols=lambda c: c.strip() in needed,
            chunksize=200000,
            low_memory=False,
            encoding_errors='replace'
        )
    except Exception:
        return None

    for chunk in chunks:
        chunk.columns = chunk.columns.str.strip()
        if any(col not in chunk.columns for col in FEATURES + ['Label']):
            continue

        chunk['Label'] = _clean_label(chunk['Label'])
        chunk = chunk[chunk['Label'].isin(known)].copy()
        if chunk.empty:
            continue

        for col in FEATURES:
            chunk[col] = pd.to_numeric(chunk[col], errors='coerce')
        chunk.replace([np.inf, -np.inf], np.nan, inplace=True)
        chunk.dropna(subset=FEATURES, inplace=True)
        if chunk.empty:
            continue

        take = min(len(chunk), max(1, cap - seen))
        if take < len(chunk):
            idx = rng.choice(len(chunk), size=take, replace=False)
            chunk = chunk.iloc[idx]
        rows.append(chunk[FEATURES + ['Label']])
        seen += len(chunk)
        if seen >= cap:
            break

    if not rows:
        return None
    return pd.concat(rows, ignore_index=True)


def prepare(cap_file=3000, out=OUT_PATH, save_anc=True, seed=42):
    rng = np.random.RandomState(seed)
    enc = joblib.load(LABELS_PATH)
    known = set(enc.classes_)

    ddos_tr = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DDoS2019', 'train', '*.csv')))
    ddos_te = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DDoS2019', 'test', '*.csv')))
    dos_all = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DoS2017', '*.csv')))

    tr_dfs, te_dfs = [], []

    print(f"[*] Sampling CIC-DDoS2019 train ({len(ddos_tr)} files)...")
    for path in ddos_tr:
        df = _sample_csv(path, cap_file, known, rng)
        if df is not None:
            tr_dfs.append(df)

    print(f"[*] Sampling CIC-DDoS2019 test ({len(ddos_te)} files, includes unseen Portmap)...")
    for path in ddos_te:
        df = _sample_csv(path, cap_file, known, rng)
        if df is not None:
            te_dfs.append(df)

    print(f"[*] Sampling CIC-DoS2017 ({len(dos_all)} files, 70/30 stratified split)...")
    for path in dos_all:
        df = _sample_csv(path, cap_file, known, rng)
        if df is None:
            continue
        for _, grp in df.groupby('Label'):
            idx = np.arange(len(grp))
            rng.shuffle(idx)
            cut = int(len(idx) * 0.7)
            if cut > 0:
                tr_dfs.append(grp.iloc[idx[:cut]])
            if cut < len(idx):
                te_dfs.append(grp.iloc[idx[cut:]])

    if not tr_dfs or not te_dfs:
        raise RuntimeError("No CSV data found under data/raw/")

    tr_df = pd.concat(tr_dfs, ignore_index=True)
    te_df = pd.concat(te_dfs, ignore_index=True)

    # Leakage-aware imputation using train medians only
    medians = tr_df[FEATURES].median()
    x_tr = tr_df[FEATURES].fillna(medians).to_numpy(dtype=np.float32)
    y_tr = enc.transform(tr_df['Label']).astype(np.int32)

    x_te = te_df[FEATURES].fillna(medians).to_numpy(dtype=np.float32)
    y_te = enc.transform(te_df['Label']).astype(np.int32)

    os.makedirs(os.path.dirname(out), exist_ok=True)
    np.savez_compressed(
        out,
        x_tr=x_tr,
        y_tr=y_tr,
        x_te=x_te,
        y_te=y_te,
        classes=np.array(enc.classes_)
    )

    print(f"[+] Saved eval bundle: {out}")
    print(f"    Train: {len(y_tr):,} flows ({len(np.unique(y_tr))} classes)")
    print(f"    Test:  {len(y_te):,} flows ({len(np.unique(y_te))} classes)")

    if save_anc:
        ax, ay = save_anchor(x_tr, y_tr, path=ANCHOR_PATH, per_class=200, seed=seed)
        print(f"[+] Saved anchor replay buffer: {ANCHOR_PATH} ({len(ay):,} flows)")

    return out


def main():
    ap = argparse.ArgumentParser(description="Build compact cross-day evaluation bundle from data/raw")
    ap.add_argument("--cap", type=int, default=3000, help="Max rows sampled per CSV file")
    ap.add_argument("--out", default=OUT_PATH, help="Output .npz path")
    args = ap.parse_args()
    prepare(cap_file=args.cap, out=args.out)


if __name__ == "__main__":
    main()
