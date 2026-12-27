import argparse
import glob
import io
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
from src.distill import ANCHOR_PATH, save_anchor
from src.parser import LABELS

RAW_DIR = os.path.join(ROOT, 'data', 'raw')
OUT_PATH = os.path.join(ROOT, 'eval', 'bundle.npz')
SEEK_MB = 350


def _clean_label(series):
    txt = (
        series.astype(str)
        .str.strip()
        .str.replace('\ufffd', '-', regex=False)
        .str.replace('–', '-', regex=False)
        .str.replace('—', '-', regex=False)
    )
    return txt.map(LABELS).fillna(txt)


def _clean_df(chunk, known):
    chunk.columns = chunk.columns.str.strip()
    needed = FEATURES + ['Label']
    if any(col not in chunk.columns for col in needed):
        return None
    sub = chunk[needed].copy()
    sub['Label'] = _clean_label(sub['Label'])
    sub = sub[sub['Label'].isin(known)]
    if sub.empty:
        return None
    for col in FEATURES:
        sub[col] = pd.to_numeric(sub[col], errors='coerce')
    sub.replace([np.inf, -np.inf], np.nan, inplace=True)
    sub.dropna(subset=FEATURES, inplace=True)
    return sub if not sub.empty else None


def _reservoir_add(store, counts, df, cap, rng):
    for lbl, grp in df.groupby('Label'):
        rows = grp[FEATURES].to_numpy(dtype=np.float32)
        n = len(rows)
        if lbl not in store:
            if n <= cap:
                store[lbl] = rows.copy()
            else:
                idx = rng.choice(n, size=cap, replace=False)
                store[lbl] = rows[idx].copy()
            counts[lbl] = n
            continue

        cur = store[lbl]
        seen = counts[lbl]
        if len(cur) < cap:
            need = cap - len(cur)
            if n <= need:
                store[lbl] = np.vstack([cur, rows])
                counts[lbl] = seen + n
                continue
            store[lbl] = np.vstack([cur, rows[:need]])
            rows = rows[need:]
            seen += need
            n = len(rows)

        # Vectorized reservoir replacement
        idxs = rng.randint(0, seen + np.arange(1, n + 1))
        hit = np.where(idxs < cap)[0]
        if len(hit) > 0:
            store[lbl][idxs[hit]] = rows[hit]
        counts[lbl] = seen + n


def _sample_full(path, cap, known, rng):
    needed = set(FEATURES + ['Label'])
    store, counts = {}, {}
    try:
        chunks = pd.read_csv(
            path,
            usecols=lambda c: c.strip() in needed,
            chunksize=250000,
            low_memory=False,
            encoding_errors='replace'
        )
    except Exception:
        return None

    for chunk in chunks:
        sub = _clean_df(chunk, known)
        if sub is not None:
            _reservoir_add(store, counts, sub, cap, rng)

    return _pack(store)


def _sample_seek(path, cap, known, rng, offsets=8, rows_per=15000):
    fsize = os.path.getsize(path)
    store, counts = {}, {}
    needed = set(FEATURES + ['Label'])

    with open(path, 'rb') as f:
        header = f.readline().decode('utf-8', errors='replace').strip()
        if not header:
            return None
        cols = [c.strip() for c in header.split(',')]

        for k in range(offsets):
            pos = int((fsize * k) / offsets)
            f.seek(pos)
            if pos > 0:
                f.readline()  # align to next complete line
            buf = [header + '\n']
            for _ in range(rows_per):
                line = f.readline()
                if not line:
                    break
                buf.append(line.decode('utf-8', errors='replace'))
            if len(buf) <= 1:
                continue
            try:
                chunk = pd.read_csv(
                    io.StringIO(''.join(buf)),
                    usecols=lambda c: c.strip() in needed,
                    low_memory=False
                )
            except Exception:
                continue
            sub = _clean_df(chunk, known)
            if sub is not None:
                _reservoir_add(store, counts, sub, cap, rng)

    return _pack(store)


def _pack(store):
    if not store:
        return None
    dfs = []
    for lbl, mat in store.items():
        df = pd.DataFrame(mat, columns=FEATURES)
        df['Label'] = lbl
        dfs.append(df)
    return pd.concat(dfs, ignore_index=True)


def _sample_csv(path, cap, known, rng):
    mb = os.path.getsize(path) / (1024 * 1024)
    if mb > SEEK_MB:
        return _sample_seek(path, cap, known, rng)
    return _sample_full(path, cap, known, rng)


def _strat_split(df, frac, rng):
    tr, te = [], []
    for _, grp in df.groupby('Label'):
        idx = np.arange(len(grp))
        rng.shuffle(idx)
        cut = max(1, int(len(idx) * frac)) if len(idx) >= 2 else len(idx)
        tr.append(grp.iloc[idx[:cut]])
        if cut < len(idx):
            te.append(grp.iloc[idx[cut:]])
    return pd.concat(tr, ignore_index=True), pd.concat(te, ignore_index=True)


def prepare(cap_label=4000, out=OUT_PATH, save_anc=True, seed=42):
    rng = np.random.RandomState(seed)
    enc = joblib.load(LABELS_PATH)
    known = set(enc.classes_)

    ddos_tr = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DDoS2019', 'train', '*.csv')))
    ddos_te = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DDoS2019', 'test', '*.csv')))
    dos_all = sorted(glob.glob(os.path.join(RAW_DIR, 'CIC-DoS2017', '*.csv')))

    tr_dfs, te_dfs, all_dfs = [], [], []

    print(f"[*] Sampling CIC-DDoS2019 train ({len(ddos_tr)} files, multi-offset)...")
    for path in ddos_tr:
        df = _sample_csv(path, cap_label, known, rng)
        if df is not None:
            tr_dfs.append(df)
            all_dfs.append(df)

    print(f"[*] Sampling CIC-DDoS2019 test ({len(ddos_te)} files, cross-day + unseen PortMap)...")
    for path in ddos_te:
        df = _sample_csv(path, cap_label, known, rng)
        if df is not None:
            te_dfs.append(df)
            all_dfs.append(df)

    print(f"[*] Sampling CIC-DoS2017 ({len(dos_all)} files, full-file reservoir)...")
    for path in dos_all:
        df = _sample_csv(path, cap_label, known, rng)
        if df is None:
            continue
        all_dfs.append(df)
        dtr, dte = _strat_split(df, 0.7, rng)
        tr_dfs.append(dtr)
        te_dfs.append(dte)

    if not tr_dfs or not te_dfs:
        raise RuntimeError("No CSV data found under data/raw/")

    # Cross-Day OOD split
    tr_df = pd.concat(tr_dfs, ignore_index=True)
    te_df = pd.concat(te_dfs, ignore_index=True)
    med = tr_df[FEATURES].median()
    x_tr = tr_df[FEATURES].fillna(med).to_numpy(dtype=np.float32)
    y_tr = enc.transform(tr_df['Label']).astype(np.int32)
    x_te = te_df[FEATURES].fillna(med).to_numpy(dtype=np.float32)
    y_te = enc.transform(te_df['Label']).astype(np.int32)

    # In-Distribution stratified 70/30 split across all 18 classes
    full_df = pd.concat(all_dfs, ignore_index=True)
    id_tr_df, id_te_df = _strat_split(full_df, 0.7, rng)
    id_med = id_tr_df[FEATURES].median()
    x_id_tr = id_tr_df[FEATURES].fillna(id_med).to_numpy(dtype=np.float32)
    y_id_tr = enc.transform(id_tr_df['Label']).astype(np.int32)
    x_id_te = id_te_df[FEATURES].fillna(id_med).to_numpy(dtype=np.float32)
    y_id_te = enc.transform(id_te_df['Label']).astype(np.int32)

    os.makedirs(os.path.dirname(out), exist_ok=True)
    np.savez_compressed(
        out,
        x_tr=x_tr,
        y_tr=y_tr,
        x_te=x_te,
        y_te=y_te,
        x_id_tr=x_id_tr,
        y_id_tr=y_id_tr,
        x_id_te=x_id_te,
        y_id_te=y_id_te,
        classes=np.array(enc.classes_)
    )

    print(f"[+] Saved eval bundle: {out}")
    print(f"    In-Dist   Train: {len(y_id_tr):,} ({len(np.unique(y_id_tr))} cls) | Test: {len(y_id_te):,} ({len(np.unique(y_id_te))} cls)")
    print(f"    Cross-Day Train: {len(y_tr):,} ({len(np.unique(y_tr))} cls) | Test: {len(y_te):,} ({len(np.unique(y_te))} cls)")

    if save_anc:
        _, ay = save_anchor(x_tr, y_tr, path=ANCHOR_PATH, per_class=350, seed=seed)
        print(f"[+] Saved anchor replay buffer: {ANCHOR_PATH} ({len(ay):,} flows)")

    return out


def main():
    ap = argparse.ArgumentParser(description="Build leakage-free In-Dist + Cross-Day eval bundle")
    ap.add_argument("--cap", type=int, default=4000, help="Max rows per label per CSV file")
    ap.add_argument("--out", default=OUT_PATH, help="Output .npz path")
    args = ap.parse_args()
    prepare(cap_label=args.cap, out=args.out)


if __name__ == "__main__":
    main()
