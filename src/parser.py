import argparse
import glob
import os
import sys
import traceback
from collections import Counter
import joblib
import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder


ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

DATA_DIR = os.path.join(ROOT, 'data')
DOS_DIR = os.path.join(DATA_DIR, 'raw', 'CIC-DoS2017')
DDOS_DIR = os.path.join(DATA_DIR, 'raw', 'CIC-DDoS2019')
DIVIDED_DIR = os.path.join(DATA_DIR, 'divided')
PARSED_DIR = os.path.join(DATA_DIR, 'parsed')
MODELS_DIR = os.path.join(ROOT, 'models')

os.makedirs(DIVIDED_DIR, exist_ok=True)
os.makedirs(PARSED_DIR, exist_ok=True)
os.makedirs(MODELS_DIR, exist_ok=True)

FEATURES = [
    'Flow Duration',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Fwd Packet Length Max',
    'Fwd Packet Length Min',
    'Fwd Packet Length Mean',
    'Bwd Packet Length Max',
    'Bwd Packet Length Mean',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Fwd IAT Mean',
    'Bwd IAT Mean',
    'SYN Flag Count',
    'RST Flag Count',
    'PSH Flag Count',
    'ACK Flag Count',
    'FIN Flag Count',
    'Init_Win_bytes_forward',
    'Init_Win_bytes_backward',
    'Active Mean',
    'Idle Mean',
    'Destination Port'
]

LABELS = {
    'BENIGN': 'Benign',
    'Benign': 'Benign',
    'DoS Hulk': 'Hulk',
    'Hulk': 'Hulk',
    'DoS GoldenEye': 'GoldenEye',
    'GoldenEye': 'GoldenEye',
    'DoS slowloris': 'Slowloris',
    'Slowloris': 'Slowloris',
    'DoS Slowhttptest': 'Slowhttptest',
    'Slowhttptest': 'Slowhttptest',
    'DoS RUDY': 'RUDY',
    'RUDY': 'RUDY',
    'Slowbody': 'Slowbody',
    'Slowheaders': 'Slowheaders',
    'Slowread': 'Slowread',
    'DDoS': 'DDoS',
    'PortScan': 'PortScan',
    'Bot': 'Botnet',
    'Botnet': 'Botnet',
    'FTP-Patator': 'Brute_Force',
    'SSH-Patator': 'Brute_Force',
    'Web Attack - Brute Force': 'Brute_Force',
    'Web Attack - XSS': 'Web_Attack',
    'Web Attack - Sql Injection': 'Web_Attack',
    'WebDDoS': 'DDoS',
    'Infiltration': 'Infiltration',
    'Heartbleed': 'Heartbleed',
    'DrDoS_DNS': 'DNS',
    'DNS': 'DNS',
    'DrDoS_LDAP': 'LDAP',
    'LDAP': 'LDAP',
    'DrDoS_MSSQL': 'MSSQL',
    'MSSQL': 'MSSQL',
    'DrDoS_NTP': 'NTP',
    'NTP': 'NTP',
    'DrDoS_NetBIOS': 'NetBIOS',
    'NetBIOS': 'NetBIOS',
    'DrDoS_SNMP': 'SNMP',
    'SNMP': 'SNMP',
    'DrDoS_SSDP': 'SSDP',
    'SSDP': 'SSDP',
    'DrDoS_UDP': 'UDP',
    'UDP': 'UDP',
    'Syn': 'SYN',
    'SYN': 'SYN',
    'TFTP': 'TFTP',
    'Portmap': 'PortMap',
    'PORTMAP': 'PortMap',
    'UDP-lag': 'UDP-Lag',
    'UDPLag': 'UDP-Lag'
}


def _clean_chunk(chunk):
    chunk.columns = chunk.columns.str.strip()
    needed = FEATURES + ['Label']
    if any(col not in chunk.columns for col in needed):
        return None
    sub = chunk[needed].copy()
    for col in FEATURES:
        sub[col] = pd.to_numeric(sub[col], errors='coerce')
    sub.replace([np.inf, -np.inf], np.nan, inplace=True)
    sub.dropna(subset=FEATURES + ['Label'], inplace=True)
    if sub.empty:
        return None
    lbl = (
        sub['Label']
        .astype(str)
        .str.strip()
        .str.replace('\ufffd', '-', regex=False)
        .str.replace('–', '-', regex=False)
        .str.replace('—', '-', regex=False)
    )
    sub['Label'] = lbl.map(LABELS).fillna(lbl)
    sub.drop_duplicates(inplace=True)
    return sub if not sub.empty else None


def clean(folder, name="DATASET", out_file=None):
    print(f"\n[*] Scanning CSV files in {name}:")
    files = sorted(glob.glob(os.path.join(folder, '**', '*.csv'), recursive=True))
    if not files:
        print(f"[-] No CSV files found in {name}.")
        return 0

    needed = set(FEATURES + ['Label'])
    written = 0
    for f in files:
        print(f"[*] Processing: {os.path.basename(f)}")
        try:
            chunks = pd.read_csv(
                f,
                usecols=lambda c: c.strip() in needed,
                chunksize=1000000,
                low_memory=False,
                encoding_errors='replace'
            )
        except Exception:
            continue

        for chunk in chunks:
            sub = _clean_chunk(chunk)
            if sub is None:
                continue
            first = not os.path.exists(out_file) or os.path.getsize(out_file) == 0
            sub.to_csv(out_file, mode='a', header=first, index=False)
            written += len(sub)

    return written


def merge(dos_dir, ddos_dir):
    out_file = os.path.join(PARSED_DIR, 'dataset.csv')
    if os.path.exists(out_file):
        os.remove(out_file)

    total = 0
    for path, name in ((dos_dir, 'DoS2017'), (ddos_dir, 'DDoS2019')):
        total += clean(path, name, out_file)

    if total == 0 or not os.path.exists(out_file):
        return None

    counts = Counter()
    for chunk in pd.read_csv(out_file, usecols=['Label'], chunksize=1000000, low_memory=False):
        for k, v in chunk['Label'].value_counts().items():
            counts[k] += v

    print("\n[*] Label distribution:")
    s = pd.Series(counts, name="count").sort_values(ascending=False)
    s.index.name = "Label"
    print(s)
    return out_file


def _write(df, path, first):
    if not df.empty:
        df.to_csv(path, mode='a', header=first, index=False)
        return False, len(df)
    return first, 0


def split(df_path, out_dir=DIVIDED_DIR, le_path=None, ratios=(0.70, 0.15, 0.15), seed=42):
    """
    Leakage-free stratified 70 / 15 / 15 (train / val / test) split per class.
    Preserves exact class proportions even for rare attack families.
    """
    le_file = le_path or os.path.join(MODELS_DIR, 'labels.pkl')
    os.makedirs(out_dir, exist_ok=True)

    if os.path.exists(le_file) and os.path.getsize(le_file) > 0:
        le = joblib.load(le_file)
        valid = set(le.classes_)
    else:
        counts = Counter()
        for chunk in pd.read_csv(df_path, usecols=['Label'], chunksize=1000000, low_memory=False):
            for k, v in chunk['Label'].value_counts().items():
                counts[k] += v
        classes = sorted(lbl for lbl, cnt in counts.items() if cnt >= 3)
        le = LabelEncoder().fit(classes)
        valid = set(le.classes_)
        joblib.dump(le, le_file)
        print(f"[+] Saved encoder: {le_file} ({len(classes)} classes)")

    tr_p = os.path.join(out_dir, 'train.csv')
    va_p = os.path.join(out_dir, 'val.csv')
    te_p = os.path.join(out_dir, 'test.csv')
    for p in (tr_p, va_p, te_p):
        if os.path.exists(p):
            os.remove(p)

    f_tr = f_va = f_te = True
    n_tr = n_va = n_te = 0
    r_tr, r_va, _ = ratios

    for i, chunk in enumerate(pd.read_csv(df_path, chunksize=1000000, low_memory=False)):
        chunk = chunk[chunk['Label'].isin(valid)].copy()
        if chunk.empty:
            continue
        for col in FEATURES:
            chunk[col] = pd.to_numeric(chunk[col], errors='coerce')
        chunk.dropna(subset=FEATURES, inplace=True)
        if chunk.empty:
            continue

        chunk['Label'] = le.transform(chunk['Label'])
        rng = np.random.RandomState(seed + i)

        tr_parts, va_parts, te_parts = [], [], []
        for _, grp in chunk.groupby('Label'):
            idx = np.arange(len(grp))
            rng.shuffle(idx)
            n = len(idx)
            if n < 3:
                tr_parts.append(grp.iloc[idx])
                continue
            c1 = max(1, int(n * r_tr))
            c2 = max(c1 + 1, int(n * (r_tr + r_va)))
            c2 = min(c2, n - 1)
            tr_parts.append(grp.iloc[idx[:c1]])
            va_parts.append(grp.iloc[idx[c1:c2]])
            te_parts.append(grp.iloc[idx[c2:]])

        if tr_parts:
            f_tr, add = _write(pd.concat(tr_parts, ignore_index=True), tr_p, f_tr)
            n_tr += add
        if va_parts:
            f_va, add = _write(pd.concat(va_parts, ignore_index=True), va_p, f_va)
            n_va += add
        if te_parts:
            f_te, add = _write(pd.concat(te_parts, ignore_index=True), te_p, f_te)
            n_te += add

        print(f"[*] Chunk {i + 1:2d} | Train: {n_tr:>10,} | Val: {n_va:>9,} | Test: {n_te:>9,}")

    print(f"[+] Saved train: {tr_p} ({n_tr:,} rows)")
    print(f"[+] Saved val:   {va_p} ({n_va:,} rows)")
    print(f"[+] Saved test:  {te_p} ({n_te:,} rows)")
    return tr_p, va_p, te_p


def compute(train_path, out_path=None):
    """
    Leakage-free baseline statistics computed STRICTLY on train split only.
    Never touches val or test splits (prevents data snooping).
    """
    path = out_path or os.path.join(MODELS_DIR, 'stats.pkl')
    stats = {}
    mins = {col: float('inf') for col in FEATURES}
    maxs = {col: float('-inf') for col in FEATURES}
    sums = {col: 0.0 for col in FEATURES}
    sum_sqs = {col: 0.0 for col in FEATURES}
    res = {col: [] for col in FEATURES}
    total = 0
    rng = np.random.RandomState(42)

    for chunk in pd.read_csv(train_path, chunksize=1000000, low_memory=False):
        total += len(chunk)
        for col in FEATURES:
            vals = pd.to_numeric(chunk[col], errors='coerce').dropna().values
            if len(vals) == 0:
                continue
            mins[col] = min(mins[col], float(np.min(vals)))
            maxs[col] = max(maxs[col], float(np.max(vals)))
            sums[col] += float(np.sum(vals))
            sum_sqs[col] += float(np.sum(vals ** 2))
            if len(res[col]) < 50000:
                take = min(500, len(vals))
                res[col].extend(rng.choice(vals, size=take, replace=False))

    for col in FEATURES:
        mean_v = sums[col] / max(total, 1)
        var_v = (sum_sqs[col] / max(total, 1)) - (mean_v ** 2)
        std_v = float(np.sqrt(max(var_v, 0.0)))
        med_v = float(np.median(res[col])) if res[col] else 0.0
        stats[col] = {
            'max': maxs[col],
            'min': mins[col],
            'median': med_v,
            'mean': float(mean_v),
            'std': std_v
        }

    joblib.dump(stats, path)
    print(f"[+] Saved train-only stats (zero leakage): {path}")
    return stats


def main():
    ap = argparse.ArgumentParser(description="Leakage-free CIC dataset parser & stratified 70/15/15 splitter")
    ap.add_argument("--recompute-stats", action="store_true", help="Recompute stats.pkl from train.csv")
    args = ap.parse_args()

    out_file = os.path.join(PARSED_DIR, 'dataset.csv')
    if os.path.exists(out_file) and os.path.getsize(out_file) > 1000000000:
        print(f"[*] Using existing dataset.csv ({os.path.getsize(out_file) / (1024 ** 3):.2f} GB)")
        df = out_file
    else:
        df = merge(DOS_DIR, DDOS_DIR)

    if df is None:
        print("[-] Fatal Error: No data found.")
        return

    tr_p, _, _ = split(df)
    stats_path = os.path.join(MODELS_DIR, 'stats.pkl')
    if args.recompute_stats or not os.path.exists(stats_path):
        compute(tr_p, stats_path)

    print("[+] FINISH!")


if __name__ == "__main__":
    main()
