import os
import time
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq


ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        '..'
    )
)

DATA_DIR = os.path.join(ROOT, 'data', 'divided')


def serialize(csv_path, parquet_path, chunksize=1000000):
    if not os.path.exists(csv_path):
        print(f"[-] Skipping missing file: {csv_path}")
        return

    name = os.path.basename(csv_path)
    pq_name = os.path.basename(parquet_path)
    print(f"[*] Serializing: {name} -> {pq_name}")
    t = time.time()

    sample = pd.read_csv(csv_path, nrows=1)
    fields = [pa.field(col, pa.float32()) for col in sample.columns if col != 'Label']
    fields.append(pa.field('Label', pa.int16()))
    schema = pa.schema(fields)

    writer = None
    total = 0

    for chunk in pd.read_csv(csv_path, chunksize=chunksize, low_memory=False):
        chunk = chunk.dropna(subset=['Label'])
        if chunk.empty:
            continue
        for col in chunk.columns:
            if col == 'Label':
                chunk[col] = pd.to_numeric(chunk[col], errors='coerce').fillna(0).astype(np.int16)
            else:
                chunk[col] = pd.to_numeric(chunk[col], errors='coerce').fillna(0.0).astype(np.float32)

        table = pa.Table.from_pandas(chunk, schema=schema, preserve_index=False)
        if writer is None:
            writer = pq.ParquetWriter(parquet_path, schema, compression='snappy')
        writer.write_table(table)
        total += len(chunk)

    if writer is not None:
        writer.close()

    raw_mb = os.path.getsize(csv_path) / (1024 * 1024)
    pq_mb = os.path.getsize(parquet_path) / (1024 * 1024)
    saved = (1.0 - (pq_mb / max(raw_mb, 1e-6))) * 100.0
    print(f"[+] {pq_name}: {total:,} flows | {raw_mb:.1f} MB -> {pq_mb:.1f} MB (Saved {saved:.1f}%) in {time.time() - t:.2f}s")


def main():
    t0 = time.time()
    for split_name in ('train', 'val', 'test'):
        serialize(
            os.path.join(DATA_DIR, f'{split_name}.csv'),
            os.path.join(DATA_DIR, f'{split_name}.parquet')
        )
    print(f"[+] FINISHED in {time.time() - t0:.2f}s")


if __name__ == '__main__':
    main()
