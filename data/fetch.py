import os
import sys
import time
import shutil
import zipfile
import requests

from tqdm import tqdm
from concurrent.futures import ThreadPoolExecutor, as_completed


BASE_DIR = (
    '/content/drive/MyDrive/ML-DDoS'
    if os.path.exists('/content/drive/MyDrive/ML-DDoS')
    else os.path.abspath(
        os.path.join(
            os.path.dirname(__file__),
            '..'
        )
        if '__file__' in globals()
        else '.'
    )
)

RAW_DIR = os.path.join(
    BASE_DIR,
    'data',
    'raw'
)

TMP_DIR = os.path.join(
    BASE_DIR,
    'data',
    '.downloads'
)

DOS_DIR = os.path.join(
    RAW_DIR,
    'CIC-DoS2017'
)

DDOS_DIR = os.path.join(
    RAW_DIR,
    'CIC-DDoS2019'
)

SOURCES = [
    {
        'id': '2017',
        'name': 'CIC-DoS2017',
        'url': 'https://huggingface.co/datasets/bencorn/CICIDS2017/resolve/main/csvs/MachineLearningCSV.zip',
        'archive': 'CIC-DoS2017.zip',
        'dir': DOS_DIR,
        'count': 8
    },
    {
        'id': '2019-test',
        'name': 'CIC-DDoS2019 Test',
        'url': 'https://huggingface.co/datasets/bencorn/CICDDoS2019/resolve/main/csvs/CSV-03-11.zip',
        'archive': 'CSV-03-11.zip',
        'dir': os.path.join(DDOS_DIR, 'test'),
        'count': 7
    },
    {
        'id': '2019-train',
        'name': 'CIC-DDoS2019 Train',
        'url': 'https://huggingface.co/datasets/bencorn/CICDDoS2019/resolve/main/csvs/CSV-01-12.zip',
        'archive': 'CSV-01-12.zip',
        'dir': os.path.join(DDOS_DIR, 'train'),
        'count': 11
    }
]

NAMES = {
    'Monday-WorkingHours.pcap_ISCX.csv': 'Benign.csv',
    'Tuesday-WorkingHours.pcap_ISCX.csv': 'BruteForce.csv',
    'Wednesday-workingHours.pcap_ISCX.csv': 'DoS.csv',
    'Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv': 'WebAttacks.csv',
    'Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv': 'Infiltration.csv',
    'Friday-WorkingHours-Morning.pcap_ISCX.csv': 'Botnet.csv',
    'Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv': 'PortScan.csv',
    'Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv': 'DDoS.csv',
    'DrDoS_DNS.csv': 'DNS.csv',
    'DrDoS_LDAP.csv': 'LDAP.csv',
    'DrDoS_MSSQL.csv': 'MSSQL.csv',
    'DrDoS_NTP.csv': 'NTP.csv',
    'DrDoS_NetBIOS.csv': 'NetBIOS.csv',
    'DrDoS_SNMP.csv': 'SNMP.csv',
    'DrDoS_SSDP.csv': 'SSDP.csv',
    'DrDoS_UDP.csv': 'UDP.csv'
}


def count(folder):
    if not os.path.isdir(folder):
        return 0
    return sum(
        1
        for f in os.listdir(folder)
        if f.lower().endswith('.csv') and not f.startswith('.')
    )


def rename(folder):
    if not os.path.isdir(folder):
        return 0

    changed = 0
    for old in os.listdir(folder):
        new = NAMES.get(old, old)
        if new == old:
            continue
        src = os.path.join(folder, old)
        dst = os.path.join(folder, new)
        if not os.path.exists(dst):
            os.rename(src, dst)
            changed += 1

    return changed


def download(url, path, label, pos=0, retries=5):
    os.makedirs(
        os.path.dirname(path),
        exist_ok=True
    )

    for attempt in range(1, retries + 1):
        try:
            done = os.path.getsize(path) if os.path.exists(path) else 0
            headers = {'User-Agent': 'ML-DDoS/1.0'}
            if done > 0:
                headers['Range'] = f'bytes={done}-'

            with requests.get(
                url,
                headers=headers,
                stream=True,
                timeout=(15, 60),
                allow_redirects=True
            ) as resp:
                if resp.status_code == 416:
                    return path
                if resp.status_code == 200 and done > 0:
                    done = 0
                resp.raise_for_status()

                size = int(resp.headers.get('Content-Length', 0) or 0)
                total = done + size if size > 0 else None
                mode = 'ab' if (resp.status_code == 206 and done > 0) else 'wb'

                with open(path, mode) as out, tqdm(
                    total=total,
                    initial=done if mode == 'ab' else 0,
                    unit='B',
                    unit_scale=True,
                    unit_divisor=1024,
                    desc=f'{label:<20}',
                    position=pos,
                    leave=True,
                    dynamic_ncols=True
                ) as bar:
                    for chunk in resp.iter_content(chunk_size=1024 * 1024):
                        if chunk:
                            out.write(chunk)
                            bar.update(len(chunk))

            if total is None or os.path.getsize(path) >= total:
                return path

        except Exception as err:
            if attempt == retries:
                raise RuntimeError(f'Download failed ({label}): {err}')
            wait = min(5 * attempt, 20)
            print(f'\n[!] {label} retry {attempt}/{retries} in {wait}s: {err}', flush=True)
            time.sleep(wait)

    return path


def extract(archive, folder):
    os.makedirs(
        folder,
        exist_ok=True
    )

    total = 0
    with zipfile.ZipFile(archive, 'r') as zf:
        members = [
            m for m in zf.infolist()
            if not m.is_dir()
            and m.filename.lower().endswith('.csv')
            and '__MACOSX' not in m.filename
            and not os.path.basename(m.filename).startswith('.')
        ]

        for member in members:
            raw = os.path.basename(member.filename)
            name = NAMES.get(raw, raw)
            out = os.path.join(folder, name)

            if os.path.exists(out) and os.path.getsize(out) == member.file_size:
                total += 1
                continue

            with zf.open(member, 'r') as src, open(out, 'wb') as dst:
                shutil.copyfileobj(src, dst, length=4 * 1024 * 1024)
            total += 1

    return total


def fetch(item, pos=0):
    t = time.time()
    folder = item['dir']
    label = item['name']

    changed = rename(folder)
    if changed > 0:
        print(f'[+] Renamed {changed} file(s) in {folder}', flush=True)

    found = count(folder)
    if found >= item['count']:
        print(f'[*] Skip {label}: {found} CSVs ready', flush=True)
        return item['id'], 'skipped', found, 0.0

    archive = os.path.join(
        TMP_DIR,
        item['archive']
    )

    download(
        item['url'],
        archive,
        label,
        pos=pos
    )

    total = extract(
        archive,
        folder
    )

    if total > 0 and os.path.exists(archive):
        os.remove(archive)

    print(f'[+] Extracted {total} CSVs -> {folder}', flush=True)
    return item['id'], 'ok', total, time.time() - t


def main():
    start = time.time()
    os.makedirs(RAW_DIR, exist_ok=True)
    os.makedirs(TMP_DIR, exist_ok=True)

    free = shutil.disk_usage(BASE_DIR).free / (1024 ** 3)
    print('=' * 60)
    print(f'[*] Target: {RAW_DIR}')
    print(f'[*] Free:   {free:.2f} GB')
    print('=' * 60, flush=True)

    done = []
    failed = []

    with ThreadPoolExecutor(max_workers=len(SOURCES)) as pool:
        futs = {
            pool.submit(fetch, item, idx): item
            for idx, item in enumerate(SOURCES)
        }
        for fut in as_completed(futs):
            item = futs[fut]
            try:
                done.append(fut.result())
            except Exception as err:
                failed.append((item['id'], str(err)))
                print(f'[-] Error ({item["id"]}): {err}', flush=True)

    if os.path.isdir(TMP_DIR) and not os.listdir(TMP_DIR):
        os.rmdir(TMP_DIR)

    print('\n' + '=' * 60)
    for sid, status, total, elapsed in sorted(done):
        print(f'[+] {sid:<10} | {status:<7} | {total:2d} CSVs | {elapsed:.1f}s')
    for sid, err in failed:
        print(f'[-] {sid:<10} | failed  | {err}')
    print(f'[+] FINISHED in {time.time() - start:.2f}s')
    print('=' * 60)

    if failed:
        sys.exit(1)


if __name__ == '__main__':
    main()
