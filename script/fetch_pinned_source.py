"""Fetch a pinned source, using our verified snapshot if the upstream disappears."""
import argparse
import hashlib
import json
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

def snapshot_entry(lock, repository, revision):
    """The verified snapshot of this exact revision. One repository may pin several revisions
    (MRTT carries CSQTT 2.5.0, CSQTT 2.1.9 and MRTT itself): an entry is one snapshot or a list of them."""
    entries = lock.get(repository)
    if entries is None:
        raise RuntimeError('Could not fetch %s and it has no verified fallback snapshot' % repository)
    if isinstance(entries, dict):
        entries = [entries]
    for entry in entries:
        if entry.get('revision') == revision:
            return entry
    raise RuntimeError('Could not fetch %s and it has no verified snapshot of %s' % (repository, revision))

def fetch(repository, revision, destination, snapshot_only=False):
    root = Path(__file__).resolve().parent.parent
    lock = json.loads((root / 'transport-sources.lock.json').read_text())
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=True)
    subprocess.run(['git', 'init', '-q', str(destination)], check=True)
    fetched = False
    # A runner's DNS sometimes fails for a moment ("Could not resolve host"): a few tries before giving up.
    for attempt in range(0 if snapshot_only else 4):
        if attempt:
            time.sleep(15 * attempt)
        try:
            result = subprocess.run(['git', '-C', str(destination), 'fetch', '--depth=1', repository, revision], timeout=180)
            fetched = result.returncode == 0
        except subprocess.TimeoutExpired:
            fetched = False
        if fetched:
            break
    if not fetched:
        entry = snapshot_entry(lock, repository, revision)
        if 'url' not in entry or 'sha256' not in entry:
            raise RuntimeError('Pinned upstream source is unavailable; no verified fallback snapshot')
        with urllib.request.urlopen(entry['url'], timeout=60) as response:
            payload = response.read()
        assert hashlib.sha256(payload).hexdigest() == entry['sha256'], 'Source snapshot checksum mismatch'
        with tempfile.TemporaryDirectory() as folder:
            bundle = Path(folder) / 'source.bundle'
            bundle.write_bytes(payload)
            subprocess.run(['git', '-C', str(destination), 'bundle', 'verify', str(bundle)], check=True)
            fetched = subprocess.run(['git', '-C', str(destination), 'fetch', str(bundle), 'refs/heads/qthrone-source-pin']).returncode == 0
            if not fetched:
                # A snapshot made from a shallow clone has no parents to walk: its objects are taken directly.
                pack = payload[payload.index(b'\n\n') + 2:]
                subprocess.run(['git', '-C', str(destination), 'index-pack', '--stdin', '--fix-thin'], input=pack, stdout=subprocess.DEVNULL, check=True)
                (destination / '.git' / 'shallow').write_text(revision + '\n')
                (destination / '.git' / 'FETCH_HEAD').write_text(revision + '\n')
    actual = subprocess.check_output(['git', '-C', str(destination), 'rev-parse', 'FETCH_HEAD'], text=True).strip()
    assert actual == revision, 'Unexpected source revision'
    subprocess.run(['git', '-C', str(destination), 'checkout', '-q', '--detach', 'FETCH_HEAD'], check=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('repository')
    parser.add_argument('revision')
    parser.add_argument('destination')
    parser.add_argument('--snapshot-only', action='store_true')
    args = parser.parse_args()
    fetch(args.repository, args.revision, args.destination, args.snapshot_only)
