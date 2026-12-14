"""Prepare an rpmbuild topdir for ALT Linux from a release zip archive."""
import datetime
import hashlib
import re
import shutil
import sys
from pathlib import Path

ARCH_MAP = {
    'x86_64': 'amd64',
    'amd64': 'amd64',
    'aarch64': 'arm64',
    'arm64': 'arm64',
}


def split_rpm_evr(tag: str) -> tuple[str, str]:
    clean = tag.lstrip('vV')
    if '-' in clean:
        version, prerelease = clean.split('-', 1)
        prerelease = re.sub(r'[^A-Za-z0-9.]', '.', prerelease)
        return version, f'alt0.{prerelease}'
    return clean, 'alt1'


def main() -> None:
    if len(sys.argv) not in (4, 5):
        raise SystemExit('usage: prepare_alt_release.py <tag> <archives-dir> <topdir> [arch]')

    root = Path(__file__).resolve().parent.parent
    tag, archives_arg, dest_arg = sys.argv[1:4]
    arch = sys.argv[4] if len(sys.argv) == 5 else 'x86_64'

    if not re.fullmatch(r'v?\d+\.\d+(?:\.\d+)?(?:-[A-Za-z0-9.]+)?', tag):
        raise SystemExit(f'Invalid release version: {tag}')
    if arch not in ARCH_MAP:
        raise SystemExit(f'Unsupported architecture: {arch}')

    upstream_arch = ARCH_MAP[arch]
    archives = Path(archives_arg).resolve()
    topdir = Path(dest_arg).resolve()
    for subdir in ('BUILD', 'BUILDROOT', 'RPMS', 'SOURCES', 'SPECS', 'SRPMS'):
        (topdir / subdir).mkdir(parents=True, exist_ok=True)

    archive_name = f'Rawline-{tag}-linux-{upstream_arch}.zip'
    archive_path = archives / archive_name
    if not archive_path.is_file():
        raise SystemExit(f'Archive not found: {archive_path}')

    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    print(archive_name, digest)

    shutil.copy2(archive_path, topdir / 'SOURCES' / archive_name)
    for name in ('rawline', 'Rawline.desktop'):
        shutil.copy2(root / 'dist/alt' / name, topdir / 'SOURCES' / name)
    for name in ('rawline.service', 'rawline-user.service', 'rawline.env', 'caps.conf'):
        shutil.copy2(root / 'dist/linux' / name, topdir / 'SOURCES' / name)

    version, release = split_rpm_evr(tag)
    changelog_date = datetime.datetime.now(datetime.timezone.utc).strftime('%a %b %d %Y')

    spec = (root / 'dist/alt/rawline.spec').read_text(encoding='utf-8')
    for placeholder, value in (
        ('@VERSION@', version),
        ('@RELEASE@', release),
        ('@ARCHIVE@', archive_name),
        ('@TAG@', tag),
        ('@CHANGELOG_DATE@', changelog_date),
    ):
        spec = spec.replace(placeholder, value)

    (topdir / 'SPECS/rawline.spec').write_text(spec, encoding='utf-8')


if __name__ == '__main__':
    main()
