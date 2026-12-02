"""Explicit, stdlib-only download of hash-pinned official public test samples.

This tool is never imported by import, assess, report, or CI. It does not extract
archives. Run from a trusted checkout; output is fixed to .build/sample-data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DESTINATION = ROOT / '.build' / 'sample-data'
MAX_BYTES = 16 * 1024 * 1024
SCUBA_COMMIT = '2d01e711fcb74f615e1fbea6d06556a8dcbff11f'
BLOODHOUND_COMMIT = '4fb3cddc74b3912e69eaf2820c9769cd757bdff4'
SCUBA_BASE = f'https://raw.githubusercontent.com/cisagov/ScubaGear/{SCUBA_COMMIT}/'
BLOODHOUND_BASE = f'https://raw.githubusercontent.com/SpecterOps/BloodHound-Docs/{BLOODHOUND_COMMIT}/'
LICENSES = {
    'CC0-1.0': {
        'url': SCUBA_BASE + 'LICENSE', 'filename': 'ScubaGear-LICENSE',
        'sha256': 'a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499',
        'marker': b'CC0 1.0 Universal'},
    'Apache-2.0': {
        'url': BLOODHOUND_BASE + 'LICENSE', 'filename': 'BloodHound-Docs-LICENSE',
        'sha256': 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4',
        'marker': b'Apache License'},
}
SAMPLES = {
    'scubagear': {
        'url': SCUBA_BASE + 'PowerShell/ScubaGear/Sample-Reports/ScubaResults_fa5589b7-d528-4f80.json',
        'filename': 'ScubaResults_fa5589b7-d528-4f80.json', 'license': 'CC0-1.0',
        'commit': SCUBA_COMMIT,
        'sha256': '8746a9ea9142d04ed80f957bf6cdc57e950da6fa9def1b1f16b79886311dee64'},
    'bloodhound-ad': {
        'url': BLOODHOUND_BASE + 'docs/assets/sample-data/ad_sampledata.zip',
        'filename': 'ad_sampledata.zip', 'license': 'Apache-2.0',
        'commit': BLOODHOUND_COMMIT,
        'sha256': 'd32eb854bfaa1610078681c508a0ff7f2567f089eb9de00429a1cc951bf0b96e'},
    'bloodhound-entra': {
        'url': BLOODHOUND_BASE + 'docs/assets/sample-data/entra_sampledata.zip',
        'filename': 'entra_sampledata.zip', 'license': 'Apache-2.0',
        'commit': BLOODHOUND_COMMIT,
        'sha256': '77c457ae41698844b28441827ca9c0ae74b6d1a3d47bfeea96ab7894aaa94662'},
}


class SampleError(ValueError):
    """An unverified public artifact must not be used."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, newurl):
        raise SampleError('Redirect refused; only the pinned official URL is allowed')


def _verify(raw, expected):
    if hashlib.sha256(raw).hexdigest() != expected:
        raise SampleError('SHA-256 mismatch; refusing unverified public sample')
    return raw


def _download(url, expected):
    if not url.startswith('https://raw.githubusercontent.com/'):
        raise SampleError('Only pinned official raw GitHub sources are allowed')
    # No credentials, environment proxies, cookies, imported URLs, or redirects.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(url, headers={'User-Agent': 'ScubaTank-public-sample-fetch/1.0'})
    with opener.open(request, timeout=30) as response:
        if response.geturl() != url:
            raise SampleError('Source URL changed')
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise SampleError('Public artifact exceeds 16 MiB limit')
    return _verify(raw, expected)


def _guard_destination(destination):
    destination = Path(destination).absolute()
    if destination != DESTINATION.absolute():
        raise SampleError('Downloads are confined to repository .build/sample-data')
    for path in (destination, *destination.parents):
        if path.is_symlink() or (hasattr(path, 'is_junction') and path.is_junction()):
            raise SampleError('Sample output cannot use a symlink or junction')
        if path == ROOT:
            break
    ignored = subprocess.run(['git', '-C', str(ROOT), 'check-ignore', '--quiet',
                              '.build/sample-data/provenance.json'], capture_output=True)
    if ignored.returncode != 0:
        raise SampleError('Sample destination must be ignored by Git')
    destination.mkdir(parents=True, exist_ok=True)
    return destination


def _artifact(destination, specification):
    target = destination / specification['filename']
    ignored = subprocess.run(['git', '-C', str(ROOT), 'check-ignore', '--quiet', '--',
                              str(target)], capture_output=True)
    if ignored.returncode != 0:
        raise SampleError('Each sample artifact must be ignored by Git')
    if target.is_symlink() or (hasattr(target, 'is_junction') and target.is_junction()):
        raise SampleError('Sample output cannot replace a link')
    if target.exists():
        if not target.is_file() or target.stat().st_size > MAX_BYTES:
            raise SampleError('Existing sample is not a bounded regular file')
        return _verify(target.read_bytes(), specification['sha256'])
    raw = _download(specification['url'], specification['sha256'])
    descriptor, temporary = tempfile.mkstemp(prefix='.verified-', dir=destination)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(raw)
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return raw


def fetch_samples(names):
    """Fetch allowlisted artifacts only after verifying their pinned licenses."""
    destination = _guard_destination(DESTINATION)
    records = []
    for name in names:
        sample = SAMPLES[name]
        license_spec = LICENSES[sample['license']]
        license_raw = _artifact(destination, license_spec)
        if license_spec['marker'] not in license_raw:
            raise SampleError('Pinned license text does not match requested license')
        raw = _artifact(destination, sample)
        records.append(dict(name=name, **sample, bytes=len(raw), verified=True,
                            license_sha256=license_spec['sha256']))
    return {'destination': str(destination), 'samples': records,
            'archive_extraction': False, 'use': 'public test input only; no version-support claim'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sample', action='append', choices=tuple(SAMPLES),
                        help='Select a public sample; omitted selects all three')
    args = parser.parse_args(argv)
    try:
        result = fetch_samples(args.sample or list(SAMPLES))
    except (OSError, ValueError, urllib.error.URLError) as error:
        parser.exit(2, f'ScubaTank sample fetch: {error}\n')
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
