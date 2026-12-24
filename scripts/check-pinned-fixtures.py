#!/usr/bin/env python3
"""Verify the vendored SHA256SUMS corpora without building their generators."""
import hashlib
from pathlib import Path
import re
import sys

CORPORA = (
    'catalog-member-v1',
    'catalog-state-v1',
    'claustrum-broker-action',
    'engram-session-door-v1',
    'flow-audience-v1',
    'github-vocabulary-v1',
    'github-vocabulary-v1.1',
    'github-vocabulary-v1.3',
    'github-vocabulary-v1.4',
    'github-vocabulary-v1.5',
    'permissions-v1',
    'entorhinal-roles/role-claims-v1',
    'cingulate-consent-requester/vectors/consent-requester-v1',
    'cingulate-consent-requester/vectors/consent-requester-v2',
    'cingulate-consent-requester/vectors/consent-late-answer-v1',
)

PINNED_MANIFEST_SHA256 = {
    'catalog-state-v1': '24127e12c2f2a1d82d6415bc4b345ec8c08cba0c6027b814667919e8a30d8b3d',
    # Backup and Restore's recorded session-door corpus, tag engram-session-door-v1.2.
    'engram-session-door-v1': 'a497aa62e96fe3d052c5b5893d2abd13c59f650afbfecc8a22d40bf051245ed7',
}


def verify_manifest(manifest):
    manifest_bytes = manifest.read_bytes()
    expected_manifest = PINNED_MANIFEST_SHA256.get(manifest.parent.name)
    if expected_manifest and hashlib.sha256(manifest_bytes).hexdigest() != expected_manifest:
        raise ValueError(f'{manifest}: upstream manifest SHA-256 mismatch')
    checked = 0
    for line in manifest_bytes.decode('utf-8').splitlines():
        match = re.fullmatch(r'([0-9a-f]{64}) [ *](.+)', line)
        if not match:
            raise ValueError(f'{manifest}: malformed checksum line')
        expected, name = match.groups()
        # The upstream permissions manifest includes aggregator vectors that
        # Plexus does not vendor. SOURCE.md specifies this exact subset.
        if manifest.parent.name == 'permissions-v1' and not name.startswith(('provider-', 'README')):
            continue
        path = manifest.parent / name
        if not path.resolve().is_relative_to(manifest.parent.resolve()):
            raise ValueError(f'{manifest}: checksum path escapes corpus: {name}')
        # Entorhinal publishes this sample with the hub vectors, but Plexus
        # keeps the local read and fence sample in its own fixture folder.
        if (manifest.parent.parent.name, manifest.parent.name, name) == (
            'entorhinal-roles', 'role-claims-v1', 'local-read-fence.json'
        ):
            path = manifest.parent.parent / 'role-local-read-1204' / name
            if not path.resolve().is_relative_to(manifest.parent.parent.resolve()):
                raise ValueError(f'{manifest}: checksum path escapes Entorhinal fixtures: {name}')
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError(f'{path}: pinned SHA256SUMS mismatch')
        checked += 1
    if not checked:
        raise ValueError(f'{manifest}: no copied fixture checksums')
    return checked


def fixture_manifests(crates):
    """Every SHA256SUMS under a crate's tests/fixtures, and the required ones."""
    # Require the known manifests even if a corpus is accidentally removed,
    # and pick up new checksum corpora in any crate without changing the gate.
    module = crates / 'plexus-module/tests/fixtures'
    manifests = {module / corpus / 'SHA256SUMS' for corpus in CORPORA}
    for fixtures in crates.glob('*/tests/fixtures'):
        manifests.update(fixtures.rglob('SHA256SUMS'))
    return manifests


def main():
    manifests = fixture_manifests(Path(__file__).resolve().parents[1] / 'crates')
    try:
        checked = sum(verify_manifest(path) for path in sorted(manifests))
    except (OSError, ValueError) as error:
        sys.exit(f'pinned fixtures: {error}')
    print(f'pinned fixtures: {checked} files in {len(manifests)} checksum manifests verified')


if __name__ == '__main__':
    main()
