"""Public sample provenance, approximate conversion and forest-isolation tests."""
import io
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from scubatank.evidence import EvidenceError
from scubatank.evaluator import Join
from scubatank.importers import import_manifest
from tools import fetch_sample_data as fetch
from tools.sharphound_to_unified_graph import convert, LABEL

ROOT = Path(__file__).resolve().parents[1]
SID = 'S-1-5-21-100-200-300'
USER = SID + '-1001'
GROUP = SID + '-512'
TENANT = '11111111-1111-4111-8111-111111111111'
CLOUD_USER = '22222222-2222-4222-8222-222222222222'
CLOUD_GROUP = '33333333-3333-4333-8333-333333333333'


def sharp(kind, records):
    return {'meta': {'version': 6, 'type': kind, 'count': len(records)}, 'data': records}


def small_sharp():
    return [sharp('users', [{'ObjectIdentifier': USER, 'Properties': {'domain': 'sample.test',
                'domainsid': SID, 'enabled': True}, 'PrimaryGroupSID': GROUP}]),
            sharp('groups', [{'ObjectIdentifier': GROUP, 'Properties': {'domain': 'sample.test',
                'domainsid': SID}, 'Members': [{'ObjectIdentifier': USER, 'ObjectType': 'User'}],
                'Aces': [{'PrincipalSID': USER, 'PrincipalType': 'User', 'RightName': 'Owns',
                          'IsInherited': False}]}])]


class PublicToolsTests(unittest.TestCase):
    def setUp(self):
        (ROOT / '.build').mkdir(exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=ROOT / '.build')
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_sample_registry_pins_official_commits_licenses_and_requested_hashes(self):
        expected = {'scubagear': '8746a9ea9142d04ed80f957bf6cdc57e950da6fa9def1b1f16b79886311dee64',
                    'bloodhound-ad': 'd32eb854bfaa1610078681c508a0ff7f2567f089eb9de00429a1cc951bf0b96e',
                    'bloodhound-entra': '77c457ae41698844b28441827ca9c0ae74b6d1a3d47bfeea96ab7894aaa94662'}
        for name, artifact in fetch.SAMPLES.items():
            self.assertEqual(artifact['sha256'], expected[name])
            self.assertIn('/' + artifact['commit'] + '/', artifact['url'])
            self.assertEqual(len(artifact['commit']), 40)
            self.assertTrue(artifact['url'].startswith('https://raw.githubusercontent.com/'))
            self.assertIn(artifact['license'], fetch.LICENSES)

    def test_hash_mismatch_fails_closed_before_sample_write(self):
        target = self.root / 'sample.json'
        spec = {'filename': target.name, 'sha256': '0' * 64,
                'url': fetch.SAMPLES['scubagear']['url']}
        with patch.object(fetch, '_download', side_effect=fetch.SampleError('SHA-256 mismatch')):
            with self.assertRaisesRegex(fetch.SampleError, 'mismatch'):
                fetch._artifact(self.root, spec)
        self.assertFalse(target.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_downloader_checks_response_hash_and_rejects_redirects(self):
        url = fetch.SAMPLES['scubagear']['url']
        raw = b'public-test-data'
        class Response(io.BytesIO):
            def geturl(self):
                return url
        opener = Mock()
        opener.open.return_value = Response(raw)
        with patch.object(fetch.urllib.request, 'build_opener', return_value=opener):
            self.assertEqual(fetch._download(url, hashlib.sha256(raw).hexdigest()), raw)
        opener.open.return_value = Response(raw)
        with patch.object(fetch.urllib.request, 'build_opener', return_value=opener):
            with self.assertRaisesRegex(fetch.SampleError, 'SHA-256'):
                fetch._download(url, '0' * 64)
        with self.assertRaisesRegex(fetch.SampleError, 'Redirect'):
            fetch._NoRedirect().redirect_request(None, None, 302, '', {}, 'https://example.test/')

    def test_corrupt_cache_is_rejected_without_a_retry_download(self):
        (self.root / 'bad.json').write_bytes(b'corrupt')
        spec = {'filename': 'bad.json', 'sha256': '0' * 64, 'url': 'unused'}
        with patch.object(fetch, '_download') as network:
            with self.assertRaisesRegex(fetch.SampleError, 'SHA-256'):
                fetch._artifact(self.root, spec)
        network.assert_not_called()

    def test_fetch_refuses_destination_outside_ignored_sample_directory(self):
        with self.assertRaisesRegex(fetch.SampleError, 'confined'):
            fetch._guard_destination(self.root)

    def test_direct_converter_retains_membership_and_native_ace_without_derivation(self):
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            graph = convert(small_sharp(), input_format='sharphound-v6')
        self.assertEqual(graph['conversion']['label'], LABEL)
        self.assertEqual(set(graph['data']['nodes']), {USER, GROUP})
        self.assertEqual({e['kind'] for e in graph['data']['edges']}, {'MemberOf', 'Owns'})
        self.assertNotIn('WriteOwner', {e['kind'] for e in graph['data']['edges']})
        for edge in graph['data']['edges']:
            self.assertEqual(set(edge), {'id', 'source', 'target', 'label', 'kind', 'lastSeen', 'properties'})
            self.assertTrue(edge['properties']['approximate'])
            self.assertNotIn('denied', edge['properties'])
            self.assertNotIn('preconditions', edge['properties'])

    def test_azure_direct_membership_and_ownership_are_approximate(self):
        wrappers = [
            {'kind': 'AZUser', 'data': {'id': CLOUD_USER, 'tenantId': TENANT, 'accountEnabled': True}},
            {'kind': 'AZGroup', 'data': {'id': CLOUD_GROUP, 'tenantId': TENANT}},
            {'kind': 'AZGroupMember', 'data': {'groupId': CLOUD_GROUP,
                 'members': [{'member': {'id': CLOUD_USER}}]}},
            {'kind': 'AZGroupOwner', 'data': {'groupId': CLOUD_GROUP, 'owners': [{'id': CLOUD_USER}]}},
        ]
        doc = {'meta': {'type': 'azure', 'version': 5, 'count': len(wrappers)}, 'data': wrappers}
        graph = convert([doc], input_format='azurehound')
        self.assertEqual({e['kind'] for e in graph['data']['edges']}, {'AZMemberOf', 'AZOwns'})
        self.assertTrue(graph['data']['nodes'][CLOUD_USER.upper()]['properties']['enabled'])
        self.assertTrue(all(e['properties']['approximate'] for e in graph['data']['edges']))

    def test_converter_rejects_unknown_schema_duplicate_ids_and_secrets(self):
        documents = small_sharp()
        documents[0]['meta']['version'] = 7
        with self.assertRaisesRegex(EvidenceError, 'UnsupportedVersion'):
            convert(documents, input_format='sharphound-v6')
        documents = small_sharp()
        with self.assertRaisesRegex(EvidenceError, 'duplicate'):
            convert(documents + [documents[0]], input_format='sharphound-v6')
        documents = small_sharp()
        documents[0]['data'][0]['Properties']['userpassword'] = 'forbidden-synthetic'
        with self.assertRaisesRegex(EvidenceError, 'secret'):
            convert(documents, input_format='sharphound-v6')

    def test_converter_cli_writes_ignored_output_and_refuses_nonignored_output(self):
        for index, document in enumerate(small_sharp()):
            (self.root / f'{index}.json').write_text(json.dumps(document), encoding='utf-8')
        command = [sys.executable, str(ROOT / 'tools/sharphound_to_unified_graph.py'),
                   '--format', 'sharphound-v6', '--input', str(self.root / '0.json'),
                   '--input', str(self.root / '1.json')]
        accepted = subprocess.run(command + ['--output', str(self.root / 'converted.json')],
                                  cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(accepted.returncode, 0, accepted.stderr)
        self.assertIn(LABEL, accepted.stdout)
        forbidden = ROOT / 'converter-must-not-write.json'
        refused = subprocess.run(command + ['--output', str(forbidden)], cwd=ROOT,
                                 capture_output=True, text=True)
        self.assertEqual(refused.returncode, 2)
        self.assertFalse(forbidden.exists())

    def fixture_bundle(self, *, all_domains):
        fixture = ROOT / 'fixtures/public-shaped/ad-direct-approximate.json'
        shutil.copyfile(fixture, self.root / 'public.json')
        graph = json.loads(fixture.read_text(encoding='utf-8'))
        domain_map = {n['properties']['domain']: n['properties']['domainsid']
                      for n in graph['data']['nodes'].values()}
        scope = {'forest_id': 'phantom.corp'}
        if all_domains:
            scope['domains'] = domain_map
        source = {'source_id': 'public-approximate', 'producer': 'bloodhound-ce',
                  'producer_version': '9.7.1', 'producer_schema': 'bloodhound-cypher-9.7.1',
                  'path': 'public.json', 'scope': scope, 'collected_at': '2024-03-05T12:00:00Z',
                  'observation_window': {'oldest_at': '2024-03-05T11:00:00Z',
                                         'newest_at': '2024-03-05T12:00:00Z'},
                  'collector_versions': {'SharpHound': 'public-format-6; not an engine export'},
                  'completeness': {'complete': False, 'capabilities': ['public-approximate-test']}}
        manifest = {'schema_version': '1.0.0', 'synthetic': True, 'sources': [source]}
        path = self.root / 'manifest.json'
        path.write_text(json.dumps(manifest), encoding='utf-8')
        return import_manifest(path)

    def test_trimmed_public_fixture_is_small_and_imports_without_native_semantics(self):
        fixture = ROOT / 'fixtures/public-shaped/ad-direct-approximate.json'
        self.assertLess(fixture.stat().st_size, 300_000)
        with patch('socket.socket', side_effect=AssertionError('network forbidden')):
            bundle = self.fixture_bundle(all_domains=True)
        self.assertEqual(len(bundle['entities']), 69)
        self.assertEqual(len(bundle['edges']), 190)
        self.assertTrue(all(e['semantics'] == 'unsupported' for e in bundle['edges']))
        self.assertFalse(any(i['code'] == 'ForestScopeMismatch' for i in bundle['issues']))
        self.assertTrue((fixture.parent / 'NOTICE').is_file())
        self.assertEqual(hashlib.sha256((fixture.parent / 'LICENSE-Apache-2.0.txt').read_bytes()).hexdigest(),
                         fetch.LICENSES['Apache-2.0']['sha256'])

    def test_public_multi_domain_fixture_isolates_undeclared_domains(self):
        bundle = self.fixture_bundle(all_domains=False)
        excluded = [e for e in bundle['entities'] if e['properties'].get('correlation_excluded')]
        self.assertEqual(len(excluded), 45)
        join = Join(bundle, '2024-03-05T12:00:00Z', 168)
        self.assertEqual(len(join.entities), 24)
        self.assertTrue(all(e['properties']['domain'] == 'PHANTOM.CORP' for e in join.entities.values()))
        self.assertTrue(all(e['id'] not in join.entities for e in excluded))
        self.assertTrue(all(e['source_id'] in join.entities and e['target_id'] in join.entities
                            for e in join.edges))


if __name__ == '__main__':
    unittest.main()
