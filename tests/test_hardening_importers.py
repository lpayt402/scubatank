"""Synthetic regressions for offline adapter boundaries and secret rejection."""
import base64
import copy
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from scubatank.evidence import EvidenceError
from scubatank.importers import ADAPTER_VERSIONS, _reject_secret_fields, entity_id, import_manifest

ROOT = Path(__file__).resolve().parents[1]


class HardeningImporters(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / '.build')
        self.root = Path(self.temp.name)
        shutil.copytree(ROOT / 'fixtures/demo', self.root, dirs_exist_ok=True)

    def tearDown(self):
        self.temp.cleanup()

    def change(self, filename, mutate):
        path = self.root / filename
        value = json.loads(path.read_text(encoding='utf-8'))
        mutate(value)
        path.write_text(json.dumps(value), encoding='utf-8')

    def load(self):
        return import_manifest(self.root / 'manifest.json')

    def graph_only(self):
        self.change('manifest.json', lambda d: d.update(sources=[d['sources'][1]]))

    def test_well_known_domain_prefixed_sid_is_normalized(self):
        self.assertEqual(entity_id('ADGroup', 'Example.Test', 'domain-s-1-5-32-548'),
                         'ad:example.test:DOMAIN-S-1-5-32-548')

    def test_well_known_domain_prefixed_sid_imports(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['nodes']['5'].update(objectId='EXAMPLE.TEST-S-1-5-32-548'))
        entity = next(e for e in self.load()['entities'] if e['native_id'] == 'EXAMPLE.TEST-S-1-5-32-548')
        self.assertEqual(entity['kind'], 'ADGroup')
        self.assertFalse(entity['properties'].get('correlation_excluded', False))

    def test_unknown_kind_retained_without_authority_or_native_id_guess(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['nodes']['1'].update(kind='FutureType', objectId='opaque:id'))
        bundle = self.load()
        entity = next(e for e in bundle['entities'] if e['kind'] == 'Unsupported')
        self.assertEqual(entity['native_id'], 'opaque:id')
        self.assertTrue(entity['properties']['correlation_excluded'])
        self.assertTrue(any(i['code'] == 'UnsupportedEntityKind' for i in bundle['issues']))
        self.assertTrue(all(e['semantics'] == 'unsupported' for e in bundle['edges'] if entity['id'] in (e['source_id'], e['target_id'])))

    def test_unknown_az_kind_with_only_forest_scope_is_retained(self):
        self.graph_only()
        self.change('manifest.json', lambda d: d['sources'][0]['scope'].pop('tenant_id'))
        self.change('bloodhound.json', lambda d: d['data'].update(nodes={'1': dict(d['data']['nodes']['1'], kind='AZFuture')}, edges=[]))
        self.assertEqual(self.load()['entities'][0]['kind'], 'Unsupported')

    def test_unknown_kind_with_only_tenant_scope_is_retained(self):
        self.graph_only()
        self.change('manifest.json', lambda d: d['sources'][0]['scope'].pop('forest_id'))
        self.change('bloodhound.json', lambda d: d['data'].update(nodes={'1': dict(d['data']['nodes']['1'], kind='Future')}, edges=[]))
        self.assertEqual(self.load()['entities'][0]['kind'], 'Unsupported')

    def test_missing_domain_is_excluded_and_enabled_not_imported(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['nodes']['1']['properties'].pop('domain'))
        bundle = self.load()
        entity = next(e for e in bundle['entities'] if e['native_id'].endswith('-1101'))
        self.assertTrue(entity['properties']['correlation_excluded'])
        self.assertFalse(any(f['subject_id'] == entity['id'] for f in bundle['facts']))
        self.assertTrue(any(i['code'] == 'ForestScopeMismatch' and entity['id'] in i['entity_ids'] for i in bundle['issues']))

    def test_different_forest_domain_is_excluded(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['nodes']['1']['properties'].update(domain='foreign.test'))
        bundle = self.load()
        entity = next(e for e in bundle['entities'] if e['native_id'].endswith('-1101'))
        self.assertTrue(entity['properties']['correlation_excluded'])
        self.assertTrue(all(e['semantics'] == 'unsupported' for e in bundle['edges'] if e['source_id'] == entity['id']))

    def test_declared_multidomain_forest_isolation_by_domain_and_sid(self):
        self.graph_only()
        domains = {'child.example.test': 'S-1-5-21-10-20-30', 'another.example.test': 'S-1-5-21-40-50-60'}
        self.change('manifest.json', lambda d: d['sources'][0]['scope'].update(domains=domains))
        def mutate(d):
            nodes = d['data']['nodes']
            nodes['1']['properties'].update(domain='child.example.test', domainsid=domains['child.example.test'])
            nodes['2']['properties'].pop('domain')
            nodes['2']['properties']['domainsid'] = domains['another.example.test']
            nodes['3']['properties'].update(domain='foreign.test', domainsid=domains['child.example.test'])
            nodes['4']['properties'].update(domain='child.example.test', domainsid=domains['another.example.test'])
        self.change('bloodhound.json', mutate)
        props = {e['native_id'].rsplit('-', 1)[-1]: e['properties'] for e in self.load()['entities']}
        self.assertFalse(props['1101'].get('correlation_excluded', False))
        self.assertFalse(props['1102'].get('correlation_excluded', False))
        self.assertTrue(props['1103']['correlation_excluded'])
        self.assertTrue(props['1104']['correlation_excluded'])

    def test_sibling_domain_not_implicitly_in_forest(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['nodes']['1']['properties'].update(domain='child.example.test'))
        self.assertTrue(next(e for e in self.load()['entities'] if e['native_id'].endswith('-1101'))['properties']['correlation_excluded'])

    def test_direct_missing_role_principal_records_each_assignment(self):
        missing = '99999999-9999-4999-8999-999999999999'
        def mutate(d):
            assignment = d['Raw']['privileged_roles'][0]['Assignments'][0]
            assignment['PrincipalId'] = missing
            d['Raw']['privileged_roles'][0]['Assignments'].append(dict(assignment, AssignmentType='Eligible', DirectoryScopeId='/bounded'))
        self.change('scubagear.json', mutate)
        bundle = self.load()
        issues = [i for i in bundle['issues'] if i['code'] == 'UnmatchedRolePrincipal']
        self.assertEqual(len(issues), 2)
        self.assertEqual(len({i['evidence_refs'][0] for i in issues}), 2)
        self.assertFalse(any(f['subject_id'].endswith(missing) for f in bundle['facts']))

    def test_expanded_secret_keys_only_reject_strings(self):
        for key in ('userpassword', 'unixpassword', 'unicodepassword', 'sfupassword', 'ms-mcs-admpwd'):
            for value in (None, 1, 0, 1.5):
                with self.subTest(key=key, value=value):
                    _reject_secret_fields({key: value})
            for value in ('synthetic forbidden text', ''):
                with self.subTest(key=key, value=value):
                    with self.assertRaisesRegex(EvidenceError, 'secret-bearing'):
                        _reject_secret_fields({key: value})

    def test_secret_shaped_values_under_innocent_keys_rejected(self):
        encoded = lambda value: base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b'=').decode()
        values = [' '.join(('-----BEGIN', 'PRIVATE KEY-----')), encoded({'alg': 'HS256'}) + '.' + encoded({'test': True}) + '.' + 's' * 43, 'a' * 32]
        for value in values:
            with self.subTest(shape=values.index(value)):
                with self.assertRaisesRegex(EvidenceError, 'secret-shaped'):
                    _reject_secret_fields({'description': ['safe', {'value': value}]})

    def test_jwt_header_whitespace_does_not_evade_value_scan(self):
        header = base64.urlsafe_b64encode(b'{ "alg": "HS256" }').rstrip(b'=').decode()
        with self.assertRaisesRegex(EvidenceError, 'secret-shaped'):
            _reject_secret_fields({'description': header + '.e30.c2lnbmF0dXJl'})

    def test_normal_hostnames_and_nonsecret_strings_are_allowed(self):
        _reject_secret_fields({'description': 'graph.microsoft.com sample.example.test ordinary text'})

    def test_scubagear_2_password_discount_numeric_regression_still_unsupported(self):
        def mutate(d):
            d['Raw']['CredentialTypeDiscounts'] = {'Password': 1}
            d['MetaData']['ToolVersion'] = '2.0.0'
        self.change('scubagear.json', mutate)
        with self.assertRaisesRegex(EvidenceError, 'version 2.0.0 is not supported; tested on 1.8.0'):
            self.load()

    def test_numeric_password_discount_allowed_in_tested_contract(self):
        self.change('scubagear.json', lambda d: d['Raw'].update(CredentialTypeDiscounts={'Password': 1}))
        self.assertTrue(self.load()['sources'])

    def test_newer_manifest_versions_rejected_with_tested_version(self):
        for source, version, tested in ((0, '2.0.0', '1.8.0'), (1, '9.10.1', '9.7.1')):
            original = (self.root / 'manifest.json').read_text(encoding='utf-8')
            self.change('manifest.json', lambda d: d['sources'][source].update(producer_version=version))
            with self.assertRaisesRegex(EvidenceError, f'version {version} is not supported; tested on {tested}'):
                self.load()
            (self.root / 'manifest.json').write_text(original, encoding='utf-8')

    def test_adapter_version_table_only_lists_tested_contracts(self):
        self.assertEqual({r['tested_version'] for r in ADAPTER_VERSIONS}, {'1.8.0', '9.7.1', '1.0.0'})

    def test_tier_zero_property_and_unconfirmed_proposal_never_make_fact(self):
        self.change('bloodhound.json', lambda d: d['data']['nodes']['6'].update(isTierZero=True))
        subject = 'ad:example.test:S-1-5-21-1000000000-2000000000-3000000000-2102'
        self.change('supplemental.json', lambda d: (d.update(proposals=[{'subject_id': subject, 'predicate': 'ad_control_plane', 'value': True, 'confirmed': False}]), d.update(facts=[f for f in d['facts'] if f['predicate'] != 'ad_control_plane'])))
        bundle = self.load()
        entity = next(e for e in bundle['entities'] if e['id'] == subject)
        self.assertTrue(entity['properties']['isTierZero'])
        self.assertFalse(any(f['predicate'] == 'ad_control_plane' for f in bundle['facts']))
        self.assertTrue(any(i['code'] == 'UnconfirmedControlPlaneProposal' for i in bundle['issues']))

    def test_approximate_converter_graph_does_not_gain_native_semantics(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d.update(conversion={'label': 'approximate, not native BloodHound'}))
        self.assertTrue(all(e['semantics'] == 'unsupported' for e in self.load()['edges']))

    def test_per_edge_collector_approximation_is_also_unsupported(self):
        self.graph_only()
        self.change('bloodhound.json', lambda d: d['data']['edges'][0]['properties'].update(collector_observation=True))
        self.assertEqual(self.load()['edges'][0]['semantics'], 'unsupported')


if __name__ == '__main__':
    unittest.main()
