"""Offline direct-observation conversion: approximate, not native BloodHound.

This is a bounded test/inventory aid, not an effective ACL engine. It accepts
SharpHound JSON format v6 or the AzureHound Azure v5 envelope. It never downloads,
extracts archives, collects data, or infers traversable permission paths.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scubatank.evidence import EvidenceError, read_json_with_hash  # noqa: E402
from scubatank.importers import _reject_secret_fields  # noqa: E402

LABEL = 'approximate, not native BloodHound'
SHARP_KINDS = {'users': 'User', 'groups': 'Group', 'computers': 'Computer',
               'domains': 'Domain', 'ous': 'OU', 'gpos': 'GPO',
               'containers': 'Container', 'certtemplates': 'CertTemplate',
               'enterprisecas': 'EnterpriseCA', 'rootcas': 'RootCA',
               'aiacas': 'AIACA', 'ntauthstores': 'NTAuthStore'}


def _identifier(value):
    if not isinstance(value, str) or not value or len(value) > 1024:
        raise EvidenceError('InvalidInput: collector stable identifier is missing or unbounded')
    return value.upper()


def convert(documents, *, input_format):
    """Preserve explicit direct observations; converted relationships are approximate."""
    nodes, edges, edge_keys, pending, issues = {}, [], set(), [], []

    def node(identifier, kind, properties, *, stub=False):
        identifier = _identifier(identifier)
        properties = dict(properties)
        if stub:
            properties['collector_stub'] = True
        if identifier in nodes:
            previous = nodes[identifier]
            if not stub and not previous['properties'].get('collector_stub'):
                raise EvidenceError('InvalidInput: duplicate collector stable object identity')
            if not stub:
                nodes[identifier] = make_node(identifier, kind, properties)
        else:
            nodes[identifier] = make_node(identifier, kind, properties)
        return identifier

    def make_node(identifier, kind, properties):
        return {'id': identifier, 'objectId': identifier, 'kind': kind, 'kinds': [kind],
                'label': properties.get('name', properties.get('displayName', identifier)),
                'lastSeen': None, 'properties': properties}

    def edge(source, target, kind, properties=None, source_kind='Unknown', target_kind='Unknown'):
        source, target = _identifier(source), _identifier(target)
        pending.append((source, target, kind, properties or {}, source_kind, target_kind))

    for document in documents:
        if not isinstance(document, dict) or not isinstance(document.get('data'), list):
            raise EvidenceError('InvalidInput: collector envelope needs a data array')
        _reject_secret_fields(document)
        meta = document.get('meta')
        if not isinstance(meta, dict):
            raise EvidenceError('InvalidInput: collector metadata is required')
        if meta.get('count') != len(document['data']):
            raise EvidenceError('InvalidInput: collector count disagrees with data')
        if input_format == 'sharphound-v6':
            if meta.get('version') != 6:
                raise EvidenceError('UnsupportedVersion: direct converter tested on SharpHound JSON format 6')
            kind = SHARP_KINDS.get(meta.get('type'))
            if kind is None:
                raise EvidenceError('UnsupportedVersion: unsupported SharpHound object collection')
            for record in document['data']:
                if not isinstance(record, dict) or not isinstance(record.get('Properties'), dict):
                    raise EvidenceError('InvalidInput: SharpHound object needs Properties')
                identifier = node(record.get('ObjectIdentifier'), kind, record['Properties'])
                if kind == 'Group':
                    for member in record.get('Members', []):
                        edge(member.get('ObjectIdentifier'), identifier, 'MemberOf',
                             source_kind=member.get('ObjectType', 'Unknown'), target_kind=kind)
                if record.get('PrimaryGroupSID'):
                    edge(identifier, record['PrimaryGroupSID'], 'MemberOf',
                         {'primary_group_observation': True}, source_kind=kind, target_kind='Group')
                for ace in record.get('Aces', []):
                    if not isinstance(ace, dict) or not isinstance(ace.get('RightName'), str):
                        raise EvidenceError('InvalidInput: invalid direct ACE observation')
                    # Keep the native RightName. Do not derive effective permissions,
                    # translate Owns to WriteOwner, or infer deny/ACL preconditions.
                    properties = {key: value for key, value in ace.items()
                                  if key not in ('PrincipalSID', 'PrincipalType', 'RightName')}
                    edge(ace.get('PrincipalSID'), identifier, ace['RightName'], properties,
                         source_kind=ace.get('PrincipalType', 'Unknown'), target_kind=kind)
        elif input_format == 'azurehound':
            if meta.get('version') != 5 or meta.get('type') != 'azure':
                raise EvidenceError('UnsupportedVersion: direct converter tested on AzureHound Azure JSON format 5')
            for wrapper in document['data']:
                if not isinstance(wrapper, dict) or not isinstance(wrapper.get('data'), dict):
                    raise EvidenceError('InvalidInput: AzureHound record needs kind and data')
                kind, record = wrapper.get('kind'), wrapper['data']
                if not isinstance(kind, str) or not kind.startswith('AZ'):
                    raise EvidenceError('InvalidInput: unsupported AzureHound kind')
                if 'id' in record:
                    identifier = record.get('tenantId') if kind == 'AZTenant' else record['id']
                    properties = dict(record)
                    if 'tenantId' in record:
                        properties['tenantid'] = record['tenantId']
                    if isinstance(record.get('accountEnabled'), bool):
                        properties['enabled'] = record['accountEnabled']
                    node(identifier, kind, properties)
                elif kind in ('AZGroupMember', 'AZGroupMembers'):
                    for member in record.get('members') or []:
                        principal = member.get('member', member)
                        if isinstance(principal, dict) and principal.get('id'):
                            edge(principal['id'], record.get('groupId'), 'AZMemberOf',
                                 source_kind='AZUnknown', target_kind='AZGroup')
                elif kind in ('AZGroupOwner', 'AZAppOwner', 'AZServicePrincipalOwner'):
                    target = next((record[key] for key in ('groupId', 'appId', 'servicePrincipalId')
                                   if record.get(key)), None)
                    for owner in record.get('owners') or []:
                        if isinstance(owner, dict) and owner.get('id'):
                            edge(owner['id'], target, 'AZOwns', source_kind='AZUnknown',
                                 target_kind=kind.removesuffix('Owner'))
                elif kind == 'AZRoleAssignment':
                    for assignment in record.get('roleAssignments') or []:
                        if assignment.get('principalId'):
                            edge(assignment['principalId'], record.get('roleDefinitionId'),
                                 'AZRoleAssignment', {'directoryScopeId': assignment.get('directoryScopeId')},
                                 source_kind='AZUnknown', target_kind='AZRole')
                else:
                    issues.append({'code': 'UnsupportedCollectorRecord', 'kind': kind})
        else:
            raise EvidenceError('InvalidInput: explicit converter format is required')

    for source, target, kind, properties, source_kind, target_kind in pending:
        node(source, source_kind, {}, stub=True)
        node(target, target_kind, {}, stub=True)
        properties = dict(properties, approximate=True, collector_observation=True)
        key = (source, target, kind, json.dumps(properties, sort_keys=True))
        if key in edge_keys:
            continue
        edge_keys.add(key)
        identifier = 'direct-' + hashlib.sha256(json.dumps(key).encode()).hexdigest()[:24]
        edges.append({'id': identifier, 'source': source, 'target': target,
                      'label': kind, 'kind': kind, 'lastSeen': None, 'properties': properties})
    return {'conversion': {'label': LABEL, 'format': input_format,
                           'semantics': 'direct collector observations; no effective permission derivation',
                           'issues': issues},
            'data': {'nodes': nodes, 'edges': edges}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--format', required=True, choices=('sharphound-v6', 'azurehound'))
    parser.add_argument('--input', required=True, action='append', help='Local JSON file; repeat to combine files')
    parser.add_argument('--output', required=True)
    args = parser.parse_args(argv)
    try:
        snapshots = [read_json_with_hash(path) for path in args.input]
        graph = convert([snapshot[0] for snapshot in snapshots], input_format=args.format)
        graph['conversion']['source_sha256'] = [snapshot[1] for snapshot in snapshots]
        # Share the CLI's ignored-output, symlink, local-path and POSIX mode guards.
        from scubatank.__main__ import write_json
        path = write_json(args.output, graph)
    except (OSError, ValueError) as error:
        parser.exit(2, f'ScubaTank direct converter: {error}\n')
    print(json.dumps({'output': str(path), 'label': LABEL,
                      'nodes': len(graph['data']['nodes']), 'edges': len(graph['data']['edges'])}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
