"""Host-only supplied-metadata tests for D04/M1-S1; never starts a stack."""
import copy
import importlib.util
import io
import json
import os
import socket
import subprocess
from pathlib import Path
import unittest
from unittest import mock
from contextlib import ExitStack

SPEC = importlib.util.spec_from_file_location('owned_stack', Path(__file__).with_name('owned_stack.py'))
owned_stack = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(owned_stack)


def inventory():
    """Literal proposed N01 fixture. Distinct UID/GID and edge-group traversal."""
    run = '0123456789abcdef0123456789abcdef'
    base = '/run/kargus-phase2/d04/' + run
    roles = []
    for role, account, uid, gid, groups in (
            ('loader', 'root', 0, 0, [0]),
            ('observer', '_kd_obs', 991, 981, [981, 1101]),
            ('mesh', '_kd_mesh', 992, 982, [982]),
            ('assessor', '_kd_assess', 993, 983, [983, 1101, 1102]),
            ('authority', '_kd_auth', 994, 984, [984, 1102, 1103]),
            ('pep', '_kd_pep', 997, 987, [987, 1103])):
        roles.append({'role': role, 'account': account, 'uid': uid, 'gid': gid,
                      'groups': groups, 'limits': {'memory_max_bytes': 16 * 1024**2,
                      'tasks_max': 32, 'cpu_quota_percent': 10, 'runtime_seconds': 90}})
    paths = []
    def entry(path, kind='directory', uid=0, gid=0, mode=0o755, present=True):
        paths.append(dict(path=path, kind=kind, uid=uid, gid=gid, mode=mode, present=present))
    for path in ('/', '/run', '/run/kargus-phase2', '/run/kargus-phase2/d04',
                 '/opt', '/opt/kargus-phase2', '/opt/kargus-phase2/bin',
                 '/sys', '/sys/fs', '/sys/fs/bpf', '/sys/fs/bpf/kargus-d04'):
        entry(path)
    entry(base, mode=0o711, present=False)
    for name in ('services', 'ipc', 'public'):
        entry(base + '/' + name, mode=0o711, present=False)
    entry(base + '/registry', mode=0o700, present=False)
    entry('/sys/fs/bpf/kargus-d04/' + run, gid=981, mode=0o750, present=False)
    binaries = {'loader': 'kargus-loader', 'observer': 'kargus-obs', 'mesh': 'kargus-mesh',
                'assessor': 'kargus-assess', 'authority': 'kargus-auth', 'pep': 'kargus-pep',
                'bpf': 'kargus_lsm_exec.bpf.o'}
    artifacts = []
    for name, binary in binaries.items():
        path = '/opt/kargus-phase2/bin/' + binary
        entry(path, kind='file', mode=0o644 if name == 'bpf' else 0o755)
        artifacts.append({'name': name, 'path': path, 'bytes': 1234,
                          'sha256': 'a' * 64, 'sources': ['Cargo.lock']})
    for role in roles:
        if role['role'] == 'loader':
            continue
        service = base + '/services/' + role['role']
        for path in (service, service + '/state', service + '/keys'):
            entry(path, uid=role['uid'], gid=role['gid'], mode=0o700, present=False)
    for role, names in {'observer': ['signing.key'], 'mesh': ['tls.key'],
                        'authority': ['signing.key']}.items():
        account = next(r for r in roles if r['role'] == role)
        for name in names:
            entry(base + '/services/' + role + '/keys/' + name, kind='file',
                  uid=account['uid'], gid=account['gid'], mode=0o600, present=False)
    for name in ('observer.pub', 'authority.pub', 'presenter.pub', 'dormant-peer.pub',
                 'mesh.crt', 'mesh-ca.crt'):
        entry(base + '/public/' + name, kind='file', mode=0o644, present=False)
    for role, group, socket in (('assessor', 1101, 'obs.sock'),
                               ('authority', 1102, 'auth.sock'), ('pep', 1103, 'pep.sock')):
        account = next(r for r in roles if r['role'] == role)
        parent = base + '/ipc/' + role
        entry(parent, uid=account['uid'], gid=group, mode=0o750, present=False)
        entry(parent + '/' + socket, kind='socket', uid=account['uid'], gid=group,
              mode=0o660, present=False)
    return {'schema': 'kargus.testbed.stack-inventory.v1', 'node_id': 'N01', 'run_id': run,
            'profile': 'non-actuating-initial', 'protocol': 1, 'roles': roles, 'paths': paths,
            'sources': [{'path': 'Cargo.lock', 'kind': 'file', 'bytes': 123,
                         'sha256': 'b' * 64}], 'artifacts': artifacts,
            'public_keys': {'observer': '1' * 64, 'authority': '2' * 64,
                            'presenter': '3' * 64, 'dormant_peer': '4' * 64},
            'resources': {'memory_max_bytes': 128 * 1024**2, 'tasks_max': 256,
                          'cpu_quota_percent': 100, 'runtime_seconds': 100}}


class StackPlanTests(unittest.TestCase):
    def test_valid_inventory_is_pure_deterministic_and_not_runtime_ready(self):
        supplied = inventory()
        before = copy.deepcopy(supplied)
        result = owned_stack.plan_stack(supplied)
        self.assertEqual(supplied, before)
        self.assertEqual(result, owned_stack.plan_stack(copy.deepcopy(supplied)))
        self.assertEqual(result['outcome'], 'MANIFEST_VALID')
        self.assertEqual(result['qualification'], 'PLANNED_UNVERIFIED')
        self.assertEqual(result['readiness']['stack'], 'NOT_RUN')
        self.assertEqual(result['readiness']['backend'], 'BACKEND_DISABLED')
        self.assertEqual(result['readiness']['mesh'], 'DORMANT_PEER_LOCAL_WIRING_PENDING')
        self.assertEqual(result['actions_authorized'], [])
        self.assertEqual({r['role'] for r in result['roles']},
                         {'loader', 'observer', 'mesh', 'assessor', 'authority', 'pep'})
        pep = next(r for r in result['roles'] if r['role'] == 'pep')
        self.assertEqual((pep['uid'], pep['gid']), (997, 987))
        self.assertEqual(pep['argv'][:2], ['/opt/kargus-phase2/bin/kargus-pep', '--daemon'])
        self.assertEqual(pep['capabilities'], [])

    def test_unknown_fields_and_execution_overrides_are_refused_without_echo(self):
        for location in ('top', 'role', 'path', 'source', 'artifact', 'resources'):
            value = inventory()
            target = {'top': value, 'role': value['roles'][3], 'path': value['paths'][0],
                      'source': value['sources'][0], 'artifact': value['artifacts'][0],
                      'resources': value['resources']}[location]
            target['private_key'] = 'DO_NOT_ECHO_THIS_SECRET'
            with self.subTest(location=location), self.assertRaises(owned_stack.Refusal) as caught:
                owned_stack.plan_stack(value)
            self.assertNotIn('DO_NOT_ECHO', str(caught.exception))
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_schema_node_run_profile_and_protocol_refusals(self):
        cases = [('schema', 'future'), ('node_id', 'N02'), ('run_id', '../secret'),
                 ('run_id', 'A' * 32), ('run_id', 'a' * 33), ('profile', 'start'),
                 ('protocol', 2), ('protocol', True)]
        for key, invalid in cases:
            value = inventory()
            value[key] = invalid
            with self.subTest(key=key, value=invalid), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_missing_duplicate_and_privileged_service_roles(self):
        for change in ('missing', 'duplicate', 'root_assessor', 'same_uid', 'unknown_role',
                       'wrong_account', 'root_group', 'duplicate_group', 'gid_not_member'):
            value = inventory()
            if change == 'missing': value['roles'].pop()
            if change == 'duplicate': value['roles'][-1] = copy.deepcopy(value['roles'][3])
            if change == 'root_assessor': value['roles'][3]['uid'] = 0
            if change == 'same_uid': value['roles'][-1]['uid'] = value['roles'][3]['uid']
            if change == 'unknown_role': value['roles'][-1]['role'] = 'proof-pep'
            if change == 'wrong_account': value['roles'][3]['account'] = 'root'
            if change == 'root_group': value['roles'][3]['groups'].append(0)
            if change == 'duplicate_group': value['roles'][3]['groups'].append(983)
            if change == 'gid_not_member': value['roles'][-1]['groups'].remove(987)
            with self.subTest(change=change), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_paths_are_complete_canonical_noncolliding_and_nonsymlink(self):
        for change in ('traversal', 'double_slash', 'relative', 'symlink', 'present',
                       'duplicate', 'extra', 'missing_ancestor', 'private_parent', 'group_write'):
            value = inventory()
            base = '/run/kargus-phase2/d04/' + value['run_id']
            path = next(p for p in value['paths'] if p['path'] == base)
            if change == 'traversal': path['path'] += '/../foreign'
            if change == 'double_slash': path['path'] = path['path'].replace('/run/', '/run//')
            if change == 'relative': path['path'] = 'relative'
            if change == 'symlink': path['kind'] = 'symlink'
            if change == 'present': path['present'] = True
            if change == 'duplicate': value['paths'].append(copy.deepcopy(path))
            if change == 'extra': value['paths'].append({**path, 'path': base + '/foreign'})
            if change == 'missing_ancestor': value['paths'] = [p for p in value['paths'] if p['path'] != '/run']
            if change == 'private_parent': path['mode'] = 0o700
            if change == 'group_write': path['mode'] = 0o775
            with self.subTest(change=change), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_private_keys_stores_and_ipc_access_cannot_cross_zones(self):
        for change in ('key_group_read', 'key_wrong_owner', 'store_public', 'ipc_group_write',
                       'ipc_missing_group', 'ipc_foreign_group', 'registry_public'):
            value = inventory()
            suffix = {'key_group_read': '/observer/keys/signing.key',
                      'key_wrong_owner': '/observer/keys/signing.key',
                      'store_public': '/observer/state', 'ipc_group_write': '/ipc/authority',
                      'ipc_missing_group': '/ipc/authority', 'ipc_foreign_group': '/ipc/assessor',
                      'registry_public': '/registry'}[change]
            path = next(p for p in value['paths'] if p['path'].endswith(suffix))
            if change == 'key_group_read': path['mode'] = 0o640
            if change == 'key_wrong_owner': path['uid'] = 993
            if change == 'store_public': path['mode'] = 0o755
            if change == 'ipc_group_write': path['mode'] = 0o770
            if change == 'ipc_missing_group': value['roles'][3]['groups'].remove(1102)
            if change == 'ipc_foreign_group': value['roles'][2]['groups'].append(path['gid'])
            if change == 'registry_public': path['mode'] = 0o755
            with self.subTest(change=change), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_source_artifact_key_and_budget_boundaries(self):
        for change in ('missing_source', 'source_duplicate', 'source_escape', 'source_symlink',
                       'source_hash', 'artifact_duplicate', 'artifact_path', 'artifact_hash',
                       'unmapped_source', 'private_value', 'duplicate_key', 'unbounded_memory',
                       'node_budget', 'bool_tasks', 'zero_runtime'):
            value = inventory()
            if change == 'missing_source': value['sources'] = []
            if change == 'source_duplicate': value['sources'] *= 2
            if change == 'source_escape': value['sources'][0]['path'] = '../Cargo.lock'
            if change == 'source_symlink': value['sources'][0]['kind'] = 'symlink'
            if change == 'source_hash': value['sources'][0]['sha256'] = 'not a hash'
            if change == 'artifact_duplicate': value['artifacts'][-1] = copy.deepcopy(value['artifacts'][0])
            if change == 'artifact_path': value['artifacts'][0]['path'] = '/bin/sh'
            if change == 'artifact_hash': value['artifacts'][0]['sha256'] = 'a' * 65
            if change == 'unmapped_source': value['artifacts'][0]['sources'] = ['missing.rs']
            if change == 'private_value': value['public_keys']['authority'] = 'private-key-data'
            if change == 'duplicate_key': value['public_keys']['authority'] = value['public_keys']['observer']
            if change == 'unbounded_memory': value['roles'][3]['limits']['memory_max_bytes'] = -1
            if change == 'node_budget': value['resources']['memory_max_bytes'] = 16 * 1024**2
            if change == 'bool_tasks': value['roles'][3]['limits']['tasks_max'] = True
            if change == 'zero_runtime': value['roles'][0]['limits']['runtime_seconds'] = 0
            with self.subTest(change=change), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_missing_fields_wrong_types_and_bounded_collection_counts(self):
        for key in inventory():
            value = inventory()
            del value[key]
            with self.subTest(missing=key), self.assertRaises(owned_stack.Refusal):
                owned_stack.plan_stack(value)
        for key in ('roles', 'paths', 'sources', 'artifacts', 'public_keys', 'resources'):
            for invalid in (None, True, 'not metadata', {} if key != 'resources' else []):
                value = inventory()
                value[key] = invalid
                with self.subTest(key=key, invalid=invalid), self.assertRaises(owned_stack.Refusal):
                    owned_stack.plan_stack(value)
        value = inventory()
        value['sources'] *= 257
        with self.assertRaises(owned_stack.Refusal):
            owned_stack.plan_stack(value)
        value = inventory()
        value['paths'] *= 2
        with self.assertRaises(owned_stack.Refusal):
            owned_stack.plan_stack(value)
        self.assertEqual(owned_stack.plan_stack(inventory())['outcome'], 'MANIFEST_VALID')

    def test_reordered_supplied_metadata_has_identical_manifest(self):
        original = inventory()
        reordered = copy.deepcopy(original)
        for name in ('roles', 'paths', 'sources', 'artifacts'):
            reordered[name].reverse()
        for role in reordered['roles']:
            role['groups'].reverse()
        self.assertEqual(owned_stack.plan_stack(original), owned_stack.plan_stack(reordered))

    def test_no_inherited_authority_and_no_full_readiness_shortcut(self):
        manifest = owned_stack.plan_stack(inventory())
        assessor = next(r for r in manifest['roles'] if r['role'] == 'assessor')
        self.assertEqual(assessor['capabilities'], [])
        self.assertEqual(assessor['inherited_fds'], [])
        self.assertNotIn('--proposal-socket', assessor['argv'])
        self.assertNotIn('--pep-socket', assessor['argv'])
        self.assertNotIn('--desired-state', assessor['argv'])
        for role in manifest['roles']:
            self.assertEqual(role['environment_mode'], 'REPLACE')
            self.assertNotIn('KARGUS_PEP_SOCKET', role['env'])
            self.assertNotIn('KARGUS_PROPOSAL_SOCKET', role['env'])
            self.assertNotIn('--dry-run', role['argv'])
            self.assertNotIn('--disallow-independent-basis-validation', role['argv'])
            self.assertEqual(role['live_identity'], 'NOT_SAMPLED')
        self.assertEqual(manifest['authority_policy'], 'STRICT_EMPTY_STORE_REFUSAL')
        self.assertEqual(manifest['readiness']['d04_m1'], 'NOT_RUN')


class StackCliTests(unittest.TestCase):
    def invoke(self, raw, args=None):
        output, errors = io.StringIO(), io.StringIO()
        code = owned_stack.main(['plan'] if args is None else args, io.BytesIO(raw), output, errors)
        return code, output.getvalue(), errors.getvalue()

    def test_cli_matches_api_and_is_deterministic(self):
        value = inventory()
        code, output, errors = self.invoke(json.dumps(value).encode())
        self.assertEqual((code, errors), (0, ''))
        self.assertEqual(json.loads(output), owned_stack.plan_stack(value))
        self.assertEqual(output, self.invoke(json.dumps(value).encode())[1])

    def test_cli_refuses_unknown_actions_and_malformed_or_oversize_input_safely(self):
        for args, data in ((['start'], b'private_token=DO_NOT_ECHO'),
                           (['plan', '/secret/key'], b'{}'), ([], b'{}'),
                           (['plan'], b'{"secret":"DO_NOT_ECHO",'),
                           (['plan'], b'\xff'), (['plan'], b'[]'),
                           (['plan'], b' ' * (128 * 1024 + 1)),
                           (['plan'], b'{"schema":"a","schema":"b"}'),
                           (['plan'], b'{"a":NaN}'),
                           (['plan'], b'[' * 1200)):
            with self.subTest(args=args, bytes=len(data)):
                code, output, errors = self.invoke(data, args)
                self.assertEqual(code, 2)
                self.assertEqual(output, '')
                self.assertEqual(json.loads(errors)['outcome'], 'REFUSED')
                self.assertNotIn('DO_NOT_ECHO', errors)
                self.assertNotIn('/secret/key', errors)
        self.assertEqual(self.invoke(json.dumps(inventory()).encode())[0], 0)

    def test_cli_reads_only_the_declared_bound_and_sanitizes_read_errors(self):
        class BoundInput:
            def read(self, size):
                if size != 128 * 1024 + 1:
                    raise AssertionError('unbounded input read')
                return b'x' * size
        output, errors = io.StringIO(), io.StringIO()
        self.assertEqual(owned_stack.main(['plan'], BoundInput(), output, errors), 2)
        self.assertEqual(output.getvalue(), '')
        self.assertEqual(json.loads(errors.getvalue())['code'], 'RESOURCE_LIMIT')
        reader = mock.Mock()
        reader.read.side_effect = OSError('DO_NOT_ECHO_THIS_SECRET')
        errors = io.StringIO()
        self.assertEqual(owned_stack.main(['plan'], reader, io.StringIO(), errors), 2)
        self.assertNotIn('DO_NOT_ECHO', errors.getvalue())

    @staticmethod
    def expanded_inventory():
        # Independent review's valid input whose fixed manifest fields expand
        # the response beyond the promised 128 KiB stdout ceiling.
        value = inventory()
        paths = []
        for index in range(255):
            path = 'a' + str(index).zfill(3) + '/' + 'z' * 235
            paths.append(path)
            value['sources'].append({'path': path, 'kind': 'file', 'bytes': 1,
                                     'sha256': 'a' * 64})
        for artifact in value['artifacts']:
            for path in paths:
                artifact['sources'].append(path)
                if len(json.dumps(value, separators=(',', ':')).encode()) > 128 * 1024:
                    artifact['sources'].pop()
                    break
        return value

    @staticmethod
    def serialized_manifest(value):
        return (json.dumps(owned_stack.plan_stack(value), sort_keys=True,
                           separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')

    def test_valid_input_with_expanded_output_refuses_before_any_stdout_write(self):
        value = self.expanded_inventory()
        before = copy.deepcopy(value)
        raw = json.dumps(value, separators=(',', ':')).encode()
        self.assertEqual(len(raw), 130926)
        self.assertEqual(len(self.serialized_manifest(value)), 135381)
        self.assertEqual(value, before)  # Pure API still accepts valid metadata.
        output, errors = mock.Mock(), io.StringIO()
        code = owned_stack.main(['plan'], io.BytesIO(raw), output, errors)
        self.assertEqual(code, 2)
        output.write.assert_not_called()
        self.assertEqual(json.loads(errors.getvalue()), {'outcome': 'REFUSED', 'code': 'RESOURCE_LIMIT'})
        self.assertEqual(self.invoke(json.dumps(inventory()).encode())[0], 0)

    def test_output_ceiling_counts_final_utf8_bytes_including_newline(self):
        for target, expected_code in ((131071, 0), (131072, 0), (131073, 2)):
            with self.subTest(response_bytes=target):
                value = self.expanded_inventory()
                excess = len(self.serialized_manifest(value)) - target
                referenced = {path for artifact in value['artifacts'] for path in artifact['sources']}
                # Shorten only unreferenced source metadata paths. Each removed
                # ASCII byte reduces the complete UTF-8 response by one byte.
                for source in reversed(value['sources']):
                    if source['path'] not in referenced and excess:
                        remove = min(excess, len(source['path']) - 6)
                        source['path'] = source['path'][:-remove]
                        excess -= remove
                self.assertEqual(excess, 0)
                expected = self.serialized_manifest(value)
                self.assertEqual(len(expected), target)
                raw = json.dumps(value, separators=(',', ':')).encode()
                self.assertLessEqual(len(raw), 131072)
                code, output, errors = self.invoke(raw)
                self.assertEqual(code, expected_code)
                if expected_code == 0:
                    self.assertEqual(output.encode('utf-8'), expected)
                    self.assertEqual(errors, '')
                else:
                    self.assertEqual(output, '')
                    self.assertEqual(json.loads(errors)['code'], 'RESOURCE_LIMIT')

    def test_actual_api_and_cli_never_read_secrets_spawn_or_mutate_resources(self):
        raw = json.dumps(inventory()).encode()
        with ExitStack() as stack:
            for name in ('builtins.open', 'pathlib.Path.open', 'pathlib.Path.read_text',
                         'pathlib.Path.read_bytes', 'pathlib.Path.write_text', 'pathlib.Path.mkdir',
                         'os.open', 'os.stat', 'os.mkdir', 'os.unlink', 'os.chmod', 'os.chown',
                         'os.system', 'os.urandom', 'subprocess.Popen', 'socket.socket'):
                stack.enter_context(mock.patch(name, side_effect=AssertionError('unauthorized system boundary')))
            stack.enter_context(mock.patch.dict(os.environ, {'KARGUS_PEP_SOCKET': '/secret/key',
                                                           'KARGUS_ACTUATOR_READY': '1'}))
            manifest = owned_stack.plan_stack(inventory())
            code, output, errors = self.invoke(raw)
            self.assertEqual(code, 0, errors)
            self.assertEqual(json.loads(output), manifest)
            self.assertNotIn('/secret/key', output)


if __name__ == '__main__':
    unittest.main()
