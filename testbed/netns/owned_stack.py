"""D04/M1-S1 supplied-metadata planner. No runtime or filesystem authority.

plan_stack consumes declared metadata only. MANIFEST_VALID means internally
consistent planned data, never authentic source, provisioned identities, live
processes, collector/backend readiness or permission to execute the manifest.
"""
import copy
import json
from pathlib import PurePosixPath
import re
import sys

SCHEMA = 'kargus.testbed.stack-inventory.v1'
ROLES = ('loader', 'observer', 'mesh', 'assessor', 'authority', 'pep')
ACCOUNTS = dict(zip(ROLES, ('root', '_kd_obs', '_kd_mesh', '_kd_assess', '_kd_auth', '_kd_pep')))
BINARIES = dict(zip(ROLES, ('kargus-loader', 'kargus-obs', 'kargus-mesh',
                          'kargus-assess', 'kargus-auth', 'kargus-pep')))
BINARIES['bpf'] = 'kargus_lsm_exec.bpf.o'
MAX_INPUT_BYTES = 128 * 1024
MAX_OUTPUT_BYTES = 128 * 1024


class Refusal(ValueError):
    """Public safe code only: supplied values and credentials are never echoed."""
    def __init__(self, code='INVALID_INPUT'):
        self.code = code
        super().__init__(code)


def _require(condition, code='INVALID_INPUT'):
    if not condition:
        raise Refusal(code)


def _shape(value, names):
    _require(type(value) is dict and set(value) == set(names))


def _integer(value, low, high):
    _require(type(value) is int and low <= value <= high)


def _path(value, absolute):
    _require(type(value) is str and 0 < len(value) <= 240)
    _require(bool(re.fullmatch(r'[A-Za-z0-9_./-]+', value)))
    path = PurePosixPath(value)
    _require(path.is_absolute() == absolute and '..' not in path.parts and
             str(path) == value and value not in ('.', ''))


def _hash(value):
    _require(type(value) is str and bool(re.fullmatch('[0-9a-f]{64}', value)))


def _items(value, low, high):
    _require(type(value) is list and low <= len(value) <= high)


def _limits(value, node=False):
    _shape(value, ('memory_max_bytes', 'tasks_max', 'cpu_quota_percent', 'runtime_seconds'))
    _integer(value['memory_max_bytes'], 1, 4 * 1024**3)
    _integer(value['tasks_max'], 1, 1024 if node else 256)
    _integer(value['cpu_quota_percent'], 1, 400 if node else 100)
    _integer(value['runtime_seconds'], 1, 100)


def _validate(value):
    _shape(value, ('schema', 'node_id', 'run_id', 'profile', 'protocol', 'roles',
                   'paths', 'sources', 'artifacts', 'public_keys', 'resources'))
    _require(value['schema'] == SCHEMA and value['node_id'] == 'N01' and
             value['profile'] == 'non-actuating-initial' and
             type(value['protocol']) is int and value['protocol'] == 1)
    _require(type(value['run_id']) is str and
             bool(re.fullmatch('[0-9a-f]{32}', value['run_id'])))
    _items(value['roles'], 6, 6)
    roles = {}
    for role in value['roles']:
        _shape(role, ('role', 'account', 'uid', 'gid', 'groups', 'limits'))
        name = role['role']
        _require(type(name) is str and name in ROLES and name not in roles)
        _require(role['account'] == ACCOUNTS[name])
        for field in ('uid', 'gid'):
            _integer(role[field], 0 if name == 'loader' else 1, 2**32 - 2)
        _items(role['groups'], 1, 8)
        for group in role['groups']:
            _integer(group, 0 if name == 'loader' else 1, 2**32 - 2)
        _require(len(set(role['groups'])) == len(role['groups']) and role['gid'] in role['groups'])
        if name == 'loader':
            _require(role['uid'] == role['gid'] == 0 and role['groups'] == [0])
        _limits(role['limits'])
        roles[name] = role
    _require(len({r['uid'] for r in roles.values()}) == 6 and
             len({r['gid'] for r in roles.values()}) == 6)
    _limits(value['resources'], node=True)
    for field in ('memory_max_bytes', 'tasks_max', 'cpu_quota_percent'):
        _require(sum(r['limits'][field] for r in roles.values()) <= value['resources'][field],
                 'RESOURCE_LIMIT')
    _require(all(r['limits']['runtime_seconds'] <= value['resources']['runtime_seconds']
                 for r in roles.values()), 'RESOURCE_LIMIT')

    _items(value['sources'], 1, 256)
    sources = set()
    for source in value['sources']:
        _shape(source, ('path', 'kind', 'bytes', 'sha256'))
        _path(source['path'], absolute=False)
        _require(source['kind'] == 'file' and source['path'] not in sources)
        _integer(source['bytes'], 1, 2**30)
        _hash(source['sha256'])
        sources.add(source['path'])
    _items(value['artifacts'], 7, 7)
    artifacts = {}
    for artifact in value['artifacts']:
        _shape(artifact, ('name', 'path', 'bytes', 'sha256', 'sources'))
        name = artifact['name']
        _require(type(name) is str and name in BINARIES and name not in artifacts)
        _require(artifact['path'] == '/opt/kargus-phase2/bin/' + BINARIES[name])
        _integer(artifact['bytes'], 1, 2**30)
        _hash(artifact['sha256'])
        _items(artifact['sources'], 1, 256)
        for path in artifact['sources']:
            _path(path, absolute=False)
        _require(len(set(artifact['sources'])) == len(artifact['sources']) and
                 set(artifact['sources']) <= sources)
        artifacts[name] = artifact
    _require(set(artifacts) == set(BINARIES))
    _shape(value['public_keys'], ('observer', 'authority', 'presenter', 'dormant_peer'))
    for key in value['public_keys'].values():
        _hash(key)
        _require(key != '0' * 64)
    _require(len(set(value['public_keys'].values())) == 4)

    _items(value['paths'], 1, 100)
    paths = {}
    for entry in value['paths']:
        _shape(entry, ('path', 'kind', 'uid', 'gid', 'mode', 'present'))
        _path(entry['path'], absolute=True)
        _require(entry['path'] not in paths and entry['kind'] in ('directory', 'file', 'socket'))
        _integer(entry['uid'], 0, 2**32 - 2)
        _integer(entry['gid'], 0, 2**32 - 2)
        _integer(entry['mode'], 0, 0o777)
        _require(type(entry['present']) is bool)
        paths[entry['path']] = entry
    expected = {}

    def expect(path, kind='directory', uid=0, gid=0, mode=0o755, present=True):
        expected[path] = dict(path=path, kind=kind, uid=uid, gid=gid, mode=mode, present=present)

    base = '/run/kargus-phase2/d04/' + value['run_id']
    for path in ('/', '/run', '/run/kargus-phase2', '/run/kargus-phase2/d04',
                 '/opt', '/opt/kargus-phase2', '/opt/kargus-phase2/bin',
                 '/sys', '/sys/fs', '/sys/fs/bpf', '/sys/fs/bpf/kargus-d04'):
        expect(path)
    expect(base, mode=0o711, present=False)
    for name in ('services', 'ipc', 'public'):
        expect(base + '/' + name, mode=0o711, present=False)
    expect(base + '/registry', mode=0o700, present=False)
    expect('/sys/fs/bpf/kargus-d04/' + value['run_id'], gid=roles['observer']['gid'],
           mode=0o750, present=False)
    for name, artifact in artifacts.items():
        expect(artifact['path'], kind='file', mode=0o644 if name == 'bpf' else 0o755)
    for name in ROLES[1:]:
        account = roles[name]
        service = base + '/services/' + name
        for path in (service, service + '/state', service + '/keys'):
            expect(path, uid=account['uid'], gid=account['gid'], mode=0o700, present=False)
    for name, file in (('observer', 'signing.key'), ('mesh', 'tls.key'), ('authority', 'signing.key')):
        expect(base + '/services/' + name + '/keys/' + file, kind='file',
               uid=roles[name]['uid'], gid=roles[name]['gid'], mode=0o600, present=False)
    for name in ('observer.pub', 'authority.pub', 'presenter.pub', 'dormant-peer.pub',
                 'mesh.crt', 'mesh-ca.crt'):
        expect(base + '/public/' + name, kind='file', mode=0o644, present=False)
    for server, client, socket in (('assessor', 'observer', 'obs.sock'),
                                   ('authority', 'assessor', 'auth.sock'), ('pep', 'authority', 'pep.sock')):
        parent = base + '/ipc/' + server
        _require(parent in paths)
        group = paths[parent]['gid']
        _require(group > 0 and group in roles[server]['groups'] and group in roles[client]['groups'])
        _require(all(group not in r['groups'] for name, r in roles.items()
                     if name not in ('loader', server, client)), 'UNAUTHORIZED')
        expect(parent, uid=roles[server]['uid'], gid=group, mode=0o750, present=False)
        expect(parent + '/' + socket, kind='socket', uid=roles[server]['uid'], gid=group,
               mode=0o660, present=False)
    _require(paths == expected, 'UNAUTHORIZED')
    # Verify intended traversal from supplied metadata, not from the host.
    for name in ROLES[1:]:
        role = roles[name]
        endpoints = [artifacts[name]['path'], base + '/services/' + name + '/state']
        endpoints += [base + '/ipc/' + server for server, client in (
            ('assessor', 'observer'), ('authority', 'assessor'), ('pep', 'authority'))
            if name in (server, client)]
        for endpoint in endpoints:
            for parent in PurePosixPath(endpoint).parents:
                entry = paths[str(parent)]
                shift = 6 if entry['uid'] == role['uid'] else 3 if entry['gid'] in role['groups'] else 0
                _require(bool((entry['mode'] >> shift) & 1), 'UNAUTHORIZED')


def plan_stack(inventory):
    """Compile the fixed initial N01 profile without reading any host facts."""
    _validate(inventory)
    value = copy.deepcopy(inventory)
    for role in value['roles']:
        role['groups'].sort()
    for artifact in value['artifacts']:
        artifact['sources'].sort()
    base = '/run/kargus-phase2/d04/' + value['run_id']
    pins = '/sys/fs/bpf/kargus-d04/' + value['run_id']
    artifacts = {item['name']: item for item in value['artifacts']}
    accounts = {item['role']: item for item in value['roles']}
    public = base + '/public/'
    sockets = {role: base + '/ipc/' + role + '/' + name for role, name in (
        ('assessor', 'obs.sock'), ('authority', 'auth.sock'), ('pep', 'pep.sock'))}
    result_roles = []
    for role in ROLES:
        service = base + '/services/' + role
        executable = artifacts[role]['path']
        env = {'PATH': '/usr/bin:/bin', 'LANG': 'C'}
        argv = [executable]
        capabilities = []
        if role == 'loader':
            env.update(KARGUS_EXPECTED_LSM_SHA256=artifacts['bpf']['sha256'],
                       KARGUS_BPF_OBJ_PATH=artifacts['bpf']['path'], KARGUS_BPF_PIN_DIR=pins)
            capabilities = ['CAP_BPF', 'CAP_SYS_ADMIN', 'CAP_NET_ADMIN']
        elif role == 'observer':
            argv += ['--bpf-obj', artifacts['bpf']['path'], '--consume', '--json', '--dsse',
                     '--local-ipc-version', '1', '--key-file', service + '/keys/signing.key',
                     '--epoch-file', service + '/state/epoch', '--socket-out', sockets['assessor'],
                     '--socket-peer-uid', str(accounts['assessor']['uid'])]
            env['KARGUS_BPF_PIN_DIR'] = pins
            capabilities = ['CAP_BPF', 'CAP_PERFMON', 'CAP_NET_ADMIN']
        elif role == 'mesh':
            argv += ['--listen', '127.0.0.1:51820', '--spiffe-id', 'spiffe://kargus.mesh/node/N01',
                     '--cert', public + 'mesh.crt', '--key', service + '/keys/tls.key',
                     '--ca', public + 'mesh-ca.crt', '--state-dir', service + '/state',
                     '--allowed-peer', 'spiffe://kargus.mesh/node/D04-dormant-peer',
                     '--peer-key', 'spiffe://kargus.mesh/node/D04-dormant-peer=' + public + 'dormant-peer.pub']
        elif role == 'assessor':
            argv += ['--daemon', '--local-ipc-version', '1', '--ipc-socket', sockets[role],
                     '--allowed-peer-uid', str(accounts['observer']['uid']),
                     '--evidence-key-file', public + 'observer.pub']
        elif role == 'authority':
            argv += ['--daemon', '--socket-path', sockets[role], '--state-dir', service + '/state',
                     '--key-file', service + '/keys/signing.key', '--authority-id',
                     'spiffe://kargus.mesh/node/N01-authority', '--allowed-client-uid',
                     str(accounts['assessor']['uid']), '--presenter-id',
                     'spiffe://kargus.mesh/node/N01-presenter', '--presenter-pubkey',
                     value['public_keys']['presenter']]
        elif role == 'pep':
            argv += ['--daemon', '--socket-path', sockets[role], '--state-dir', service + '/state',
                     '--node-id', 'N01', '--auth-pubkey', value['public_keys']['authority'],
                     '--allowed-client-uid', str(accounts['authority']['uid'])]
        result_roles.append({**accounts[role], 'argv': argv, 'env': env,
                             'environment_mode': 'REPLACE', 'capabilities': capabilities,
                             'no_new_privileges': role != 'loader', 'inherited_fds': [],
                             'live_identity': 'NOT_SAMPLED',
                             'purpose': 'BOUNDED_LOADER_JOB' if role == 'loader' else 'DAEMON'})
    return {'schema': 'kargus.testbed.stack-plan.v1', 'outcome': 'MANIFEST_VALID',
            'qualification': 'PLANNED_UNVERIFIED', 'node_id': 'N01', 'run_id': value['run_id'],
            'profile': value['profile'], 'protocol': value['protocol'],
            'actions_authorized': [], 'registry_path': base + '/registry',
            'roles': result_roles, 'paths': sorted(value['paths'], key=lambda item: item['path']),
            'artifacts': sorted(value['artifacts'], key=lambda item: item['name']),
            'sources': sorted(value['sources'], key=lambda item: item['path']),
            'public_keys': value['public_keys'], 'resources': value['resources'],
            'authority_policy': 'STRICT_EMPTY_STORE_REFUSAL',
            'authenticity': 'ALL_SUPPLIED_METADATA_UNVERIFIED',
            'readiness': {'process_ipc_config': 'NOT_RUN', 'provenance': 'UNVERIFIED',
                          'collector': 'NOT_RUN', 'backend': 'BACKEND_DISABLED',
                          'mesh': 'DORMANT_PEER_LOCAL_WIRING_PENDING', 'stack': 'NOT_RUN',
                          'd04_m1': 'NOT_RUN'}}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result)
        result[key] = value
    return result


def _invalid_constant(_value):
    raise Refusal()


def main(argv=None, stdin=None, stdout=None, stderr=None):
    """Bounded JSON stdin -> JSON stdout; only `plan`, never a path or command."""
    argv = sys.argv[1:] if argv is None else argv
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        _require(argv == ['plan'])
        raw = stdin.read(MAX_INPUT_BYTES + 1)
        _require(type(raw) is bytes and len(raw) <= MAX_INPUT_BYTES, 'RESOURCE_LIMIT')
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique_object,
                           parse_constant=_invalid_constant)
        manifest = plan_stack(value)
        response = json.dumps(manifest, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n'
        _require(len(response.encode('utf-8')) <= MAX_OUTPUT_BYTES, 'RESOURCE_LIMIT')
    except (ValueError, TypeError, RecursionError, OSError) as error:
        code = error.code if isinstance(error, Refusal) else 'INVALID_INPUT'
        stderr.write(json.dumps({'outcome': 'REFUSED', 'code': code}, sort_keys=True) + '\n')
        return 2
    stdout.write(response)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
