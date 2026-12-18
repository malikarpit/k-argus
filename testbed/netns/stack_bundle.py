"""D04/M1-S2 host source integrity tools, never a build/VM executor.

Uncompressed canonical USTAR archives carry current file bytes, not Git HEAD.
Manifests/pins require an independently retained digest; integrity is not guest
provenance, build success, credential authority or runtime readiness.
"""
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import stat
import tarfile
import tomllib

MAX_FILE_BYTES = 32 * 1024**2
MAX_TOTAL_BYTES = 128 * 1024**2
MAX_ARCHIVE_BYTES = 160 * 1024**2
MAX_MANIFEST_BYTES = 2 * 1024**2
MAX_FILES = 10000
SCHEMA = 'kargus.stack-source-bundle.v2'
ADAPTER = 'docs/project-state/demo-phase-2-2026-11-02/execution/D04-M1/source-s2-1/build_adapter.py'
SOURCE_TREES = ('crates', 'services/kargus-assess', 'kernel/bpf', 'contracts', 'proto',
                'tests', 'testbed', 'tools', 'deploy',
                'Display_unit/backend/guest', 'Display_unit/backend/native')
REQUIRED_FILES = ('Cargo.toml', 'Cargo.lock', 'rust-toolchain.toml', ADAPTER)
OPTIONAL_INPUTS = ('Makefile', '.cargo/config', '.cargo/config.toml', 'vendor')
EXCLUDED_DIRS = frozenset(('target', 'build', 'build-demo', '.cache', '__pycache__',
    '.git', '.state', '.venv', 'node_modules', 'artifacts', 'results',
    'runs', 'receipts', 'keys', 'certs', 'certificates'))
OUTPUT_SUFFIXES = frozenset(('.o', '.a', '.so', '.dylib', '.pyc', '.idx'))
SECRET_SUFFIXES = frozenset(('.key', '.pem', '.der', '.p12', '.pfx'))


class Refusal(ValueError):
    def __init__(self, code='INVALID_INPUT'):
        self.code = code
        super().__init__(code)  # Never echo an untrusted path or file content.


def require(value, code='INVALID_INPUT'):
    if not value:
        raise Refusal(code)


def canonical(value):
    raw = (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')
    require(len(raw) <= MAX_MANIFEST_BYTES, 'RESOURCE_LIMIT')
    return raw


def manifest_digest(manifest):
    return hashlib.sha256(canonical(manifest)).hexdigest()


def _relative(value):
    require(type(value) is str and 0 < len(value) <= 240)
    require(re.fullmatch(r'[A-Za-z0-9_./+-]+', value) is not None)
    path = PurePosixPath(value)
    require(not path.is_absolute() and '..' not in path.parts and str(path) == value and value != '.')
    return value


def _absolute(value):
    value = str(value)
    require(value.startswith('/') and str(PurePosixPath(value)) == value and
            '..' not in PurePosixPath(value).parts)
    return value


def _namespace(files, directories=()):
    """One portable file/directory binding per case-folded path prefix."""
    bindings = {}
    for paths, kind in ((directories, 'directory'), (files, 'file')):
        for path in paths:
            parts = PurePosixPath(_relative(path)).parts
            for index in range(1, len(parts) + 1):
                prefix = '/'.join(parts[:index])
                binding = (prefix, kind if index == len(parts) else 'directory')
                key = prefix.casefold()
                require(key not in bindings or bindings[key] == binding, 'COLLIDING_INPUT_BINDING')
                bindings[key] = binding


def _directory(path):
    """Descriptor-walk every ancestor; never resolve through a symlink."""
    path = _absolute(path)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in PurePosixPath(path).parts[1:]:
            next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read(root, path, limit=MAX_FILE_BYTES):
    _relative(path)
    parent = _directory(Path(root) / PurePosixPath(path).parent)
    try:
        fd = os.open(PurePosixPath(path).name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        try:
            before = os.fstat(fd)
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'UNTRUSTED_FILE')
            require(before.st_size <= limit, 'RESOURCE_LIMIT')
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                raw = stream.read(limit + 1)
            after = os.fstat(fd)
            require(len(raw) == before.st_size <= limit and
                    (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'SOURCE_CHANGED')
            require(not re.search(rb'(?m)^-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----', raw), 'PRIVATE_CREDENTIAL')
            return raw, stat.S_IMODE(before.st_mode)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def _reason(path, directory=False):
    name = PurePosixPath(path).name
    if directory and (name in EXCLUDED_DIRS or name.startswith('build-')):
        return 'CACHE_OUTPUT_EVIDENCE_OR_CREDENTIAL_DIRECTORY'
    if not directory and (PurePosixPath(name).suffix in SECRET_SUFFIXES or
                          name in ('.env', 'credentials', 'credentials.toml')):
        return 'PRIVATE_CREDENTIAL_NAME'
    if not directory and (PurePosixPath(name).suffix in OUTPUT_SUFFIXES or name == '.DS_Store'):
        return 'GENERATED_OUTPUT_OR_HOST_CACHE'
    return None


def _walk(root, selected, exclusions=None):
    """Bounded fd-based traversal; exclusions are recorded, never silent."""
    files, directories = [], []
    def descend(fd, prefix):
        entries = []
        with os.scandir(fd) as scan:
            for entry in scan:
                require(len(entries) < MAX_FILES, 'RESOURCE_LIMIT')
                entries.append(entry)
        for entry in sorted(entries, key=lambda e: e.name):
            rel = _relative(prefix + '/' + entry.name if prefix else entry.name)
            info = entry.stat(follow_symlinks=False)
            require(not stat.S_ISLNK(info.st_mode), 'SYMLINK_INPUT')
            directory = stat.S_ISDIR(info.st_mode)
            reason = _reason(rel, directory) if exclusions is not None else None
            if reason:
                exclusions[rel] = reason
                continue
            if directory:
                directories.append(rel)
                require(len(directories) <= MAX_FILES, 'RESOURCE_LIMIT')
                child = os.open(entry.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try:
                    descend(child, rel)
                finally:
                    os.close(child)
            else:
                require(stat.S_ISREG(info.st_mode), 'UNTRUSTED_FILE')
                files.append(rel)
                require(len(files) <= MAX_FILES, 'RESOURCE_LIMIT')
    for rel in selected:
        fd = _directory(Path(root) / rel) if rel else _directory(root)
        try:
            descend(fd, rel)
        finally:
            os.close(fd)
    _namespace(files, directories)
    return files, directories


def _normalize(base, path):
    require(type(path) is str and not path.startswith('/'))
    return _relative(posixpath.normpath(posixpath.join(base, path)))


def _dependencies(value):
    for key, child in value.items():
        if key in ('dependencies', 'dev-dependencies', 'build-dependencies', 'replace'):
            require(type(child) is dict)
            yield child
        elif key == 'patch':
            require(type(child) is dict)
            yield from child.values()
        elif type(child) is dict:
            yield from _dependencies(child)


def _cargo_closure(root):
    top = tomllib.loads(_read(root, 'Cargo.toml')[0].decode())
    members = top.get('workspace', {}).get('members')
    require(type(members) is list and 0 < len(members) <= 256)
    workspace = []
    for member in members:
        _relative(member)
        require(member not in workspace, 'DUPLICATE_INPUT')
        workspace.append(member)
    _namespace((), workspace)
    pending, packages, edges = list(workspace), set(), set()
    inherited = top.get('workspace', {}).get('dependencies', {})
    while pending:
        package = pending.pop()
        if package in packages:
            continue
        require(not any(_reason(part, True) for part in PurePosixPath(package).parts), 'EXCLUDED_COMPILER_INPUT')
        data = tomllib.loads(_read(root, package + '/Cargo.toml')[0].decode())
        require(type(data.get('package')) is dict)
        packages.add(package)
        require(len(packages) <= 256, 'RESOURCE_LIMIT')
        for table in _dependencies(data):
            for name, dependency in table.items():
                origin = package
                if type(dependency) is dict and dependency.get('workspace') is True:
                    dependency = inherited.get(name)
                    origin = ''
                if type(dependency) is dict and 'path' in dependency:
                    target = _normalize(origin, dependency['path'])
                    edges.add((package, name, target))
                    pending.append(target)
    for table in _dependencies(top):
        for dependency in table.values():
            if type(dependency) is dict and 'path' in dependency:
                target = _normalize('', dependency['path'])
                require(target in packages, 'UNRESOLVED_ROOT_PATH_DEPENDENCY')
    return sorted(workspace), sorted(packages), sorted(edges)


def _references(root, entries):
    names = set(entries)
    def exists(base, reference):
        path = _normalize(base, reference)
        require(path in names or any(p.startswith(path + '/') for p in names), 'MISSING_REQUIRED_INPUT')
    for path, raw in entries.items():
        if path.endswith('.rs'):
            text = raw.decode('utf-8')
            for reference in re.findall(r'cargo:rerun-if-changed=([^"\n]+)', text):
                exists(str(PurePosixPath(path).parent), reference)
            for match in re.finditer(r'include_(?:str|bytes)!\s*\((.*?)\)\s*;', text, re.S):
                expression = match[1]
                if 'env!("OUT_DIR")' in expression:
                    continue  # Generated by the pinned Cargo build scripts.
                strings = re.findall(r'"([^"\\]*)"', expression)
                if 'env!("CARGO_MANIFEST_DIR")' in expression:
                    strings.remove('CARGO_MANIFEST_DIR')
                    package = next((parent for parent in PurePosixPath(path).parents
                                    if str(parent / 'Cargo.toml') in names), None)
                    require(package is not None)
                    exists(str(package), ''.join(strings).lstrip('/'))
                else:
                    require(len(strings) == 1 and re.fullmatch(r'\s*"[^"]+"\s*', expression),
                            'UNRESOLVED_INCLUDE_INPUT')
                    exists(str(PurePosixPath(path).parent), strings[0])


def inventory(root):
    """Pin the declared current repository closure; no compilation or Git calls."""
    root = Path(_absolute(root))
    fd = _directory(root)
    os.close(fd)
    members, packages, edges = _cargo_closure(root)
    exclusions = {}
    selected = list(SOURCE_TREES)
    for package in packages:
        if not any(package == tree or package.startswith(tree + '/') for tree in selected):
            selected.append(package)
    files, _ = _walk(root, selected, exclusions)
    files = set(files) | set(REQUIRED_FILES)
    absent_optional = []
    for rel in OPTIONAL_INPUTS:
        try:
            if rel == 'vendor':
                extra, _ = _walk(root, [rel], exclusions)
                files.update(extra)
            else:
                _read(root, rel)
                files.add(rel)
        except FileNotFoundError:
            absent_optional.append(rel)
    require(len(files) <= MAX_FILES, 'RESOURCE_LIMIT')
    _namespace(files, packages)
    entries, contents, total = [], {}, 0
    for path in sorted(files):
        raw, mode = _read(root, path)
        require(0 <= mode <= 0o777, 'UNSUPPORTED_SOURCE_MODE')
        total += len(raw)
        require(total <= MAX_TOTAL_BYTES, 'RESOURCE_LIMIT')
        contents[path] = raw
        # Pin actual source permissions separately from canonical archive modes.
        entries.append({'source_path': path, 'archive_path': path, 'bytes': len(raw),
                        'sha256': hashlib.sha256(raw).hexdigest(), 'source_mode': mode,
                        'mode': 0o755 if mode & 0o111 else 0o644})
    toolchain = tomllib.loads(contents['rust-toolchain.toml'].decode())
    require(toolchain.get('toolchain', {}).get('channel') == '1.94.1', 'UNSUPPORTED_TOOLCHAIN')
    _references(root, contents)
    manifest = {'schema': SCHEMA, 'profile': 'd04-current-source-v2', 'files': entries,
                'workspace_members': members, 'cargo_packages': packages,
                'path_edges': [list(edge) for edge in edges],
                'exclusions': [{'path': p, 'reason': exclusions[p]} for p in sorted(exclusions)],
                'absent_optional': sorted(absent_optional), 'total_bytes': total,
                'qualification': 'HOST_SOURCE_BYTES_ONLY', 'guest_readback': 'NOT_RUN',
                'native_build': 'NOT_RUN'}
    canonical(manifest)
    return manifest


def _shape(value, fields):
    require(type(value) is dict and set(value) == set(fields))


def validate_manifest(manifest, expected_digest):
    """Validate untrusted metadata against an externally retained source pin."""
    _shape(manifest, ('schema', 'profile', 'files', 'workspace_members', 'cargo_packages',
                      'path_edges', 'exclusions', 'absent_optional', 'total_bytes',
                      'qualification', 'guest_readback', 'native_build'))
    require(type(expected_digest) is str and re.fullmatch('[0-9a-f]{64}', expected_digest))
    require(manifest_digest(manifest) == expected_digest, 'MANIFEST_MISMATCH')
    require(manifest['schema'] == SCHEMA and manifest['profile'] == 'd04-current-source-v2' and
            manifest['qualification'] == 'HOST_SOURCE_BYTES_ONLY' and
            manifest['guest_readback'] == manifest['native_build'] == 'NOT_RUN')
    require(type(manifest['files']) is list and 0 < len(manifest['files']) <= MAX_FILES)
    names, total = [], 0
    for entry in manifest['files']:
        _shape(entry, ('source_path', 'archive_path', 'bytes', 'sha256', 'mode', 'source_mode'))
        name = _relative(entry['source_path'])
        require(entry['archive_path'] == name and name not in names, 'DUPLICATE_INPUT')
        require(type(entry['bytes']) is int and 0 <= entry['bytes'] <= MAX_FILE_BYTES)
        require(type(entry['mode']) is int and entry['mode'] in (0o644, 0o755))
        require(type(entry['source_mode']) is int and 0 <= entry['source_mode'] <= 0o777 and
                entry['mode'] == (0o755 if entry['source_mode'] & 0o111 else 0o644))
        require(type(entry['sha256']) is str and re.fullmatch('[0-9a-f]{64}', entry['sha256']))
        require(not any(_reason(part, True) for part in PurePosixPath(name).parts[:-1]) and
                _reason(name) is None, 'EXCLUDED_COMPILER_INPUT')
        names.append(name)
        total += entry['bytes']
    require(names == sorted(names) and set(REQUIRED_FILES) <= set(names))
    _namespace(names)
    require(type(manifest['total_bytes']) is int and manifest['total_bytes'] == total <= MAX_TOTAL_BYTES)
    for field in ('workspace_members', 'cargo_packages', 'absent_optional'):
        paths = manifest[field]
        require(type(paths) is list and len(paths) <= 256)
        for path in paths:
            _relative(path)
        require(paths == sorted(set(paths)))
    packages = set(manifest['cargo_packages'])
    _namespace(names, packages)
    require(set(manifest['workspace_members']) <= packages and packages and
            all(package + '/Cargo.toml' in names for package in packages))
    require(set(manifest['absent_optional']) <= set(OPTIONAL_INPUTS))
    require(type(manifest['path_edges']) is list and len(manifest['path_edges']) <= MAX_FILES)
    for edge in manifest['path_edges']:
        require(type(edge) is list and len(edge) == 3)
        require(edge[0] in packages and edge[2] in packages)
        _relative(edge[1])
    require(type(manifest['exclusions']) is list and len(manifest['exclusions']) <= MAX_FILES)
    for entry in manifest['exclusions']:
        _shape(entry, ('path', 'reason'))
        _relative(entry['path'])
        require(entry['reason'] in ('CACHE_OUTPUT_EVIDENCE_OR_CREDENTIAL_DIRECTORY',
                                  'PRIVATE_CREDENTIAL_NAME', 'GENERATED_OUTPUT_OR_HOST_CACHE'))
    return manifest


def verify_source(root, manifest):
    """Independent fresh enumeration detects omitted or changed compiler inputs."""
    validate_manifest(manifest, manifest_digest(manifest))
    require(canonical(inventory(root)) == canonical(manifest), 'SOURCE_MANIFEST_MISMATCH')
    return {'status': 'HOST_SOURCE_MATCH_ONLY', 'manifest_sha256': manifest_digest(manifest),
            'guest_readback': 'NOT_RUN', 'native_build': 'NOT_RUN'}


def _tar_bytes(manifest, payloads):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode='w', format=tarfile.USTAR_FORMAT) as archive:
        for entry in manifest['files']:
            raw = payloads[entry['archive_path']]
            require(len(raw) == entry['bytes'] and hashlib.sha256(raw).hexdigest() == entry['sha256'],
                    'PAYLOAD_MISMATCH')
            info = tarfile.TarInfo(entry['archive_path'])
            info.size, info.mode, info.mtime = len(raw), entry['mode'], 0
            info.uid = info.gid = 0
            info.uname = info.gname = ''
            try:
                info.tobuf(format=tarfile.USTAR_FORMAT)
            except ValueError as error:
                raise Refusal('UNREPRESENTABLE_ARCHIVE_PATH') from error
            archive.addfile(info, io.BytesIO(raw))
    raw = output.getvalue()
    require(len(raw) <= MAX_ARCHIVE_BYTES, 'RESOURCE_LIMIT')
    return raw


def _exclusive(path, raw, mode):
    path = Path(_absolute(path))
    parent = _directory(path.parent)
    try:
        fd = os.open(path.name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode, dir_fd=parent)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, 'wb', closefd=False) as output:
                output.write(raw)
                output.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def write_bundle(root, archive_path, manifest):
    verify_source(root, manifest)
    payloads = {}
    for entry in manifest['files']:
        raw, mode = _read(root, entry['source_path'])
        require(mode == entry['source_mode'], 'SOURCE_CHANGED')
        payloads[entry['archive_path']] = raw
    raw = _tar_bytes(manifest, payloads)
    # Re-enumerate additions/removals as well as bytes/modes before publication.
    # This is a bounded consistency check, not an atomic filesystem snapshot.
    verify_source(root, manifest)
    _exclusive(archive_path, raw, 0o600)
    return {'archive_sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw),
            'manifest_sha256': manifest_digest(manifest), 'status': 'HOST_ARCHIVE_ONLY',
            'guest_readback': 'NOT_RUN', 'native_build': 'NOT_RUN'}


def _archive_payloads(archive_path, manifest, expected_digest):
    validate_manifest(manifest, expected_digest)
    path = Path(_absolute(archive_path))
    raw, _ = _read(path.parent, path.name, MAX_ARCHIVE_BYTES)
    declared = {entry['archive_path']: entry for entry in manifest['files']}
    payloads = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as archive:
            for member in archive:
                name = _relative(member.name)
                require(name in declared and name not in payloads and member.isfile(), 'UNTRUSTED_ARCHIVE')
                require(member.size == declared[name]['bytes'] and member.mode == declared[name]['mode'],
                        'UNTRUSTED_ARCHIVE')
                source = archive.extractfile(member)
                require(source is not None)
                with source:
                    payloads[name] = source.read(MAX_FILE_BYTES + 1)
        require(set(payloads) == set(declared), 'ARCHIVE_OMISSION')
        # Exact canonical comparison rejects hidden extension headers, changed
        # metadata, duplicate/trailing entries, truncation and nonzero trailers.
        require(raw == _tar_bytes(manifest, payloads), 'NONCANONICAL_ARCHIVE')
    except (tarfile.TarError, EOFError, OverflowError) as error:
        raise Refusal('UNTRUSTED_ARCHIVE') from error
    return payloads


def verify_archive(archive_path, manifest, expected_digest):
    _archive_payloads(archive_path, manifest, expected_digest)
    return {'status': 'ARCHIVE_MATCH_ONLY', 'manifest_sha256': expected_digest,
            'files': [{'source_path': e['source_path'], 'archive_path': e['archive_path'],
                       'bytes': e['bytes'], 'sha256': e['sha256']} for e in manifest['files']],
            'guest_readback': 'NOT_RUN', 'native_build': 'NOT_RUN'}


def extract_bundle(archive_path, destination, manifest, expected_digest):
    payloads = _archive_payloads(archive_path, manifest, expected_digest)
    destination = Path(_absolute(destination))
    parent = _directory(destination.parent)
    try:
        # The parent is a trusted namespace: other credentials cannot replace
        # entries. Same-credential arbitrary mutation is not an isolation boundary.
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
        parent_info = os.fstat(parent)
        parent_identity = identity(parent_info)
        require(parent_info.st_uid == os.geteuid() and
                not stat.S_IMODE(parent_info.st_mode) & 0o022, 'UNTRUSTED_EXTRACTION_PARENT')
        os.mkdir(destination.name, 0o700, dir_fd=parent)  # Collision refuses, no adoption or cleanup.
        created = os.stat(destination.name, dir_fd=parent, follow_symlinks=False)
        root_identity = identity(created)
        require(stat.S_ISDIR(created.st_mode) and created.st_uid == os.geteuid() and
                stat.S_IMODE(created.st_mode) == 0o700, 'EXTRACTION_ROOT_CHANGED')
        root_fd = os.open(destination.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            def still_owned():
                require(identity(os.fstat(parent)) == parent_identity and
                        identity(os.fstat(root_fd)) == root_identity and
                        identity(os.stat(destination.name, dir_fd=parent, follow_symlinks=False)) == root_identity,
                        'EXTRACTION_ROOT_CHANGED')
            still_owned()  # Compare the just-created inode before any member write.
            for entry in manifest['files']:
                still_owned()
                current = os.dup(root_fd)
                try:
                    parts = PurePosixPath(entry['archive_path']).parts
                    for part in parts[:-1]:
                        try:
                            os.mkdir(part, 0o700, dir_fd=current)
                        except FileExistsError:
                            pass
                        child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
                        os.close(current)
                        current = child
                    still_owned()
                    fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 entry['mode'], dir_fd=current)
                    try:
                        os.fchmod(fd, entry['mode'])
                        with os.fdopen(fd, 'wb', closefd=False) as output:
                            output.write(payloads[entry['archive_path']])
                            output.flush()
                            os.fsync(fd)
                    finally:
                        os.close(fd)
                finally:
                    os.close(current)
            still_owned()
            result = verify_readback(destination, manifest, expected_digest)
            still_owned()
            return result
        finally:
            os.close(root_fd)
    finally:
        os.close(parent)


def verify_readback(destination, manifest, expected_digest):
    validate_manifest(manifest, expected_digest)
    files, directories = _walk(destination, [''])
    expected = {entry['archive_path']: entry for entry in manifest['files']}
    expected_dirs = {str(parent) for name in expected for parent in PurePosixPath(name).parents if str(parent) != '.'}
    require(set(files) == set(expected) and set(directories) == expected_dirs, 'READBACK_OMISSION_OR_EXTRA')
    result = []
    for name in sorted(expected):
        raw, mode = _read(destination, name)
        entry = expected[name]
        require(len(raw) == entry['bytes'] and hashlib.sha256(raw).hexdigest() == entry['sha256'] and
                mode == entry['mode'], 'READBACK_MISMATCH')
        result.append({'source_path': entry['source_path'], 'archive_path': name,
                       'readback_path': str(Path(destination) / name),
                       'bytes': len(raw), 'sha256': entry['sha256']})
    return {'status': 'HOST_READBACK_MATCH_ONLY', 'manifest_sha256': expected_digest,
            'files': result, 'guest_readback': 'NOT_RUN', 'native_build': 'NOT_RUN'}
