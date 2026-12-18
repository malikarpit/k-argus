import gzip, hashlib, json, os, stat, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'docs/project-state/demo-phase-2-2026-11-02/execution/D04-M1/source-s2-inspection-guest-build-package-6'))
sys.path.insert(0, str(ROOT/'testbed/netns'))
import cpio_newc
import stack_bundle
import input_package

PKG_DIR = ROOT/'testbed/phase2/.state/phase2-d04-build/31d1606abd2b44caa9479a80ec97489b/input-package-31d1606abd2b44caa9479a80ec97489b'
PRIVATE_ROOT = PKG_DIR.parent

UPDATED_FILES = [
    'crates/kargus-mesh/tests/test_daemon_delivery.rs',
    'crates/kargus-mesh/tests/test_durable_delivery_c06_b03.rs',
    'crates/kargus-mesh/tests/test_outbound_work.rs',
    'crates/kargus-obs/tests/test_bounded_shutdown.rs',
    'crates/kargus-obs/tests/test_canonical_diagnostic.rs',
    'crates/kargus-obs/tests/test_local_v2_transport.rs',
    'crates/kargus-pep/src/actuator/recovery.rs',
    'crates/kargus-pep/tests/test_c09_b04_target_veto_dry_run.rs',
    'crates/kargus-pep/tests/test_c10_b02_thaw_recovery.rs',
    'crates/kargus-pep/tests/test_c10_watchdog_and_xdp_transaction.rs',
    'services/kargus-assess/include/kargus/assess/proto_decoder.hpp',
    'services/kargus-assess/tests/test_d07_adversarial_stress.cpp',
    'services/kargus-assess/tests/test_local_ipc_v2.cpp',
    'services/kargus-assess/tests/test_receiver_checkpoint.cpp',
    'testbed/chaos/tests/test_injectors.rs',
]

file_data = {}
for rel_path in UPDATED_FILES:
    raw = (ROOT / rel_path).read_bytes()
    file_data[rel_path] = {
        'bytes': len(raw),
        'sha256': hashlib.sha256(raw).hexdigest(),
        'data': raw,
    }
    print(f"Updated {rel_path}: {len(raw)} bytes, sha256={file_data[rel_path]['sha256']}")

# 2. Update seed.json
seed = json.loads((PRIVATE_ROOT/'seed.json').read_text())
manifest = seed['build']['manifest']

total_byte_delta = 0
for f in manifest['files']:
    rel_path = f.get('archive_path')
    if rel_path in file_data:
        old_bytes = f['bytes']
        new_bytes = file_data[rel_path]['bytes']
        new_sha = file_data[rel_path]['sha256']
        total_byte_delta += (new_bytes - old_bytes)
        f['bytes'] = new_bytes
        f['sha256'] = new_sha

manifest['total_bytes'] += total_byte_delta
manifest_sha = stack_bundle.manifest_digest(manifest)
seed['build']['manifest_sha256'] = manifest_sha
stack_bundle.validate_manifest(manifest, manifest_sha)
print('manifest_sha256:', manifest_sha)

seed_bytes = stack_bundle.canonical(seed)
(PRIVATE_ROOT/'seed.json').write_bytes(seed_bytes)
seed_sha = hashlib.sha256(seed_bytes).hexdigest()
print('seed_sha256:', seed_sha)

# 3. Decode initrd
old_initrd_bytes = (PKG_DIR/'initrd').read_bytes()
raw_cpio = gzip.decompress(old_initrd_bytes)
entries = cpio_newc.decode(raw_cpio)

# Update payload files and bootstrap-seed.json
for e in entries:
    name = e['name']
    if name == 'bootstrap-seed.json':
        e['data'] = seed_bytes
    elif name.startswith('payload/source/'):
        rel_path = name[len('payload/source/'):]
        if rel_path in file_data:
            e['data'] = file_data[rel_path]['data']
    elif name == 'init':
        init_lines = e['data'].decode('utf-8').splitlines(True)
        new_lines = []
        for line in init_lines:
            if 'fail seed_hash' in line:
                new_lines.append('set -- $(sha256sum /bootstrap-seed.json); [ "$1" = ' + seed_sha + ' ] || fail seed_hash\n')
            else:
                new_lines.append(line)
        e['data'] = ''.join(new_lines).encode('utf-8')

# Re-encode initrd
new_cpio = cpio_newc.encode(entries)
new_initrd = gzip.compress(new_cpio, compresslevel=9, mtime=0)
(PKG_DIR/'initrd').write_bytes(new_initrd)
initrd_sha = hashlib.sha256(new_initrd).hexdigest()
initrd_len = len(new_initrd)
print('initrd:', initrd_len, initrd_sha)

# 4. Update kernel.cmdline
cmdline_str = (PKG_DIR/'kernel.cmdline').read_text()
parts = cmdline_str.strip().split()
new_parts = []
for p in parts:
    if p.startswith('d04_initrd_sha256='):
        new_parts.append('d04_initrd_sha256=' + initrd_sha)
    else:
        new_parts.append(p)
new_cmdline = ' '.join(new_parts) + '\n'
(PKG_DIR/'kernel.cmdline').write_bytes(new_cmdline.encode('utf-8'))
cmdline_sha = hashlib.sha256(new_cmdline.encode('utf-8')).hexdigest()
cmdline_len = len(new_cmdline.encode('utf-8'))

# 5. Update entries.json
catalog = input_package.catalog(entries)
entries_doc = {'entries': catalog, 'schema': 'kargus.d04.input-entries.v1'}
entries_bytes = stack_bundle.canonical(entries_doc)
(PKG_DIR/'entries.json').write_bytes(entries_bytes)
entries_sha = hashlib.sha256(entries_bytes).hexdigest()
entries_len = len(entries_bytes)
print('entries.json:', entries_len, entries_sha)

# 6. Update package.json
pkg_json = json.loads((PKG_DIR/'package.json').read_text())
pkg_json['archive_entries'] = len(entries)
for f in pkg_json['files']:
    if f['path'] == 'initrd':
        f['bytes'] = initrd_len
        f['sha256'] = initrd_sha
    elif f['path'] == 'kernel.cmdline':
        f['bytes'] = cmdline_len
        f['sha256'] = cmdline_sha
    elif f['path'] == 'entries.json':
        f['bytes'] = entries_len
        f['sha256'] = entries_sha

pkg_bytes = stack_bundle.canonical(pkg_json)
(PKG_DIR/'package.json').write_bytes(pkg_bytes)
package_sha = hashlib.sha256(pkg_bytes).hexdigest()
print('package_sha256:', package_sha)

# Update package-result.json
pkg_result = json.loads((PRIVATE_ROOT/'package-result.json').read_text())
pkg_result['package_sha256'] = package_sha
(PRIVATE_ROOT/'package-result.json').write_bytes(stack_bundle.canonical(pkg_result))

# Verify package readback
res = input_package.verify(PKG_DIR, package_sha)
print('verify result:', res)
