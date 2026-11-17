#!/usr/bin/env python3
"""Linux integration: synthetic signed observations preserve risk but cannot
certify consequences without a declared model. No kernel origin/effect claim.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import threading

from test_local_v1_daemon import LocalV1DaemonRegression, _recv_exact


def fields(data):
    offset = 0
    result = {}
    def varint():
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            if offset >= len(data):
                raise AssertionError('truncated proposal varint')
            byte = data[offset]; offset += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise AssertionError('oversized proposal varint')
    while offset < len(data):
        tag = varint(); number, wire = tag >> 3, tag & 7
        if not number:
            raise AssertionError('zero proposal field')
        if wire == 0:
            value = varint()
        elif wire in (1, 2, 5):
            size = varint() if wire == 2 else (8 if wire == 1 else 4)
            if size > len(data) - offset:
                raise AssertionError('truncated proposal field')
            value = data[offset:offset + size]; offset += size
        else:
            raise AssertionError('unsupported proposal wire type')
        result.setdefault(number, []).append(value)
    return result


def run(binary, evidence):
    if not sys.platform.startswith('linux'):
        raise RuntimeError('D12 daemon integration requires Linux')
    harness = LocalV1DaemonRegression(binary, evidence)
    authority = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    address = harness.temp / 'authority.sock'
    authority.bind(str(address)); authority.listen(8); authority.settimeout(0.2)
    address.chmod(0o600)
    if os.geteuid() == 0:
        os.chown(address, harness.daemon_uid, harness.daemon_gid)
    harness._clean_environment['KARGUS_PROPOSAL_SOCKET'] = str(address)
    stop = threading.Event(); proposals = []; failures = []
    def receive():
        while not stop.is_set():
            try:
                client, _ = authority.accept()
            except socket.timeout:
                continue
            try:
                with client:
                    client.settimeout(3)
                    header = _recv_exact(client, 4)
                    if header is None:
                        raise AssertionError('missing proposal length')
                    size = struct.unpack('>I', header)[0]
                    if size == 0 or size > 65536 or len(proposals) >= 16:
                        raise AssertionError('proposal bound exceeded')
                    body = _recv_exact(client, size)
                    if body is None:
                        raise AssertionError('truncated proposal')
                    proposals.append(body)
                    client.sendall(b'\0\0\0\0') # Refusal, never a capability.
            except Exception as error:
                failures.append(repr(error)); stop.set()
    server = threading.Thread(target=receive, daemon=True); server.start()
    try:
        harness._start(harness.uid, extra_args=('--incident-projection-trace',))
        execution = harness._event('d12-synthetic-exec', binary_path='/tmp/sh')
        harness._accept(execution.event_id, event=execution)
        for kind in ('file', 'connect'):
            event = harness._event('d12-synthetic-' + kind)
            anchor = type(event.exec.anchor)(); anchor.CopyFrom(event.exec.anchor)
            event.ClearField('exec')
            event.syscall_type = 3 if kind == 'file' else 2
            payload = getattr(event, kind); payload.anchor.CopyFrom(anchor)
            if kind == 'file':
                payload.file_path = '/etc/shadow'; payload.inode = 17; payload.device_id = 1
            else:
                payload.family = 2; payload.remote_ip = '192.0.2.1'; payload.remote_port = 4444; payload.protocol = 6
            harness._accept(event.event_id, event=event)
        log = harness._stop()
        if failures or len(proposals) < 3:
            raise AssertionError(f'authority capture incomplete: {failures}, proposals={len(proposals)}')
        for index, body in enumerate(proposals):
            (harness.temp / f'proposal-{index}.bin').write_bytes(body)
            decoded = fields(body)
            if (decoded.get(3) != [6] or decoded.get(13) != [1] or
                    any(number in decoded for number in (4, 5, 7)) or
                    not decoded[9][0].endswith(b';consequence=UNKNOWN')):
                raise AssertionError('UNKNOWN proposal acquired an action, quantitative claim or consequence certificate')
        claims = re.findall(r'^\[D12_RISK\] rule=(\S+) assertion=(\S+) confidence=([0-9.]+)$', log, re.M)
        required = {'RULE-B0-02-TEMP-DIR-EXEC', 'RULE-B0-05-REVERSE-SHELL-SOCKET',
                    'RULE-B0-06-SENSITIVE-CREDENTIAL-ACCESS'}
        witnessed = {rule for rule, assertion, confidence in claims
                     if assertion == 'MALICIOUS' and float(confidence) >= 0.9}
        if not required.issubset(witnessed):
            raise AssertionError('UNKNOWN consequences erased retained threat claims')
        snapshot = Path(str(harness.socket_path) + '.d12-graph.snapshot')
        if (not snapshot.is_file() or snapshot.is_symlink() or snapshot.stat().st_size > 16 * 1024 * 1024
                or Path(str(snapshot) + '.part').exists()):
            raise AssertionError('shutdown graph snapshot is unavailable or incomplete')
        result = {'status': 'PASS_SYNTHETIC_D12_DAEMON_BOUNDARY', 'proposals': len(proposals),
                  'risk_rules': sorted(witnessed), 'graph_snapshot_sha256': hashlib.sha256(snapshot.read_bytes()).hexdigest(),
                  'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
                  'scope': 'Linux daemon/IPC/serialization/risk/snapshot; synthetic evidence, no kernel observation or action',
                  'evidence': str(harness.temp)}
        (harness.temp / 'd12-result.json').write_text(json.dumps(result, indent=2) + '\n')
        return result
    finally:
        harness._stop()
        stop.set(); server.join(timeout=4); authority.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--evidence-dir', type=Path)
    args = parser.parse_args()
    print(json.dumps(run(args.binary, args.evidence_dir), indent=2))
