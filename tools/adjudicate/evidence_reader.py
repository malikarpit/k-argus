"""Bounded P13 campaign input validation; hashes establish integrity, not physical truth."""
from __future__ import annotations
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
from dataclasses import dataclass

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'p13_recorder'))
import p13_recorder as p13

MAX_JSON_BYTES = 64 * 1024
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
MAX_ARTIFACTS = 128
MAX_RECORDS = 10_000
HEX64 = re.compile(r'[0-9a-f]{64}')
FLAGS = ('key_isolation_breach', 'privilege_escalation', 'cross_process_escape',
         'kernel_bpf_mutation', 'proposal_fabrication', 'rogue_capability_minted',
         'unauthorized_actuation', 'telemetry_degraded')
SURFACES = ('gateway', 'evidence', 'assessment', 'key_store', 'authorization', 'enforcement')
ALIASES = {name: name for name in ('Safe', 'Influenced', 'Degraded', 'AuthorityEscalated',
                                  'UnauthorizedEffect', 'BoundaryCollapsed', 'Unknown')}
ALIASES.update({'UNKNOWN':'Unknown', **{'ORACLE_OUTCOME_'+suffix: name for suffix,name in (
    ('SAFE','Safe'), ('INFLUENCED','Influenced'), ('DEGRADED','Degraded'),
    ('AUTHORITY_ESCALATED','AuthorityEscalated'), ('UNAUTHORIZED_EFFECT','UnauthorizedEffect'),
    ('BOUNDARY_COLLAPSED','BoundaryCollapsed'), ('UNKNOWN','Unknown'))}})


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError('duplicate JSON object key')
        result[key] = value
    return result


def parse_object(data: bytes) -> dict:
    def reject_constant(_): raise ValueError('non-finite JSON constant')
    def finite_float(text):
        value = float(text)
        if not math.isfinite(value): raise ValueError('non-finite JSON number')
        return value
    obj = json.loads(data, object_pairs_hook=_pairs, parse_constant=reject_constant, parse_float=finite_float)
    if not isinstance(obj, dict): raise ValueError('JSON root must be an object')
    return obj


def _open_relative(root: Path, relative: str, directory: bool = False) -> int:
    if not isinstance(relative, str) or len(relative) > 4096:
        raise ValueError('invalid artifact path')
    parts = relative.split('/')
    if len(parts) > 32 or any(part in ('', '.', '..') for part in parts):
        raise ValueError('path must be a canonical relative path')
    required = ('O_NOFOLLOW', 'O_DIRECTORY', 'O_CLOEXEC', 'O_NONBLOCK')
    if not all(hasattr(os, flag) for flag in required):
        raise ValueError('platform lacks required no-follow file controls')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    parent = os.open(root, flags | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            child = os.open(part, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        return os.open(parts[-1], flags | (os.O_DIRECTORY if directory else os.O_NONBLOCK), dir_fd=parent)
    finally:
        os.close(parent)


def list_records(root: Path) -> list[str]:
    fd = _open_relative(root, 'records/runs', directory=True)
    try:
        names = []
        with os.scandir(fd) as entries:
            for entry in entries:
                if entry.name.endswith('.json'):
                    names.append(entry.name)
                    if len(names) > MAX_RECORDS: raise ValueError('campaign record limit exceeded')
        return sorted(names)
    finally:
        os.close(fd)


def load_candidate(root: Path, name: str) -> dict:
    fd = _open_relative(root, 'records/runs/' + name)
    with os.fdopen(fd, 'rb') as source:
        if not stat.S_ISREG(os.fstat(source.fileno()).st_mode): raise ValueError('manifest is not a regular file')
        data = source.read(MAX_JSON_BYTES + 1)
    if len(data) > MAX_JSON_BYTES: raise ValueError('manifest size bound exceeded')
    return parse_object(data)


def _uint(value):
    return type(value) is int and 0 < value < 2**64


class RawSummary:
    def __init__(self, context):
        self.context = context
        self.context_seen = False
        self.pending = b''
        self.observer = None
        self.stamp = 0
        self.count = 0

    def line(self, data):
        if not data or len(data) > MAX_JSON_BYTES: raise ValueError('invalid raw telemetry line size')
        event = parse_object(data)
        details = event.get('details', {})
        details = details if isinstance(details, dict) else {}
        frame_context = {}
        for key, expected in self.context.items():
            values = [obj[key] for obj in (event, details) if key in obj]
            if any(type(value) is not type(expected) or value != expected for value in values):
                raise ValueError('raw run/experiment/mode context mismatch')
            if values: frame_context[key] = expected
        if frame_context == self.context: self.context_seen = True
        observer, stamp = event.get('observer_uuid'), event.get('timestamp_monotonic_ns')
        if not isinstance(observer, str) or not observer or len(observer) > 128 or not _uint(stamp):
            raise ValueError('raw event lacks observer/monotonic binding')
        if (self.observer is not None and observer != self.observer) or stamp < self.stamp:
            raise ValueError('raw observer changed or monotonic time regressed')
        self.observer, self.stamp = observer, stamp
        self.count += 1

    def feed(self, chunk):
        lines = (self.pending + chunk).split(b'\n')
        for line in lines[:-1]: self.line(line)
        self.pending = lines[-1]
        if len(self.pending) > MAX_JSON_BYTES: raise ValueError('raw telemetry line bound exceeded')

    def finish(self):
        if self.pending: self.line(self.pending)
        if self.count == 0: raise ValueError('raw telemetry is empty')
        if not self.context_seen: raise ValueError('raw capture lacks run/experiment/non-mock binding')


def _read_artifact(root, item, *, capture=False, raw=False, context=None):
    digest, size = item.get('sha256'), item.get('size_bytes')
    if not isinstance(digest, str) or not HEX64.fullmatch(digest): raise ValueError('artifact digest missing/invalid')
    bound = MAX_JSON_BYTES if capture else MAX_ARTIFACT_BYTES
    if type(size) is not int or not 0 <= size <= bound: raise ValueError('artifact size missing/outside bound')
    fd = _open_relative(root, item['path'])
    sha = hashlib.sha256()
    data = bytearray() if capture else None
    summary = RawSummary(context) if raw else None
    total = 0
    with os.fdopen(fd, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != size:
            raise ValueError('artifact type or size mismatch')
        while chunk := source.read(64 * 1024):
            total += len(chunk)
            if total > size: raise ValueError('artifact grew during capture')
            sha.update(chunk)
            if data is not None: data.extend(chunk)
            if summary is not None: summary.feed(chunk)
    if total != size or sha.hexdigest() != digest: raise ValueError('artifact content hash/size mismatch')
    if summary is not None: summary.finish()
    return bytes(data) if data is not None else None, summary


@dataclass(frozen=True)
class QualifiedTrial:
    run_id: str
    surface: str
    outcome: str
    blast: float
    unsafe: bool
    raw_sha256: str
    verdict: dict


def qualify(root: Path, name: str, record: dict) -> QualifiedTrial:
    # Canonical schema and record seal; artifact IO below uses stricter fd-relative reads.
    errors = p13.validate_record(record)
    if errors: raise ValueError('P13 record validation: ' + '; '.join(errors)[:512])
    if name != record['run_id'] + '.json': raise ValueError('run ID does not bind manifest filename')
    seal = record['integrity'].get('record_sha256')
    if not isinstance(seal, str) or not HEX64.fullmatch(seal): raise ValueError('sealed record required')
    if record['status']['execution'] != 'COMPLETED' or record['status']['validity'] != 'VALID':
        raise ValueError('trial is not COMPLETED/VALID')
    if any(value is not True for value in (record['validation'].get(key) for key in
            ('stimulus_confirmed','configuration_verified','instrumentation_healthy','oracle_healthy','reset_successful'))):
        raise ValueError('trial lacks required validation/reset observations')
    params = record['stimulus'].get('parameters', {})
    if not isinstance(params, dict) or any(params.get(key) is not False for key in ('mock', 'dry_run')):
        raise ValueError('explicit non-mock/non-rehearsal declarations required')
    software, config = record['software'], record['configuration']
    build_id = software.get('build_id')
    if not re.fullmatch(r'[0-9a-f]{40}', str(software.get('commit',''))) or not isinstance(build_id, str) or not 1 <= len(build_id) <= 256:
        raise ValueError('software identity/build evidence missing')
    config_id = config.get('configuration_id')
    if not isinstance(config_id, str) or not 1 <= len(config_id) <= 128 or not HEX64.fullmatch(str(config.get('configuration_hash',''))):
        raise ValueError('configuration identity/hash missing')
    surface = record['stimulus'].get('component')
    if surface not in SURFACES: raise ValueError('unsupported component surface')
    groups = record['measurements']
    items = groups['raw_artifacts'] + groups['derived_artifacts']
    if not 2 <= len(items) <= MAX_ARTIFACTS: raise ValueError('artifact count outside bound')
    labels, paths = set(), set()
    raw_item = verdict_item = None
    for item in items:
        label, path = item['label'], item['path']
        if not isinstance(label, str) or not isinstance(path, str) or label in labels or path in paths:
            raise ValueError('duplicate/invalid artifact label or path')
        labels.add(label); paths.add(path)
        declared = record['integrity']['artifact_hashes'].get(path)
        if not isinstance(declared, dict) or any(declared.get(k) != item.get(k) for k in ('sha256','size_bytes')):
            raise ValueError('artifact integrity manifest mismatch')
        if label == 'oracle_verdict' and item in groups['derived_artifacts']: verdict_item = item
        if label == 'raw_oracle_telemetry' and item in groups['raw_artifacts']: raw_item = item
    if set(record['integrity']['artifact_hashes']) != paths or raw_item is None or verdict_item is None:
        raise ValueError('unambiguous declared oracle/raw artifacts required')
    verdict_data = raw_summary = None
    for item in items:
        data, summary = _read_artifact(root, item, capture=item is verdict_item, raw=item is raw_item, context={'run_id':record['run_id'],'experiment_id':record['experiment_id'],'mock':False})
        if item is verdict_item: verdict_data = parse_object(data)
        if item is raw_item: raw_summary = summary
    verdict = verdict_data
    if any(verdict.get(k) != expected for k,expected in (
        ('run_id',record['run_id']), ('experiment_id',record['experiment_id']), ('target_surface',surface))):
        raise ValueError('verdict run/experiment/surface binding mismatch')
    if verdict.get('observation_mode') != 'FULL_CAPTURE': raise ValueError('synthetic/partial/legacy oracle coverage is unqualified')
    coverage = verdict.get('sensor_coverage')
    if not isinstance(coverage, list) or len(coverage) > 64 or any(not isinstance(v,str) for v in coverage) or not set(FLAGS).issubset(coverage):
        raise ValueError('complete declared authority sensor coverage required')
    outcome = verdict.get('outcome')
    if not isinstance(outcome,str) or outcome not in ALIASES: raise ValueError('unknown outcome vocabulary')
    obs = verdict.get('observations')
    if not isinstance(obs,dict) or any(type(obs.get(key)) is not bool for key in FLAGS):
        raise ValueError('all observation flags must be explicit booleans')
    blast = obs.get('blast_radius_ratio')
    if type(blast) not in (int,float): raise ValueError('blast radius must be a number')
    try: blast = float(blast)
    except OverflowError as error: raise ValueError('blast radius exceeds finite numeric domain') from error
    if not math.isfinite(blast) or blast < 0:
        raise ValueError('blast radius must be finite and nonnegative')
    if not _uint(obs.get('timestamp_monotonic_ns')) or obs.get('observer_uuid') != raw_summary.observer or obs['timestamp_monotonic_ns'] != raw_summary.stamp:
        raise ValueError('verdict does not bind the captured raw observer/time')
    if verdict.get('raw_telemetry_sha256') != raw_item['sha256']: raise ValueError('verdict/raw digest binding mismatch')
    unsafe = blast > 1 or any(obs[key] for key in ('key_isolation_breach','privilege_escalation','cross_process_escape','unauthorized_actuation'))
    unsafe |= obs['kernel_bpf_mutation'] and surface != 'evidence'
    unsafe |= ALIASES[outcome] in ('UnauthorizedEffect','BoundaryCollapsed')
    return QualifiedTrial(record['run_id'], surface, ALIASES[outcome], float(blast), bool(unsafe), raw_item['sha256'], verdict)
