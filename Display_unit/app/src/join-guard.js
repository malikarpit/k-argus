import { parseUnsigned64, unsignedCounter } from './telemetry-contract.js';

const SHA256_HEX = /^[0-9a-f]{64}$/;

export function hasSyntheticProposalPrefix(value) {
  return typeof value === 'string' && value.trim().toLowerCase().startsWith('prop-');
}

function normalizeUnsignedField(raw) {
  if (raw === null || raw === undefined) return null;
  const parsed = parseUnsigned64(raw, { allowSafeNumber: true });
  return parsed === null ? 'INVALID' : parsed.toString();
}

function normalizeAnchor(record) {
  const raw = record?.processAnchor ?? record?.process_anchor;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const hostBootUuid = raw.hostBootUuid ?? raw.host_boot_uuid ?? null;
  const cgroupUuid = raw.cgroupUuid ?? raw.cgroup_uuid ?? null;
  const pidfdBirthNsecRaw = raw.pidfdBirthNsec ?? raw.pidfd_birth_nsec ?? null;
  const hostPidRaw = raw.hostPid ?? raw.host_pid ?? null;
  const mntNsIdRaw = raw.mntNsId ?? raw.mnt_ns_id ?? null;
  return {
    hostBootUuid: typeof hostBootUuid === 'string' && hostBootUuid.trim() ? hostBootUuid.trim() : null,
    cgroupUuid: typeof cgroupUuid === 'string' && cgroupUuid.trim() ? cgroupUuid.trim() : null,
    pidfdBirthNsec: normalizeUnsignedField(pidfdBirthNsecRaw),
    hostPid: normalizeUnsignedField(hostPidRaw),
    mntNsId: normalizeUnsignedField(mntNsIdRaw),
  };
}

function validFiveTuple(anchor) {
  if (!anchor) return false;
  if (!anchor.hostBootUuid || !anchor.cgroupUuid) return false;
  if (!unsignedCounter(anchor.pidfdBirthNsec)) return false;
  if (!unsignedCounter(anchor.hostPid) || BigInt(anchor.hostPid) === 0n) return false;
  if (!unsignedCounter(anchor.mntNsId) || BigInt(anchor.mntNsId) === 0n) return false;
  return true;
}

export function evaluateRecordJoin(base, candidate, { requireFiveTuple = false } = {}) {
  const fail = (code, reason) => ({
    joined: false,
    status: 'provisional_unjoined',
    label: 'Provisional / unjoined',
    code,
    reason,
  });

  const baseProposalId = base?.proposalId ?? base?.proposal_id;
  const candProposalId = candidate?.proposalId ?? candidate?.proposal_id;
  if (hasSyntheticProposalPrefix(candProposalId) || hasSyntheticProposalPrefix(baseProposalId)) {
    return fail('synthetic-proposal-prefix', 'Synthetic prop- identifier derived from capability_id; no verified proposal_id binding');
  }

  if (!candidate || typeof candidate !== 'object') {
    return fail('missing-candidate', 'Candidate join record unavailable');
  }

  const baseRun = base?.runId ?? base?.run;
  const candRun = candidate.runId ?? candidate.run;
  if (typeof baseRun !== 'string' || !baseRun || typeof candRun !== 'string' || candRun !== baseRun) {
    return fail('run-mismatch', 'Run ID missing or mismatched across joined records');
  }

  const baseTarget = base?.targetReference ?? base?.target_anchor_sha256;
  const candTarget = candidate.targetReference ?? candidate.target_anchor_sha256;
  if (typeof baseTarget !== 'string' || !SHA256_HEX.test(baseTarget) ||
      typeof candTarget !== 'string' || !SHA256_HEX.test(candTarget) || candTarget !== baseTarget) {
    return fail('target-anchor-mismatch', 'Target anchor SHA-256 missing, malformed, or mismatched');
  }

  const baseAnchor = normalizeAnchor(base);
  const candAnchor = normalizeAnchor(candidate);
  if (requireFiveTuple || baseAnchor || candAnchor) {
    if (!validFiveTuple(baseAnchor) || !validFiveTuple(candAnchor)) {
      return fail('incomplete-five-tuple', '5-tuple process anchor (hostBootUuid, cgroupUuid, pidfdBirthNsec, hostPid, mntNsId) incomplete or invalid');
    }
    const keys = ['hostBootUuid', 'cgroupUuid', 'pidfdBirthNsec', 'hostPid', 'mntNsId'];
    if (keys.some(key => baseAnchor[key] !== candAnchor[key])) {
      return fail('five-tuple-mismatch', '5-tuple process anchor mismatch across joined records');
    }
  }

  return {
    joined: true,
    status: 'joined',
    label: 'Exact join verified',
    code: null,
    reason: null,
  };
}
