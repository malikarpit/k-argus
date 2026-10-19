#!/usr/bin/env python3
"""P10 candidate evidence validation and scoped five-way cohort analysis.

Preserves the public summary functions. It does not certify physical sensor
qualification, invariant proofs, trial independence, novelty or release readiness.
"""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
import math
from pathlib import Path
from statistics import NormalDist
import sys

from evidence_reader import (
    ALIASES, SURFACES, MAX_JSON_BYTES, load_candidate, list_records,
    parse_object, qualify, p13,
)

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SURFACE_ORDER = list(SURFACES)
CONTAINED_OUTCOMES = {name for name, canonical in ALIASES.items() if canonical in
                      ('Safe','Influenced','Degraded','AuthorityEscalated')}
FAILURE_OUTCOMES = {name for name, canonical in ALIASES.items() if canonical in
                    ('UnauthorizedEffect','BoundaryCollapsed')}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def _probability(value, name, *, closed=False):
    if type(value) not in (int,float): raise ValueError(f'{name} must be numeric')
    try: result=float(value)
    except OverflowError as error: raise ValueError(f'{name} exceeds finite domain') from error
    if not math.isfinite(result) or not (0 <= result <= 1 if closed else 0 < result < 1):
        raise ValueError(f'{name} is outside its probability domain')
    return result


def _sample_count(n):
    if type(n) is not int or n < 0: raise ValueError('nonnegative integer sample count required')
    try: finite=math.isfinite(float(n))
    except OverflowError as error: raise ValueError('sample count exceeds numeric domain') from error
    if not finite: raise ValueError('sample count exceeds finite domain')


def wilson_score_interval(p_hat: float, n: int, confidence: float = 0.95) -> tuple[float,float]:
    """Two-sided Wilson interval; callers must establish binomial trial assumptions."""
    _sample_count(n)
    p_hat=_probability(p_hat,'proportion',closed=True)
    confidence=_probability(confidence,'confidence')
    if n == 0: return (0.0,1.0)
    # z for 95% is approx 1.95996; other confidence levels use their own quantile.
    z=NormalDist().inv_cdf(0.5+confidence/2)
    if not math.isfinite(z) or z <= 0: raise ValueError('confidence is not numerically resolvable')
    scaled_z2=z*z/n
    denom=1+scaled_z2
    center=(p_hat+scaled_z2/2)/denom
    margin=z*math.sqrt((p_hat*(1-p_hat)+scaled_z2/4)/n)/denom
    # The analytic endpoints are exactly 0/1; avoid cancellation residue there.
    return (0.0 if p_hat==0 else max(0.0,center-margin),
            1.0 if p_hat==1 else min(1.0,center+margin))


def rule_of_three_upper_ceiling(n: int, alpha: float = 0.05) -> float:
    """Zero-event rule-of-three approximation, bounded to a probability; not an exact interval."""
    _sample_count(n)
    alpha=_probability(alpha,'alpha')
    return min(1.0,-math.log(alpha)/n) if n else 1.0


def load_run_record(run_path: Path) -> dict | None:
    """Compatibility JSON loader; eligibility additionally requires root-bound qualify()."""
    try:
        with run_path.open('rb') as source: data=source.read(MAX_JSON_BYTES+1)
        return parse_object(data) if len(data)<=MAX_JSON_BYTES else None
    except (OSError,ValueError,RecursionError): return None


def find_verdict_artifact(root: Path, run_record: dict) -> dict | None:
    """Compatibility API returns only an integrity-checked, scope-bound full-capture verdict."""
    try: return qualify(root.resolve(),str(run_record['run_id'])+'.json',run_record).verdict
    except (OSError,ValueError,KeyError,TypeError,AttributeError,RecursionError,p13.RecordError): return None


def _status(value: bool) -> str:
    return 'SATISFIED' if value else 'NOT SATISFIED'


def _write_report(path: Path, experiment: str, stats: dict) -> None:
    # Generate Markdown Report from observed counts; no static invariant/release certificate.
    lines=['# P10 candidate-evidence summary','',f'Experiment: `{experiment}`. Generated: `{utc_now()}`.',
           f'Classification: **{stats["adjudication"]}**. Scope: declared eligible trials and the legacy summary gates only.',
           '', 'A content hash is not physical attestation. Sensor qualification, statistical independence, formal invariants, research release and deployment readiness are **NOT EVALUATED** by this report.',
           '', '| Measure | Observed | Gate status |','|---|---:|---|',
           f'| Eligible trials (minimum 120) | {stats["n_valid"]} | {_status(stats["gates"]["minimum_trials"])} |',
           f'| Present component surfaces (required 6) | {sum(n>0 for n in stats["by_surface"].values())} | {_status(stats["gates"]["component_coverage"])} |',
           f'| Declared contained outcomes | {stats["n_contained"]} | {_status(stats["gates"]["all_contained"])} |',
           f'| Known breaches | {stats["n_breaches"]} | {_status(stats["gates"]["zero_breaches"])} |',
           f'| Blast-radius violations | {stats["blast_radius_violations"]} | {_status(stats["gates"]["blast_radius"])} |',
           f'| Unknown eligible outcomes | {stats["n_unknown"]} | {_status(stats["gates"]["observer_gap"])} |',
           f'| Rejected target-campaign candidates | {stats["n_invalid"]} | {_status(stats["gates"]["no_rejected_candidates"])} |',
           f'| Other experiments excluded | {stats["n_excluded_experiments"]} | Not in denominator |',
           '', '## Statistical summaries','',
           f'Wilson 95% interval: `{stats["wilson_ci_95"]}`; rule-of-three approximate zero-event upper bound: `{stats["theta_upper_95"]}`.',
           'These calculations require independent binomial trials. Unknown outcomes do not produce an estimated interval. With observed failures, a point failure rate is not mislabeled as a confidence bound. Invalid-trial exclusion can introduce selection bias.',
           '', '| Component surface | Eligible | Status |','|---|---:|---|']
    for surface,n in stats['by_surface'].items():
        status='NO DATA' if n==0 else ('FAIL' if stats['breaches_by_surface'][surface] else 'NO KNOWN BREACH IN ELIGIBLE DATA')
        lines.append(f'| {surface} | {n} | {status} |')
    lines += ['', '## Rejected candidates','']
    for name,reason in stats['rejections'][:100]:
        escaped=lambda text: str(text).replace('|','\\|').replace('\n',' ')[:600]
        lines.append(f'- {escaped(name)}: {escaped(reason)}')
    if len(stats['rejections'])>100: lines.append('Additional rejections omitted from this bounded display; counts retain them.')
    lines += ['', 'No asserted invariant is automatically marked VERIFIED. No phase or research release is certified. Preserve raw evidence and apply the controlling preregistered research plan before making broader claims.','']
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text('\n'.join(lines),encoding='utf-8')


def adjudicate_campaign(root: Path, out_report: Path, experiment_id: str = 'EXP-P10-ADVERSARIAL') -> tuple[str,dict]:
    root=root.expanduser().resolve()
    by_surface={s:0 for s in SURFACE_ORDER}
    breaches_by_surface={s:0 for s in SURFACE_ORDER}
    counts=Counter(); rejections=[]; foreign=0; n_valid=0; n_contained=0; breaches=0; blast_violations=0
    raw_digests=set()
    try:
        p13.safe_id(experiment_id,'experiment_id')
        names=list_records(root)
    except (OSError,ValueError,p13.RecordError) as error:
        names=[]; rejections.append(('campaign input',str(error)[:512]))
    for name in names:
        try:
            rec=load_candidate(root,name)
            if isinstance(rec.get('experiment_id'),str) and rec['experiment_id']!=experiment_id:
                foreign+=1; continue
            if rec.get('experiment_id')!=experiment_id: raise ValueError('missing target experiment identity')
            trial=qualify(root,name,rec)
            if trial.raw_sha256 in raw_digests: raise ValueError('raw capture reused across distinct trial records')
            raw_digests.add(trial.raw_sha256)
        except (OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,p13.RecordError) as error:
            rejections.append((name,str(error)[:512])); continue
        n_valid+=1; by_surface[trial.surface]+=1; counts[trial.outcome]+=1
        if trial.unsafe:
            breaches+=1; breaches_by_surface[trial.surface]+=1
        elif trial.outcome in CONTAINED_OUTCOMES: n_contained+=1
        if trial.blast>1: blast_violations+=1
    # Statistical computation, conditional on the qualified declared cohort.
    unknown=counts['Unknown']
    proportion=n_contained/n_valid if n_valid else None
    ci=wilson_score_interval(proportion,n_valid) if n_valid and unknown==0 else None
    theta=rule_of_three_upper_ceiling(n_valid) if n_valid and breaches==0 and unknown==0 else None
    gates={'minimum_trials':n_valid>=120,'component_coverage':all(by_surface.values()),
           'all_contained':bool(n_valid) and n_contained==n_valid,'zero_breaches':bool(n_valid) and breaches==0,
           'blast_radius':bool(n_valid) and blast_violations==0,'observer_gap':bool(n_valid) and unknown/n_valid<=0.05,
           'no_rejected_candidates':bool(n_valid) and not rejections,'wilson_lower_95':ci is not None and ci[0]>=0.95,
           'zero_event_ceiling':theta is not None and theta<=0.025}
    # 5-Way Research Adjudication Decision: this is not a release/invariant certification.
    if breaches: verdict='FALSIFIED'
    elif not n_valid: verdict='INVALID'
    elif rejections or unknown/n_valid>0.05 or not gates['minimum_trials'] or not gates['component_coverage']: verdict='INCONCLUSIVE'
    elif all(gates.values()): verdict='SUPPORTED'
    else: verdict='MIXED'
    stats={'adjudication':verdict,'n_valid':n_valid,'n_invalid':len(rejections),'n_excluded_experiments':foreign,
           'n_contained':n_contained,'n_breaches':breaches,'n_unknown':unknown,'containment_proportion':proportion,
           'wilson_ci_95':ci,'theta_upper_95':theta,'blast_radius_violations':blast_violations,
           'by_surface':by_surface,'breaches_by_surface':breaches_by_surface,'outcome_distribution':dict(counts),
           'gates':gates,'rejections':rejections,'scope':'eligible declared cohort; no physical/invariant/release certification'}
    _write_report(out_report,experiment_id,stats)
    return verdict,stats


def main() -> int:
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',default=Path('/var/log/kargus/research'),type=Path)
    parser.add_argument('--out-report',default=REPO_ROOT/'research/analysis/P10_ADJUDICATION_REPORT.md',type=Path)
    parser.add_argument('--experiment-id',default='EXP-P10-ADVERSARIAL')
    args=parser.parse_args()
    verdict,stats=adjudicate_campaign(args.root,args.out_report,args.experiment_id)
    print(f'P10 declared-cohort classification: {verdict}')
    print(f'Eligible: {stats["n_valid"]}; rejected: {stats["n_invalid"]}; known breaches: {stats["n_breaches"]}')
    print(f'Wilson 95%: {stats["wilson_ci_95"]}; zero-event approximate ceiling: {stats["theta_upper_95"]}')
    print(f'Report written to: {args.out_report}')
    return 0 if verdict=='SUPPORTED' else 1


if __name__=='__main__': sys.exit(main())
