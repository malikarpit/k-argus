#!/usr/bin/env python3
"""D26/M2 bounded, local native-evidence packet. Never exports raw captures."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT))
from testbed.phase2.guest.d26_sanitized_packet import Sanitizer

STATE='.agents/plans/phase-2-demo-state.json'
BASE='docs/project-state/demo-phase-2-2026-11-02/execution/'
PASSES=('D09','D10','D11','D12','D25')
D09=BASE+'D09-M2/coordinator-closeout-1/acceptance-receipt.json'
D10=BASE+'D10-M2/receipt-verification-1/report.json'
D11=BASE+'D11-M2/native4-recovery-verification-1/report.json'
D12=BASE+'D12-M2/native-projection-verification-3/report.json'
RUN=BASE+'D12-M2/native-projection-2/result.json'
RUN10=BASE+'D10-M2/native-receipt-1/result.json'
RUN11=BASE+'D11-M2/native-fault-4/result.json'
BUILD=BASE+'D12-M2/native-build-1/artifacts.json'
MAX=1024*1024
HEX=re.compile(r'^[0-9a-f]{64}$')

class PacketError(ValueError): pass

def require(ok,message):
    if not ok: raise PacketError(message)

def encode(value):
    raw=(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True)+'\n').encode()
    require(len(raw)<=MAX,'metadata exceeds 1 MiB')
    require(not Sanitizer.scan_for_secrets(raw.decode()),'secret canary or credential detected')
    return raw

def read_ref(root,path,expected=None,limit=128*1024*1024):
    require(isinstance(path,str) and path and not Path(path).is_absolute() and '..' not in Path(path).parts,'unsafe reference')
    p=(root/path).resolve(strict=True)
    require(p.is_relative_to(root.resolve()) and p.is_file(),'reference outside root or not a file')
    require(p.stat().st_size<=limit,'reference exceeds bound')
    raw=p.read_bytes();digest=hashlib.sha256(raw).hexdigest()
    if expected is not None: require(bool(HEX.fullmatch(expected)) and digest==expected,'stale evidence hash: '+path)
    return raw,digest

def obj(root,path,expected=None,limit=128*1024*1024):
    raw,_=read_ref(root,path,expected,limit)
    value=json.loads(raw);require(isinstance(value,dict),'expected JSON object: '+path);return value

def build_packet(root=ROOT):
    root=Path(root).resolve();state=obj(root,STATE,limit=16*1024*1024)
    refs=[];evidence={}
    for card in PASSES:
        p=state['cards'][card]['passes']['M2']
        require(p['id']==card+'/M2' and p['status']=='PASS','unpassed prerequisite: '+card+'/M2')
        rows=p.get('evidence');require(isinstance(rows,list) and rows,'missing pass evidence: '+card)
        kinds=set()
        for row in rows:
            require(isinstance(row,dict) and set(('kind','path','sha256'))<=row.keys(),'unbound evidence')
            kind,path,digest=row['kind'],row['path'],row['sha256']
            require(isinstance(kind,str) and kind,'missing evidence kind')
            read_ref(root,path,digest);refs.append({'pass':card+'/M2','kind':kind,'path':path,'sha256':digest});kinds.add(kind)
        require(any('coordinator' in k for k in kinds),'missing coordinator evidence: '+card)
        evidence[card]=rows
    require(len(refs)<=128,'evidence reference count exceeds bound')
    paths={r['path']:r['sha256'] for r in refs}
    for path in (D09,D10,D11,D12,RUN,BUILD,RUN10,RUN11):require(path in paths,'required native evidence not bound: '+path)
    require(any(r['kind']=='native_projection_oracle' and r['path']==D12 for r in refs),'missing accepted D12 native projection oracle')
    d25rows=[r for r in refs if r['pass']=='D25/M2' and r['kind']=='coordinator_scoped_acceptance']
    require(len(d25rows)==1,'missing D25 scoped coordinator acceptance')
    d25=obj(root,d25rows[0]['path'],d25rows[0]['sha256'])
    require(d25.get('task')=='D25/M2' and str(d25.get('status','')).startswith('PASS') and bool(d25.get('proof_scope')) and bool(d25.get('evidence')),'invalid D25 acceptance')
    d25oracle=[r for r in refs if r['pass']=='D25/M2' and r['kind']=='native_procedure_verification']
    require(len(d25oracle)==1,'missing D25 native procedure verification')
    registry=obj(root,d25oracle[0]['path'],d25oracle[0]['sha256'])
    require(registry.get('status')=='PASS_RECORDED_NATIVE_PROCEDURES' and registry.get('qualification')=='NONE; scoped procedure evidence only','invalid D25 procedure report')
    procedures=registry.get('procedures')
    require(isinstance(procedures,dict) and set(procedures)=={'D10-M2','D11-M2','D12-M2'},'incomplete D25 native procedures')
    for gate,row in procedures.items():
        require(isinstance(row,dict) and str(row.get('status','')).startswith('PASS') and row.get('exit_code')==0 and bool(row.get('meaningful_bindings')) and bool(row.get('artifact_paths')) and bool(row.get('command')),'no-op D25 native procedure: '+gate)
        require(all(isinstance(row.get(k),str) and HEX.fullmatch(row[k]) for k in ('input_sha256','oracle_sha256','report_sha256')) and bool(row.get('report_path')),'unbound D25 native procedure: '+gate)
    d09=obj(root,D09,paths[D09]);d10=obj(root,D10,paths[D10]);d11=obj(root,D11,paths[D11]);d12=obj(root,D12,paths[D12]);run=obj(root,RUN,paths[RUN]);build=obj(root,BUILD)
    require(d09.get('outcome')=='PASS' and d10.get('status')=='PASS','unaccepted D09/D10 report')
    require(d11.get('status')=='PASS_SCOPED_DURABLE_LOST_ACK_DELIVERY' and d11.get('raw_retry_ack')=='NOT_CAPTURED' and d11.get('raw_retry_ack_reconstructed') is False and d11.get('single_exact_assessor_archive_request_during_and_after') is True,'invalid D11 native oracle')
    require(d12.get('status')=='PASS_SCOPED_REMOTE_EXEC_PROJECTION' and d12.get('whole_d12_qualified') is False and d12.get('authority')=='NONE_FROM_REMOTE_PROJECTION','invalid D12 native oracle')
    require(d10.get('input_result_sha256')==paths[RUN10], 'D10 oracle packet binding mismatch')
    require(d11.get('input_sha256',{}).get(str(root/RUN11))==paths[RUN11], 'D11 oracle packet binding mismatch')
    require(d12.get('input_sha256',{}).get(str(root/RUN))==paths[RUN], 'D12 oracle packet binding mismatch')
    require(run.get('run')==d12.get('run') and run.get('both_stopped') is True and run.get('configs_restored')=={'a':True,'b':True} and run.get('cleanup_errors')==[],'native terminal packet invalid')
    build_raw,build_hash=read_ref(root,BUILD); del build_raw
    expected_build=run.get('input_pins',{}).get(str(root/BUILD));require(expected_build==build_hash,'native build pin mismatch')
    require(build.get('source_manifest_sha256')==run['steps']['native_test_source_readback']['manifest_sha256'],'source manifest mismatch')
    directions={}
    for direction,sender,receiver in (('a_to_b','a','b'),('b_to_a','b','a')):
        item=d12['checks'][direction];graph=item['graph'];node=graph['node'];join=item['join']
        kmr=join['raw_kmr2_hex'];acks=join['peer_acks'];expected=join['expected_kmr2_hex']
        require(join['status']=='ORIGINAL_EVENT_EXACT_RECEIPTS_ASSESSOR_CUSTODY_JOINED' and join['raw_kmr2_captured'] is True and kmr and acks,'missing actual receipt proof')
        require(all(v==expected or v==expected[:8]+'02'+expected[10:] for v in kmr),'actual KMR2 differs')
        require(all(a['status']==1 and a['raw_hex'] for a in acks),'actual normal ACK missing')
        require(graph['event_id']==join['event_id'] and join['archive_request_sha256']==join['mesh_request_sha256'],'event or request mismatch')
        rboot=run['steps'][receiver+'_prepare']['boot_id'];sboot=run['steps'][sender+'_prepare']['boot_id']
        require(node['boot']==sboot and sboot!=rboot and bytes.fromhex(expected)[8:24].hex()==rboot.replace('-','') and bytes.fromhex(expected)[24:56].hex()==join['receiver_work_id'],'receipt boot/work mismatch')
        directions[direction]={'event_id':graph['event_id'],'anchor':{k:node[k] for k in ('boot','cgroup','birth','pid','mnt')},'observed_time_ns':graph['graph_revision_time_ns'],'executable':node['path'],'work_id':join['receiver_work_id'],'request_sha256':join['mesh_request_sha256'],'request_blake3':expected[-64:],'receiver_boot':rboot,'actual_kmr2_hex':kmr,'normal_peer_acks':acks,'original_dsse_sha256':join['original_dsse_sha256'],'public_config_sha256':join['frozen_public_config_sha256'],'sender_policy_binding':join['expected_sender_policy_binding_hex'],'enrollment_binding':join['expected_enrollment_binding_hex']}
    require(directions['a_to_b']['event_id']!=directions['b_to_a']['event_id'],'duplicate markers')
    transition={'during_drop':['PENDING'],'after_heal':['PENDING','DOWNSTREAM_OWNED']}
    require(d11.get('sender_states')=={'sender_attempt_id':transition,'sender_parent_id':transition} and d11.get('receiver_states_during_and_after')==['PENDING','DOWNSTREAM_OWNED'] and d11.get('actual_kmr2_during_drop') and d11.get('actual_kmr2_after_heal'),'missing D11 obligation proof')
    require(set(d11.get('unchanged_original_leases',{}))=={'a','b'} and all(v.get('first_deadline_boottime_ns',0)>0 and v.get('original_expiry_utc_ns',0)>0 for v in d11['unchanged_original_leases'].values()),'invalid original leases')
    require(d11['exact_bindings']['archive_request_sha256']==d11['exact_bindings']['mesh_request_sha256'] and d11['dropped_return_bytes']>0,'invalid fault binding')
    artifacts={name:meta['sha256'] for name,meta in build['files'].items()}
    for node in ('a','b'):require(run['steps'][node+'_prepare']['artifacts']==artifacts,'artifact identity mismatch')
    packet={'schema':'kargus.d26.native-distributed.v1','evidence_type':'RECORDED_NATIVE','readiness':'NOT_ASSESSED','m2_qualification':'SCOPED_EVIDENCE_ONLY','research':'PENDING','remote_evidence_action_authority':False,'loss':{'overall':'UNKNOWN','known_loss':'D11 return bytes deliberately dropped; D09 mesh egress losses disclosed in accepted evidence'},'scope':'Two-kernel signed exec projection and bounded fault recovery; final acceptance, full retention and fairness remain open.','run_id':run['run'],'source_manifest_sha256':build['source_manifest_sha256'],'binary_sha256':artifacts,'nodes':{n:{'boot_id':run['steps'][n+'_prepare']['boot_id'],'spiffe_id':run['steps'][n+'_prepare']['spiffe_id'],'service_uids':run['steps'][n+'_prepare']['uids']} for n in ('a','b')},'directions':directions,'fault_recovery':{'run_id':d11['run'],'original_event':d11['original_event'],'sender_states':d11['sender_states'],'receiver_states':d11['receiver_states_during_and_after'],'unchanged_original_leases':d11['unchanged_original_leases'],'dropped_return_bytes':d11['dropped_return_bytes'],'fault_duration_ns':d11['fault_duration_ns'],'exact_bindings':d11['exact_bindings'],'actual_kmr2_during_drop':d11['actual_kmr2_during_drop'],'actual_kmr2_after_heal':d11['actual_kmr2_after_heal'],'raw_retry_ack':'NOT_CAPTURED','raw_retry_ack_reconstructed':False},'partition_reboot':{'qualification':d09['qualification'],'limits':d09['limits']},'references':sorted(refs,key=lambda r:(r['pass'],r['kind'],r['path'])),'build_reference':{'path':BUILD,'sha256':build_hash}}
    encode(packet);return packet

def export_packet(output,root=ROOT):
    packet=build_packet(root);raw=encode(packet)
    manifest=encode({'schema':'kargus.d26.native-distributed-manifest.v1','packet_sha256':hashlib.sha256(raw).hexdigest(),'packet_bytes':len(raw)})
    output=Path(output);output.mkdir(mode=0o700,parents=False,exist_ok=False)
    (output/'packet.json').write_bytes(raw);(output/'manifest.json').write_bytes(manifest)
    return packet

def verify_packet(directory,root=ROOT):
    directory=Path(directory);require(directory.is_dir() and not directory.is_symlink(),'invalid packet directory')
    require({p.name for p in directory.iterdir()}=={'packet.json','manifest.json'},'unexpected packet files')
    for name in ('packet.json','manifest.json'):
        p=directory/name;require(p.is_file() and not p.is_symlink() and p.stat().st_size<=MAX,'invalid packet file')
    raw=(directory/'packet.json').read_bytes();manifest_raw=(directory/'manifest.json').read_bytes()
    require(not Sanitizer.scan_for_secrets(raw.decode('utf8')) and not Sanitizer.scan_for_secrets(manifest_raw.decode('utf8')),'secret canary or credential detected')
    manifest=json.loads(manifest_raw);require(manifest=={'schema':'kargus.d26.native-distributed-manifest.v1','packet_sha256':hashlib.sha256(raw).hexdigest(),'packet_bytes':len(raw)},'manifest mismatch')
    require(raw==encode(build_packet(root)),'packet differs from current accepted native evidence')
    return True

def main():
    parser=argparse.ArgumentParser();sub=parser.add_subparsers(dest='action',required=True)
    exp=sub.add_parser('export');exp.add_argument('--output',required=True,type=Path)
    ver=sub.add_parser('verify');ver.add_argument('--packet',required=True,type=Path)
    a=parser.parse_args()
    try:
        if a.action=='export':export_packet(a.output)
        else:verify_packet(a.packet)
        print('PASS: '+a.action);return 0
    except (OSError,ValueError,KeyError,TypeError) as e:print('REFUSED: '+str(e),file=sys.stderr);return 1
if __name__=='__main__':raise SystemExit(main())
