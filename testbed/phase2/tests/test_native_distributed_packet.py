"""Unit-only synthetic state; copied inputs do not constitute native acceptance."""
import copy, hashlib, json, tempfile, unittest
from pathlib import Path
from testbed.phase2.native import distributed_packet as m

def put(root,path,value):
 p=root/path;p.parent.mkdir(parents=True,exist_ok=True)
 p.write_text(json.dumps(value,sort_keys=True));return hashlib.sha256(p.read_bytes()).hexdigest()

def fix_manifest(path):
 raw=(path/'packet.json').read_bytes()
 (path/'manifest.json').write_bytes(m.encode({'schema':'kargus.d26.native-distributed-manifest.v1','packet_sha256':hashlib.sha256(raw).hexdigest(),'packet_bytes':len(raw)}))

class PacketTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name).resolve()
  paths=[m.D09,m.D10,m.D11,m.D12,m.RUN,m.BUILD,m.RUN10,m.RUN11]
  values={p:json.loads((m.ROOT/p).read_text()) for p in paths}
  values[m.RUN]['input_pins']={str(self.root/m.BUILD):hashlib.sha256(json.dumps(values[m.BUILD],sort_keys=True).encode()).hexdigest()}
  hashes={p:put(self.root,p,values[p]) for p in paths}
  values[m.D10]['input_result_sha256']=hashes[m.RUN10]
  values[m.D11]['input_sha256'][str(self.root/m.RUN11)]=hashes[m.RUN11]
  values[m.D12]['input_sha256'][str(self.root/m.RUN)]=hashes[m.RUN]
  for p in (m.D10,m.D11,m.D12):hashes[p]=put(self.root,p,values[p])
  state={'cards':{}}
  for card in m.PASSES:
   receipt=f'fixture/{card}.json';coordinator={'task':card+'/M2','status':'PASS_SCOPED_M2_NATIVE_PROCEDURES','proof_scope':'synthetic unit fixture','evidence':[{'kind':'fixture'}]}
   rows=[{'kind':'coordinator_scoped_acceptance','path':receipt,'sha256':put(self.root,receipt,coordinator)}]
   if card=='D25':
    report='fixture/d25-procedures.json'
    item={'status':'PASS','exit_code':0,'meaningful_bindings':['synthetic'], 'artifact_paths':['fixture'], 'command':['fixture'], 'input_sha256':'1'*64,'oracle_sha256':'2'*64,'report_sha256':'3'*64,'report_path':'fixture'}
    registry={'status':'PASS_RECORDED_NATIVE_PROCEDURES','qualification':'NONE; scoped procedure evidence only','procedures':{gate:copy.deepcopy(item) for gate in ('D10-M2','D11-M2','D12-M2')}}
    rows.append({'kind':'native_procedure_verification','path':report,'sha256':put(self.root,report,registry)})
   mapping={'D09':[(m.D09,'accepted')],'D10':[(m.D10,'oracle'),(m.RUN10,'native_execution')],'D11':[(m.D11,'oracle'),(m.RUN11,'native_execution')],'D12':[(m.D12,'native_projection_oracle'),(m.RUN,'native_execution'),(m.BUILD,'artifact_manifest')]}
   rows += [{'kind':kind,'path':p,'sha256':hashes[p]} for p,kind in mapping.get(card,[])]
   state['cards'][card]={'passes':{'M2':{'id':card+'/M2','status':'PASS','evidence':rows}}}
  self.state=state;put(self.root,m.STATE,state)
  self.out=self.root/'output'
 def tearDown(self):self.tmp.cleanup()
 def test_export_and_verify_fixture(self):
  packet=m.export_packet(self.out,self.root);self.assertTrue(m.verify_packet(self.out,self.root))
  self.assertEqual(packet['readiness'],'NOT_ASSESSED');self.assertEqual(packet['research'],'PENDING');self.assertFalse(packet['remote_evidence_action_authority'])
  self.assertEqual(packet['loss']['overall'],'UNKNOWN');self.assertEqual(packet['fault_recovery']['raw_retry_ack'],'NOT_CAPTURED')
 def test_missing_prerequisite_before_directory(self):
  self.state['cards']['D25']['passes']['M2']['status']='NOT_RUN';put(self.root,m.STATE,self.state)
  with self.assertRaisesRegex(m.PacketError,'unpassed prerequisite'):m.export_packet(self.out,self.root)
  self.assertFalse(self.out.exists())
 def test_changed_proof_refused(self):
  m.export_packet(self.out,self.root);(self.root/m.D11).write_text('{}')
  with self.assertRaisesRegex(m.PacketError,'stale evidence hash'):m.verify_packet(self.out,self.root)
 def test_rehashed_ready_refused(self):
  m.export_packet(self.out,self.root);p=self.out/'packet.json';x=json.loads(p.read_text());x['readiness']='READY';p.write_bytes(m.encode(x));fix_manifest(self.out)
  with self.assertRaisesRegex(m.PacketError,'differs from current'):m.verify_packet(self.out,self.root)
 def test_secret_canary_refused(self):
  m.export_packet(self.out,self.root);p=self.out/'packet.json';x=json.loads(p.read_text());x['scope']='canary_secret_witness';p.write_text(json.dumps(x));
  with self.assertRaisesRegex(m.PacketError,'secret canary'):m.verify_packet(self.out,self.root)
 def test_missing_and_noop_oracle_refused(self):
  x=json.loads((self.root/m.D12).read_text());x['checks']={};h=put(self.root,m.D12,x)
  for r in self.state['cards']['D12']['passes']['M2']['evidence']:
   if r['path']==m.D12:r['sha256']=h
  put(self.root,m.STATE,self.state)
  with self.assertRaises((m.PacketError,KeyError)):m.export_packet(self.out,self.root)
 def test_noop_d25_report_refused(self):
  path='fixture/d25-procedures.json';report=json.loads((self.root/path).read_text());report['procedures']['D10-M2']['meaningful_bindings']=[]
  h=put(self.root,path,report)
  for r in self.state['cards']['D25']['passes']['M2']['evidence']:
   if r['path']==path:r['sha256']=h
  put(self.root,m.STATE,self.state)
  with self.assertRaisesRegex(m.PacketError,'no-op D25'):m.export_packet(self.out,self.root)
  self.assertFalse(self.out.exists())
 def test_output_never_overwrites(self):
  m.export_packet(self.out,self.root);before=(self.out/'packet.json').read_bytes()
  with self.assertRaises(FileExistsError):m.export_packet(self.out,self.root)
  self.assertEqual(before,(self.out/'packet.json').read_bytes())
if __name__=='__main__':unittest.main(verbosity=2)
