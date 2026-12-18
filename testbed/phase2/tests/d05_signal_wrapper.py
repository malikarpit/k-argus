import importlib.util
from pathlib import Path
import sys
source = Path(__file__).resolve().parent.parent / 'guest' / 'd05_controlled_workload.py'
spec = importlib.util.spec_from_file_location('fixture', source)
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
script = 'import os,time,sys; open(sys.argv[1],"w").write(str(os.getpid())); time.sleep(15)'
try:
    fixture.run_child([sys.executable, '-c', script, sys.argv[1]])
except fixture.ChildInterrupted:
    sys.exit(42)
sys.exit(1)
