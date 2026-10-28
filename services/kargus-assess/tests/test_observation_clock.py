"""Compile the actual freshness gate against distinct controlled Linux clocks."""
from pathlib import Path
import subprocess,shutil,tempfile,json,unittest
ROOT=Path(__file__).resolve().parents[3]
class ObservationClockTests(unittest.TestCase):
 def test_boot_clock_freshness_suspend_and_clock_failure(self):
  source=(ROOT/'services/kargus-assess/src/main.cpp').read_text();start=source.index('template <typename T>\nbool evidence_is_fresh(');gate=source[start:source.index('void encode_varint',start)]
  helper=ROOT/'services/kargus-assess/include/kargus/assess/observation_clock.hpp'
  prefix=r'''
#include <cstdint>
#include <ctime>
#include <limits>
#include <optional>
#ifndef CLOCK_BOOTTIME
#define CLOCK_BOOTTIME 7
#endif
static bool clock_fail=false;
static uint64_t boot_now=310000000000ULL;
static int controlled_clock(clockid_t id,timespec *ts){if(clock_fail)return -1;uint64_t n=id==CLOCK_BOOTTIME?boot_now:10000000000ULL;ts->tv_sec=n/1000000000;ts->tv_nsec=n%1000000000;return 0;}
#define clock_gettime controlled_clock
'''
  if helper.exists():prefix+='#include '+json.dumps(str(helper))+'\n'
  suffix=r'''
struct Observation {uint64_t event_time_ns,observed_time_ns,receive_time_ns,process_time_ns,validity_time_ns;};
int main(){Observation o{309999999996ULL,309999999997ULL,309999999998ULL,309999999999ULL,311000000000ULL};if(!evidence_is_fresh(o))return 1;boot_now=311000000000ULL;if(evidence_is_fresh(o))return 2;boot_now=310000000000ULL;o.process_time_ns=312000000000ULL;o.validity_time_ns=313000000000ULL;if(evidence_is_fresh(o))return 3;o.process_time_ns=309999999999ULL;clock_fail=true;if(evidence_is_fresh(o))return 4;return 0;}
'''
  with tempfile.TemporaryDirectory(prefix='kargus-clock-') as d:
   src=Path(d)/'gate.cpp';binary=Path(d)/'gate';src.write_text(prefix+gate+suffix)
   p=subprocess.run([shutil.which('c++'),'-std=c++20','-O2','-Wall','-Wextra','-Werror',str(src),'-o',str(binary)],capture_output=True,text=True,timeout=30);self.assertEqual(p.returncode,0,p.stderr)
   p=subprocess.run([str(binary)],capture_output=True,text=True,timeout=3);self.assertEqual(p.returncode,0,'Production freshness gate mixed clocks or failed open; code='+str(p.returncode))
if __name__=='__main__':unittest.main()
