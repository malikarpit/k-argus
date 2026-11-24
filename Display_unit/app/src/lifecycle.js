/** Lifecycle is derived exclusively from selected fixture time and scenario branch. */
import { TRACE } from './fixtures.js';
export function lifecycleAt(path, time) {
  const ts=Date.parse(time);
  if(!Number.isFinite(ts)) return {label:'TIME UNKNOWN',stage:-1,description:'Clock could not be interpreted'};
  const i=TRACE.reduce((last,event,index)=>Date.parse(event.time)<=ts?index:last,-1);
  if(i<5) return {label:'NOT ISSUED',stage:i,description:'No modeled O5 capability exists at the selected time'};
  if(i<6) return {label:'ISSUED',stage:i,description:'Scoped authority grant exists, target admission unresolved'};
  if(path==='veto') return {label:'LOCALLY VETOED',stage:6,description:'PEP rejected; no kernel commit or observed effect'};
  if(i<7) return {label:'ADMITTED',stage:6,description:'Local PEP admitted; kernel commit unproven'};
  if(i<8) return {label:'COMMITTED',stage:7,description:'Kernel commit receipt exists in fixture; effect unproven'};
  return {label:'EFFECT OBSERVED',stage:8,description:'Separate synthetic effect record exists'};
}
export function availableAudits(path,time) {
  return TRACE.filter(ev=>['proposal','capability','admission','commit','effect'].includes(ev.id))
    .filter(ev=>!ev.admittedOnly||path==='admitted')
    .filter(ev=>Date.parse(ev.time)<=Date.parse(time));
}

export function receiptTitle(event,path) {
  return event.id==='admission'&&path==='veto'?'Target-local veto':event.title;
}
