import { readFile, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { buildAnalytics } from './prepare-analytics.mjs';
import { buildRecorded } from './prepare-recorded.mjs';
const root=resolve(fileURLToPath(new URL('../',import.meta.url)));
const order=['fixtures','helpers','recorded-evidence','state','lifecycle','replay-flow','operations','console','telemetry-contract','join-guard','recorded-access','recorded','inspection-contract','analytics-data','analytics-ui','collection-visuals','policy-visuals','enforcement-visuals','security-analytics','infrastructure-analytics','analytics','observed-analytics','live-telemetry','workloads-destination','evidence-destination','overview-destination','coverage-destination','destinations','workspace-finder','demo-data','routes','compare-destination','drift-destination','lineage-destination','mesh-cost-destination','handoff-destination','graph','trace-internals','trace','demo-workspace','display-validator','live','inspector','timeline','live-demo-api','live-demo','views','main'];
const modules=['const offlineModules = {};'];
await writeFile(resolve(root,'src/recorded-evidence.js'),await buildRecorded());
await writeFile(resolve(root,'src/analytics-data.js'),await buildAnalytics());
for(const name of order){
  const exports=[];
  let src=await readFile(resolve(root,`src/${name}.js`),'utf8');
  src=src.replace(/^import (\{[^}]*\}) from '\.\/([a-z-]+)\.js';$/gm, (_,names,dependency) =>
    `const ${names} = offlineModules['${dependency}'];`);
  src=src.replace(/^export \{ (\w+) \};$/gm,(_,member)=>{exports.push(member);return '';});
  src=src.replace(/^export (const|function|class|let) (\w+)/gm,(_,kind,member)=>{
    exports.push(member);
    return kind+' '+member;
  });
  modules.push(`offlineModules['${name}'] = (()=>{\n${src}\nreturn { ${exports.join(', ')} };\n})();`);
}
const css=(await Promise.all(['tokens','layout','graph','analytics','operator-panels','replay','display','live-demo'].map(n=>readFile(resolve(root,`styles/${n}.css`),'utf8')))).join('\n');
const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; object-src 'none'; form-action 'none'"><title>K-ARGUS · Offline operator console</title><style>${css}</style></head><body><div id="app"></div><script>${modules.join('\n')}</script></body></html>`;
const path=resolve(root,'../ONE_CLICK_PREVIEW.html');
await writeFile(path,html,'utf8');
console.log(`Generated ${path}: ${html.length} bytes. Not the editable source of record.`);
