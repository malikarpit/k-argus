// Validate documentation links and generated artifacts without network access.
import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {createRequire} from 'node:module';
import crypto from 'node:crypto';
import vm from 'node:vm';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
if(!process.argv[2]) throw new Error('Pass the approved installed node_modules directory.');
const req=createRequire(path.join(path.resolve(process.argv[2]),'__local_docs__.cjs'));
const {marked}=await import(pathToFileURL(req.resolve('marked')).href);
const failures=[];
const files=[];
async function walk(dir) { for(const item of await fs.readdir(dir,{withFileTypes:true})) { const p=path.join(dir,item.name);if(item.isDirectory()) await walk(p);else if(p.endsWith('.md')) files.push(p); } }
await walk(root);
let links=0,images=0;
function tokensIn(tokens, callback) {
  for(const token of tokens||[]) {
    callback(token);
    if(token.tokens) tokensIn(token.tokens,callback);
    if(token.items) for(const item of token.items) tokensIn(item.tokens,callback);
    if(token.header) for(const cell of token.header) tokensIn(cell.tokens,callback);
    if(token.rows) for(const row of token.rows) for(const cell of row) tokensIn(cell.tokens,callback);
  }
}
for(const file of files) {
  const source=await fs.readFile(file,'utf8');
  if(!source.startsWith('# ')) failures.push(`${file}: missing title`);
  if((source.match(/^```/gm)||[]).length%2) failures.push(`${file}: unclosed code fence`);
  if(/^\d\d-/.test(path.basename(file))&&!source.includes('learning-navigation:start')) failures.push(`${file}: missing connected navigation`);
  const targets=[];
  tokensIn(marked.lexer(source,{gfm:true}),token=>{
    if(token.type==='link'||token.type==='image') {
      if(token.type==='image') {images++;if(!token.text) failures.push(`${file}: image missing description`);}
      const href=token.href;
      if(!/^(https?:|mailto:|#)/.test(href)) targets.push(href);
    }
  });
  for(const href of targets) {
    const target=path.resolve(path.dirname(file),decodeURIComponent(href.split('#')[0]));links++;
    try { await fs.access(target); } catch { failures.push(`${path.relative(root,file)}: broken target ${href}`); }
  }
}
const html=await fs.readFile(path.join(root,'index.html'),'utf8');
const ids=[...html.matchAll(/\bid="([^"]+)"/g)].map(match=>match[1]);
if(new Set(ids).size!==ids.length) failures.push('Duplicate HTML IDs');
for(const match of html.matchAll(/href="#([^"]+)"/g)) if(!ids.includes(match[1])) failures.push(`Missing HTML anchor ${match[1]}`);
if(/<(?:script|link|img)\b[^>]+(?:src|href)="https?:/i.test(html)) failures.push('Remote runtime resource');
if(!html.includes("connect-src 'none'")) failures.push('Missing network-blocking CSP');
const manifest=JSON.parse(await fs.readFile(path.join(root,'output/artifact-manifest.json'),'utf8'));
const advancedStart=manifest.chapters.findIndex(row=>row.file==='19-optional-advanced-reference.md');
const advancedFiles=manifest.chapters.slice(advancedStart).map(row=>row.file);
if(advancedStart<0||advancedFiles.length!==8||advancedFiles.some((file,i)=>Number(file.slice(0,2))!==19+i)) failures.push('Optional chapters 19-26 must be the final eight generated chapters');
for(const row of manifest.chapters) {
  const source=await fs.readFile(path.join(root,row.file));
  if(crypto.createHash('sha256').update(source).digest('hex')!==row.sha256) failures.push(`Stale generated content: ${row.file}`);
}
for(const diagram of manifest.diagrams) {
  const svg=await fs.readFile(path.join(root,`diagrams/${diagram.id}.svg`),'utf8');
  if(!svg.includes('<svg')||!svg.includes('<title>')||!svg.includes('role="img"')) failures.push(`Invalid/inaccessible SVG ${diagram.id}`);
  if(/<script|(?:href|src)="https?:/i.test(svg)) failures.push(`Remote/active SVG content ${diagram.id}`);
}
// Exercise local interaction logic with a minimal inert DOM model. This is
// deliberately not browser/layout evidence and performs no navigation or I/O.
class Element {
  constructor(text='') {this.textContent=text;this.hidden=false;this.checked=true;this.value='';this.dataset={};this.handlers={};this.attrs={};}
  addEventListener(name,callback) {this.handlers[name]=callback;}
  setAttribute(name,value) {this.attrs[name]=value;}
  focus() {this.focused=true;}
  fire(name,event={}) {this.handlers[name]?.(event);}
}
const inertArticles=[...html.matchAll(/<article id="([^"]+)"[^>]*>([\s\S]*?)<\/article>/g)].map(m=>{
  const element=new Element(m[2].replace(/<[^>]*>/g,' '));element.id=m[1];element.closest=()=>element;return element;
});
const inertLinks=inertArticles.map(a=>{const e=new Element();e.hash='#'+a.id;return e;});
const inertStages=Array.from({length:7},(_,i)=>{const e=new Element();e.dataset.stage=String(i);return e;});
const inertAdmission=Array.from({length:4},(_,i)=>{const e=new Element();e.parentElement=new Element(['Signature','Target','Freshness','Safety'][i]);return e;});
const inertIds=new Map(['chapter-search','search-status','no-results','clear-search','stage-data','stage-detail','admission-result','print-book'].map(id=>[id,new Element()]));
inertIds.get('stage-data').textContent=html.match(/<script id="stage-data" type="application\/json">([\s\S]*?)<\/script>/)[1];
inertArticles.forEach(a=>inertIds.set(a.id,a));
const inertDocument={getElementById:id=>inertIds.get(id),querySelectorAll:selector=>({'[data-chapter]':inertArticles,'aside nav a':inertLinks,'[data-stage]':inertStages,'[id^="admit-"]':inertAdmission}[selector]),addEventListener(){}};
let printCalled=false;
vm.runInNewContext(await fs.readFile(path.join(root,'tools/handbook.js'),'utf8'),{document:inertDocument,window:{print(){printCalled=true;}}},{timeout:1000});
const ensure=(condition,message)=>{if(!condition) failures.push(message);};
for(let mask=0;mask<16;mask++) {
  inertAdmission.forEach((element,i)=>element.checked=Boolean(mask&(1<<i)));
  inertAdmission[0].fire('change');
  const result=inertIds.get('admission-result').textContent;
  ensure(mask===15?result.includes('may attempt only'):result.startsWith('Reject this requested use:'),`Admission exercise failed input combination ${mask}`);
}
inertStages.forEach((element,i)=>{
  element.fire('click');
  ensure(inertIds.get('stage-detail').textContent.startsWith(`O${i} ·`),`Stage detail ${i} missing`);
  ensure(inertStages.filter(e=>e.attrs['aria-pressed']==='true').length===1,'Stage selection ambiguous');
});
const search=inertIds.get('chapter-search');
search.value='impossible_term_86a7';search.fire('input');
ensure(inertArticles.every(a=>a.hidden)&&!inertIds.get('no-results').hidden,'Empty search result behavior');
search.value='NoNcE';search.fire('input');
ensure(inertArticles.some(a=>!a.hidden)&&inertArticles.filter(a=>!a.hidden).every(a=>/nonce/i.test(a.textContent)),'Case-insensitive content search');
inertIds.get('clear-search').fire('click');
ensure(inertArticles.every(a=>!a.hidden)&&search.value==='','Clear search restores chapters');
inertIds.get('print-book').fire('click');
ensure(printCalled,'Print control missing handler');
if(failures.length) { console.error(failures.join('\n'));process.exitCode=1; }
else console.log(`PASS: ${files.length} Markdown files; ${links} local link/image targets; ${images} descriptive images; ${manifest.diagrams.length} SVGs; ${manifest.chapters.length} fresh generated pages; HTML anchors/local-resource policy; all 16 admission combinations, seven stage selections, search/reset and print handlers in an inert DOM model (not browser/layout proof).`);
