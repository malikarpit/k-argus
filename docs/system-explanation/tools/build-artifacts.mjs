// Local documentation renderer. No package installation, fetching, or publishing.
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';
import crypto from 'node:crypto';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const modules = process.argv[2];
if (!modules) throw new Error('Usage: node tools/build-artifacts.mjs /absolute/bundled/node_modules');
const requireBundle = createRequire(path.join(path.resolve(modules), '__local_docs__.cjs'));
const { instance } = requireBundle('@viz-js/viz');
const sharp = requireBundle('sharp');
const { marked } = await import(pathToFileURL(requireBundle.resolve('marked')).href);
const viz = await instance();
const diagrams = JSON.parse(await fs.readFile(path.join(root, 'diagrams/diagram-data.json'), 'utf8'));
const escape = value => String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const quote = value => JSON.stringify(value);
const wrap = value => {
  const lines = []; let current = '';
  for (const word of value.split(' ')) {
    if (current && (current + ' ' + word).length > 28) { lines.push(current); current = word; }
    else current += (current ? ' ' : '') + word;
  }
  if (current) lines.push(current);
  return lines.join('\n');
};
await fs.mkdir(path.join(root, 'output/figures'), {recursive:true});

function svgFrame(title, width, height, body) {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${escape(title)}"><title>${escape(title)}</title><desc>Local explanatory diagram. Read its accompanying chapter for assumptions and proof limits.</desc><rect width="100%" height="100%" fill="white"/><g font-family="Arial, Helvetica, sans-serif" fill="#172b3a">${body}</g></svg>`;
}
function sequence() {
  const actors = ['Kernel','Broker','Analysis','Issuer','Target','Effect oracle'];
  const xs = actors.map((_, i) => 80 + 160 * i);
  let body = '<defs><marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="#385b76"/></marker></defs>';
  actors.forEach((name,i) => {
    body += `<rect x="${xs[i]-69}" y="14" width="138" height="44" rx="5" fill="#eef3f6" stroke="#839baa"/><text x="${xs[i]}" y="42" text-anchor="middle" font-size="18">${name}</text><line x1="${xs[i]}" y1="58" x2="${xs[i]}" y2="675" stroke="#b3c0ca" stroke-dasharray="5 5"/>`;
  });
  const steps = [[0,1,'1. Capture local occurrence'],[1,2,'2. Validate and deliver evidence'],[2,3,'3. Propose; zero authority'],[3,4,'4. Issue a limited capability'],[4,4,'5. Recheck current local admission'],[4,0,'6. Attempt only the admitted effect'],[0,5,'7. Independently observe actual effect'],[5,4,'8. Retain observed outcome']];
  steps.forEach(([from,to,label],i) => {
    const y = 108 + i * 73;
    if (from===to) body += `<path d="M ${xs[from]} ${y} h 58 v 28 h -58" fill="none" stroke="#385b76" stroke-width="2" marker-end="url(#arrow)"/><text x="${xs[from]-40}" y="${y-12}" text-anchor="middle" font-size="18">${escape(label)}</text>`;
    else body += `<line x1="${xs[from]}" y1="${y}" x2="${xs[to]}" y2="${y}" stroke="#385b76" stroke-width="2" marker-end="url(#arrow)"/><text x="${(xs[from]+xs[to])/2}" y="${y-12}" text-anchor="middle" font-size="18">${escape(label)}</text>`;
  });
  body += '<text x="480" y="710" text-anchor="middle" font-size="17">Illustrative order, not an executed trace or exact transport topology.</text>';
  return svgFrame('Illustrative evidence-to-effect sequence',960,735,body);
}
function budget() {
  const rows = [['Observation',0.005],['Normalization',0.05],['Evidence/signing',0.2],['Peer exchange',2],['Assessment',5],['Authorization',0.5],['Target/action',2]];
  let body = '<text x="30" y="35" font-size="22" font-weight="bold">Stage ceilings in milliseconds</text><text x="30" y="63" font-size="18">Specification targets; no measured results</text>';
  for (let i=0;i<rows.length;i++) {
    const [name,value] = rows[i], y = 95+i*48;
    body += `<text x="210" y="${y+20}" text-anchor="end" font-size="18">${name}</text><rect x="230" y="${y}" width="${Math.max(value*100,1)}" height="27" fill="#52748e"/><text x="${242+value*100}" y="${y+20}" font-size="18">${value.toFixed(3)} ms</text>`;
  }
  body += '<line x1="230" y1="438" x2="730" y2="438" stroke="#738c9f"/>';
  for(let n=0;n<=5;n++) body+=`<text x="${230+n*100}" y="461" text-anchor="middle" font-size="16">${n}</text>`;
  body += '<text x="480" y="491" text-anchor="middle" font-size="17">Listed sum 9.755 ms; end-to-end requirement 10 ms. Arithmetic is not compliance.</text>';
  return svgFrame('Specification stage ceilings: targets, not measurements',960,515,body);
}
function queue() {
  let body = '<text x="75" y="37" font-size="22" font-weight="bold">Invented constant rates: 1,000 arrivals/s and 800 completions/s</text><text x="75" y="67" font-size="18">Initially empty; no expiry, rejection, or other rate changes assumed</text>';
  const x0=90,y0=390,w=700,h=260;
  body+=`<path d="M ${x0} ${y0-h} V ${y0} H ${x0+w}" fill="none" stroke="#546f83" stroke-width="2"/><path d="M ${x0} ${y0} L ${x0+w} ${y0-h}" fill="none" stroke="#2d6785" stroke-width="4"/>`;
  for(let t=0;t<=5;t++) {
    const x=x0+t*w/5,y=y0-t*h/5;
    body+=`<circle cx="${x}" cy="${y}" r="5" fill="#2d6785"/><text x="${x}" y="${y0+28}" text-anchor="middle" font-size="18">${t}</text>`;
    if(t) body+=`<text x="${x+7}" y="${y-12}" font-size="18">${t*200}</text>`;
  }
  for(const value of [0,500,1000]) body+=`<text x="78" y="${y0-value*h/1000+6}" text-anchor="end" font-size="17">${value}</text>`;
  body+='<text x="445" y="448" text-anchor="middle" font-size="19">Seconds since start</text><text x="90" y="104" font-size="18">Waiting items</text><text x="445" y="484" text-anchor="middle" font-size="17">Backlog grows 200 items/s under these assumptions. This is not a benchmark.</text>';
  return svgFrame('Illustrative queue backlog under invented constant rates',960,510,body);
}

for (const diagram of diagrams) {
  let svg;
  if (diagram.custom) svg = ({sequence,budget,queue})[diagram.custom]();
  else {
    const lines = ['digraph G {',`graph [rankdir=${diagram.direction}, bgcolor="white", pad="0.22", nodesep="0.3", ranksep="0.43", splines=polyline, fontname="Arial"];`, 'node [shape=box, style="rounded,filled", fillcolor="#eef3f6", color="#8098a9", fontcolor="#182e3e", fontname="Arial", fontsize=16, margin="0.16,0.12"];', 'edge [color="#688297", fontcolor="#314e63", fontname="Arial", fontsize=12, arrowsize=0.7];'];
    for(const [id,label,kind] of diagram.nodes) lines.push(`${quote(id)} [label=${quote(wrap(label))}${kind==='decision'?', shape=diamond, style=filled, fillcolor="#f6f2e9"':''}];`);
    for(const [from,to,label] of diagram.edges) lines.push(`${quote(from)} -> ${quote(to)} [label=${quote(wrap(label))}];`);
    lines.push('}');
    const dot=lines.join('\n')+'\n';
    await fs.writeFile(path.join(root,`diagrams/${diagram.id}.dot`),dot);
    svg=viz.renderString(dot,{format:'svg'});
    svg=svg.slice(svg.indexOf('<svg')).replace('<svg ','<svg role="img" aria-label="'+escape(diagram.title)+'" ');
    svg=svg.replace(/<title>[\s\S]*?<\/title>/,`<title>${escape(diagram.title)}</title><desc>Conceptual design view. Read the accompanying chapter for edge semantics and proof limits.</desc>`);
  }
  await fs.writeFile(path.join(root,`diagrams/${diagram.id}.svg`),svg);
  await sharp(Buffer.from(svg)).resize({width:1800}).png().toFile(path.join(root,`output/figures/${diagram.id}.png`));
}

const numbered = (await fs.readdir(root)).filter(n=>/^\d\d-.*\.md$/.test(n)).sort();
const core = numbered.filter(file=>Number(file.slice(0,2))<=18);
const optional = numbered.filter(file=>Number(file.slice(0,2))>=19);
for(let i=0;i<numbered.length;i++) {
  const file=numbered[i];
  let content=await fs.readFile(path.join(root,file),'utf8');
  content=content.replace(/\n<!-- learning-navigation:start -->[\s\S]*?<!-- learning-navigation:end -->\n?/g,'\n').trimEnd();
  const nav=[i?`[Previous: ${numbered[i-1].slice(0,2)}](${numbered[i-1]})`:'[Start here](README.md)',`[Home](README.md)`,`[Learning map](learning-map.md)`,`[Glossary](11-glossary-and-faq.md)`,`[Sources](source-map.md)`,`[Diagrams](diagrams/README.md)`,i<numbered.length-1?`[Next: ${numbered[i+1].slice(0,2)}](${numbered[i+1]})`:'[Practice explaining](16-explain-the-project.md)'];
  if(file.startsWith('18-')) nav[nav.length-1]='[Core guide complete — optional references](19-optional-advanced-reference.md)';
  if(Number(file.slice(0,2))>=19) nav.splice(2,0,'[Optional reference index](19-optional-advanced-reference.md)');
  content+='\n\n<!-- learning-navigation:start -->\n---\n\n'+nav.join(' · ')+'\n<!-- learning-navigation:end -->\n';
  await fs.writeFile(path.join(root,file),content);
}

let catalogue='# Diagram catalogue\n\n[Home](../README.md) · [Learning map](../learning-map.md) · [Offline handbook](../index.html)\n\nAll diagrams are local, editable explanatory artifacts. They show intended responsibilities, fictional examples, specification targets, or explicitly assumed arithmetic. They are not runtime traces or acceptance results. Each chapter explains the edge meanings and limitations.\n\n| Diagram | Form | Explanation | Editable source |\n|---|---|---|---|\n';
for(const d of diagrams) catalogue+=`| [${d.title}](${d.id}.svg) | ${d.kind} | [Read the chapter](../${d.chapter}) | [${d.custom?'Diagram data':'DOT source'}](${d.custom?'diagram-data.json':d.id+'.dot'}) |\n`;
catalogue+='\n## How to read and reuse these visuals\n\nA context diagram names the surrounding actors. A trust/deployment view names responsibility boundaries. A sequence shows the conceptual order of interactions. A lifecycle follows semantic object types. Decision and recovery diagrams show teaching branches rather than an exhaustive validator or implementation enum. Dependency/provenance graphs require their exact edge labels; derivation is not physical causation.\n\nThe budget chart uses roadmap requirements, not measured latencies. The queue chart uses fictional constant rates with no expiry/rejection. Read the numeric tables and assumptions in [the performance chapter](../18-performance-and-resources.md) before reusing either chart.\n\nSVG files retain text and remain sharp when enlarged. DOT files are editable Graphviz sources. The three custom views use [diagram data](diagram-data.json) and the documented local renderer. PNG copies under `output/figures/` are generated solely for the printable handbook. Rebuild after changing a source; see [the tools guide](../tools/README.md).\n\nPrefer a few relevant visuals in a presentation rather than showing the entire catalogue. Keep the source/assumption caption and proof limit attached. [The teaching kit](../16-explain-the-project.md) suggests a presentation sequence.\n';
await fs.writeFile(path.join(root,'diagrams/README.md'),catalogue);

const files=['README.md','learning-map.md',...core,'source-map.md','writing-guide.md','diagrams/README.md','templates/explanation-template.md','tools/README.md',...optional];
const records=[];
const anchor=file=>'chapter-'+file.replace(/\.md$/,'').replaceAll('/','-');
const slug=text=>text.toLowerCase().replace(/<[^>]*>/g,'').replace(/[^\p{L}\p{N}\s-]/gu,'').trim().replace(/\s+/g,'-');
for(const file of files) {
  const md=await fs.readFile(path.join(root,file),'utf8');
  const tokens=marked.lexer(md,{gfm:true});
  const title=(md.match(/^# (.+)$/m)||[])[1]||file;
  let html=marked.parse(md,{gfm:true});
  let headingCount=0;
  const headingIds=new Map();
  html=html.replace(/<h([1-6])>([\s\S]*?)<\/h\1>/g,(_,level,text)=>{
    const base=slug(text); const count=headingIds.get(base)||0; headingIds.set(base,count+1);
    const id=anchor(file)+'--'+base+(count?'-'+count:''); headingCount++;
    return `<h${level} id="${id}">${text}</h${level}>`;
  });
  html=html.replace(/<img src="([^"]+)" alt="([^"]*)"[^>]*>/g,(_,src,alt)=>{
    const resolved=path.posix.normalize(path.posix.join(path.posix.dirname(file),src));
    return `<figure><a href="${escape(resolved)}"><img src="${escape(resolved)}" alt="${alt}" loading="lazy"></a><figcaption>${alt}. Select the figure to open the full-size local SVG.</figcaption></figure>`;
  });
  html=html.replace(/href="([^"]+)"/g,(_,href)=>{
    if(/^(?:https?:|#|mailto:)/.test(href)) return `href="${href}"`;
    const [target,fragment]=href.split('#');
    const normalized=path.posix.normalize(path.posix.join(path.posix.dirname(file),target));
    if(files.includes(normalized)) return `href="#${anchor(normalized)}${fragment?'--'+fragment:''}"`;
    return `href="${escape(normalized)}"`;
  });
  html=html.replace(/<table>/g,'<div class="table-scroll"><table>').replace(/<\/table>/g,'</table></div>');
  html=html.replace(/<pre><code class="language-mermaid">([\s\S]*?)<\/code><\/pre>/g,'<details><summary>Optional Mermaid source for this conceptual view</summary><pre><code>$1</code></pre></details>');
  records.push({file,title,id:anchor(file),html,tokens,words:md.split(/\s+/).length,sha256:crypto.createHash('sha256').update(md).digest('hex')});
}
await fs.writeFile(path.join(root,'output/book-data.json'),JSON.stringify(records.map(({html,...r})=>r),null,2)+'\n');
const style=await fs.readFile(path.join(root,'tools/handbook.css'),'utf8');
const script=await fs.readFile(path.join(root,'tools/handbook.js'),'utf8');
const steps=[['O0','Kernel observation','A source captures an occurrence. This is not a threat verdict.'],['O1','Local record','The broker validates and normalizes local input. O0/O1 are not mesh evidence objects.'],['O2','Evidence statement','An attributed signed statement can be exchanged. A signature is not truth or action authority.'],['O3','Assessment','The analytical core interprets admitted information with scoped support and uncertainty.'],['O4','Proposal','A suggested bounded response has zero execution authority.'],['O5','Capability','A separate issuer grants limited permission. The target still revalidates use now.'],['O6','Enforcement result','Record the scoped outcome and independently check the effect; retain uncertainty when unresolved.']];
const stageButtons=steps.map(([id,title],i)=>`<button type="button" data-stage="${i}" aria-pressed="${i===0}">${id}<span>${title}</span></button>`).join('');
const stageData=JSON.stringify(steps).replace(/</g,'\\u003c');
const controls=`<section id="explore" class="explore" aria-labelledby="explore-title"><p class="eyebrow">Conceptual learning tools · no live system connection</p><h2 id="explore-title">Follow the information. Find the authority boundary.</h2><div class="stage-picker" aria-label="Select a lifecycle stage">${stageButtons}</div><p id="stage-detail" aria-live="polite">${escape(steps[0][2])}</p><details><summary>Try a fictional target-admission decision</summary><p>This simplified exercise groups teaching conditions; it is not an exhaustive validator, exact check order, or executable security policy.</p><fieldset><legend>Required conditions in this example</legend>${[['signature','Signature and issuer accepted'],['target','Exact target, action, and scope match'],['fresh','Lease and replay context accepted'],['safe','Current local policy and safety allow']].map(([id,label])=>`<label><input type="checkbox" id="admit-${id}" checked> ${label}</label>`).join('')}</fieldset><p id="admission-result" aria-live="polite">All listed conditions hold: the target may attempt only the permitted action. Independent effect verification is still required.</p></details></section>`;
const nav=records.map(r=>`<a href="#${r.id}">${escape(r.title)}</a>`).join('');
const articles=records.map(r=>`<article id="${r.id}" data-chapter data-title="${escape(r.title)}">${r.html}</article>`).join('\n');
const html=`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self' file: data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'none'; font-src 'none'; base-uri 'none'; form-action 'none'"><title>Understand K-ARGUS · Local learning handbook</title><style>${style}</style></head><body><a class="skip" href="#main">Skip to reading content</a><header><div><p class="eyebrow">Proprietary & confidential · Local learning edition</p><h1>Understand K-ARGUS</h1><p>From first principles to a detailed, evidence-bounded explanation.</p></div><div class="header-actions"><a href="output/pdf/kargus-learning-handbook.pdf">Printable PDF</a><button id="print-book" type="button">Print this handbook</button></div></header><div class="shell"><aside aria-label="Handbook navigation"><label for="chapter-search">Search every chapter</label><input id="chapter-search" type="search" placeholder="Try: signed lie, recovery, queues"><p id="search-status" role="status">${records.length} connected pages</p><nav aria-label="Chapters">${nav}</nav><button type="button" id="clear-search">Clear search</button><a href="#explore">Open learning tools</a></aside><main id="main">${controls}<p id="no-results" hidden>No matching chapters. Try a broader term or clear the search.</p>${articles}<footer>Generated locally from the editable Markdown. No runtime network resources or live operational data. Design, examples, source inspection, and executed evidence retain separate scopes.</footer></main></div><script id="stage-data" type="application/json">${stageData}</script><script>${script}</script></body></html>`;
await fs.writeFile(path.join(root,'index.html'),html);
await fs.writeFile(path.join(root,'output/artifact-manifest.json'),JSON.stringify({edition:'2026-10-30',scope:'Local explanatory artifacts; not runtime acceptance',renderer:{marked:requireBundle('marked/package.json').version,viz:requireBundle('@viz-js/viz').graphvizVersion||viz.graphvizVersion},chapters:records.map(({file,sha256,words})=>({file,sha256,words})),diagrams:diagrams.map(d=>({id:d.id,kind:d.kind,chapter:d.chapter}))},null,2)+'\n');
console.log(`PASS: ${records.length} connected pages; ${diagrams.length} rendered diagrams; local HTML and PDF input generated.`);
