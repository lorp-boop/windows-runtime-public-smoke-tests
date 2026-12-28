'use strict';
// Host-only witness seal. No package code, no guest-driven queries, no general filesystem service.
const fs=require('node:fs'),path=require('node:path').win32,crypto=require('node:crypto');
const {createWalker,key}=require('./alias-walker.cjs');
const {build}=require('./alias-plan.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const need=(v,c)=>{if(!v)throw Error(c);};
const layoutSha='9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d';
const planSha='636398c8ead4fd7f9b1c9c50043dd7c57e1fec51a1bbabb6d73c4e6b92ea4cb7';
const placementSha='fe26d0320fe9a0ff95bbf65befa45d4d1407c49087569ca56c7041e7933cf5f5';
const prefix=/^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\cli-build-([a-f0-9]{32})$/;
function ordinary(p) {
 const s=fs.lstatSync(p,{bigint:true});
 need(!s.isSymbolicLink()&&(s.isFile()||s.isDirectory())&&s.ino!==0n,'HOST_ORDINARY');
 need(fs.realpathSync(p)===p&&fs.realpathSync.native(p)===p,'HOST_CANONICAL');
 return {kind:s.isDirectory()?'directory':'file',identity:[String(s.dev),String(s.ino)],
   stamp:s.isDirectory()?null:[String(s.size),String(s.mtimeNs),String(s.ctimeNs)]};
}
function exact(file,limit,digest) {
 const st=ordinary(file);need(st.kind==='file','HOST_FILE');
 const size=fs.statSync(file).size;need(size>0&&size<=limit,'HOST_BOUND');
 const b=fs.readFileSync(file);need(b.length===size&&sha(b)===digest,'HOST_DIGEST');return b;
}
function absent(fn){try{fn();}catch(e){if(e.code==='ENOENT')return;throw e;}throw Error('HOST_PRESENT');}
function main(){
 const [mode,slot]=process.argv.slice(2);
 need(process.argv.length===4&&['seal','verify'].includes(mode)&&process.platform==='win32'&&
 process.env.RUNNER_ENVIRONMENT==='github-hosted'&&process.env.GITHUB_REPOSITORY==='lorp-boop/windows-runtime-public-smoke-tests','HOST_CONTEXT');
 const tag=prefix.exec(slot);need(tag&&tag[1]===tag[2],'HOST_SCOPE');
 const controls=path.dirname(slot);
 for(const d of [path.dirname(controls),controls,slot])need(ordinary(d).kind==='directory','HOST_SLOT');
 const layout=JSON.parse(exact(path.join(controls,'layout.json'),4*1024*1024,layoutSha));
 const plan=JSON.parse(exact(path.join(controls,'alias-plan.json'),131072,planSha));
 const placementPath=path.join(controls,'placement-host.cjs');
 exact(placementPath,131072,placementSha);
 const placement=require(placementPath);
 // Prove the preregistered plan is derived from exactly the pinned layout. build() is data-only.
 need(JSON.stringify(build(layout,placement))===JSON.stringify(plan),'HOST_PLAN');
 const graph=placement.plan(layout), allEdges=new Map();
 for(const root of graph.roots.values())for(const e of root.edges)allEdges.set(root.target+'/node_modules/'+e.alias,e.target);
 need(allEdges.size===3908&&graph.roots.size===873,'HOST_GRAPH');
 const rows=new Map(),edges=new Map();
 function exactRow(rel){
  const k=key(rel);need(!allEdges.has(k),'HOST_ROW_LINK');
  if(rows.has(k))return rows.get(k);
  const a=ordinary(path.join(slot,...k.split('/')));
  const row={path:k,...a};rows.set(k,row);return row;
 }
 function ancestors(rel){
  const c=rel.split('/');let a='';
  for(const name of c){a=a?a+'/'+name:name;need(exactRow(a).kind==='directory','HOST_ANCESTOR');}
 }
 function targetEdge(rel){
  const dst=allEdges.get(rel);need(dst,'HOST_UNKNOWN_EDGE');
  ancestors(rel.slice(0,rel.lastIndexOf('/')));ancestors(dst);
  const src=path.join(slot,...rel.split('/')),target=path.join(slot,...dst.split('/'));
  const st=fs.lstatSync(src,{bigint:true});
  need(st.isSymbolicLink()&&st.ino!==0n,'HOST_EDGE_TYPE');
  let linked=fs.readlinkSync(src,'utf8');
  if(linked.startsWith('\\\\?\\')||linked.startsWith('\\??\\'))linked=linked.slice(4);
  need(linked===target&&fs.realpathSync(src)===target&&fs.realpathSync.native(src)===target,'HOST_EDGE_TARGET');
  const current=fs.statSync(src,{bigint:true}),want=fs.lstatSync(target,{bigint:true});
  need(current.isDirectory()&&current.ino!==0n&&current.dev===want.dev&&current.ino===want.ino,'HOST_EDGE_IDENTITY');
  const row={path:rel,target:dst,identity:[String(st.dev),String(st.ino)],targetIdentity:[String(want.dev),String(want.ino)]};
  if(edges.has(rel))need(JSON.stringify(edges.get(rel))===JSON.stringify(row),'HOST_EDGE_DRIFT');
  else edges.set(rel,row);
 }
 const expectedMissing=[];
 for(const w of plan.witnesses){
  for(const link of w.hops)targetEdge(link);
  const canonical=w.physical, logical=w.logical;
  ancestors(canonical.slice(0,canonical.lastIndexOf('/')));
  const cp=path.join(slot,...canonical.split('/')),lp=path.join(slot,...logical.split('/'));
  if(w.terminal==='MISSING_TO_PROVE'){
   for(const at of [lp,cp]){absent(()=>fs.lstatSync(at));absent(()=>fs.realpathSync(at));absent(()=>fs.realpathSync.native(at));}
   rows.set(canonical,{path:canonical,kind:'missing',identity:null,stamp:null});expectedMissing.push(canonical);
  }else{
   const row=exactRow(canonical),st=fs.statSync(lp,{bigint:true});
   need(row.kind==='file'&&st.isFile()&&String(st.dev)===row.identity[0]&&String(st.ino)===row.identity[1]&&
     fs.realpathSync(lp)===cp&&fs.realpathSync.native(lp)===cp,'HOST_STOCK_MISMATCH');
  }
 }
 const ordinaryRows=[...rows.values()].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const edgeRows=[...edges.values()].sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 const walker=createWalker({ordinary:ordinaryRows,edges:edgeRows,verifyOrdinary:()=>true,verifyEdge:()=>true,verifyAbsent:()=>true});
 for(const w of plan.witnesses){const result=walker.walk(w.logical);need(result.physical===w.physical&&
 JSON.stringify(result.hops)===JSON.stringify(w.hops)&&result.terminal===(w.terminal==='MISSING_TO_PROVE'?'MISSING':'FILE'),'HOST_WALK_MISMATCH');}
 need(ordinaryRows.length<=256&&edgeRows.length<=32&&expectedMissing.length===1,'HOST_MAP_BOUND');
 const output=Buffer.from(JSON.stringify({version:1,tag:tag[1],planSha,ordinary:ordinaryRows,edges:edgeRows,witnesses:plan.witnesses})+'\n');
 need(output.length<=131072,'HOST_MAP_SIZE');
 const file=path.join(slot,'alias-witness-map.json');
 if(mode==='seal')fs.writeFileSync(file,output,{flag:'wx'});
 need(ordinary(file).kind==='file'&&fs.readFileSync(file).equals(output),'HOST_MAP_READBACK');
 console.log('PUBLIC_ALIAS_MAP_V1:'+JSON.stringify({mode,mapSha:sha(output),rows:ordinaryRows.length,edges:edgeRows.length,witnesses:plan.witnesses.length}));
}
try{main()}catch(e){console.log('PUBLIC_ALIAS_MAP_FAILED_V1:'+(/^HOST_[A-Z_]+$/.test(e?.message)?e.message:'HOST_CHECK_FAILED'));process.exitCode=1;}
