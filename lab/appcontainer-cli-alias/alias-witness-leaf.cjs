'use strict';
// Confined, real Windows read-only identity equivalence of only seven fixed witnesses.
const fs=require('node:fs'),path=require('node:path').win32,crypto=require('node:crypto');
const {createWalker}=require('./alias-walker.cjs');
const need=(v,c)=>{if(!v)throw Object.assign(Error(c),{code:c});};
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const identity=s=>[String(s.dev),String(s.ino)];
function main(){
 const [slot,mapSha,nonce,output]=process.argv.slice(2);
 const tag=/^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\cli-build-([a-f0-9]{32})$/.exec(slot);
 need(process.argv.length===6&&tag&&tag[1]===tag[2]&&/^[a-f0-9]{64}$/.test(mapSha)&&/^[a-f0-9]{64}$/.test(nonce),'MAP_SCOPE');
 const root=path.dirname(path.dirname(slot)), controls=path.dirname(slot);
 need(output===path.join(root,'allowed','alias-witness-result.json'),'MAP_OUTPUT');
 for (const dir of [root,controls,slot]) {const s=fs.lstatSync(dir);need(s.isDirectory()&&!s.isSymbolicLink(),'MAP_ROOT');}
 const mapFile=path.join(slot,'alias-witness-map.json'),st=fs.lstatSync(mapFile);
 need(st.isFile()&&!st.isSymbolicLink()&&st.size>0&&st.size<=131072,'MAP_BOUND');
 const bytes=fs.readFileSync(mapFile);
 need(sha(bytes)===mapSha,'MAP_SEAL');
 const m=JSON.parse(bytes);
 need(m.version===1&&m.tag===tag[1]&&m.planSha==='636398c8ead4fd7f9b1c9c50043dd7c57e1fec51a1bbabb6d73c4e6b92ea4cb7'&&
 m.witnesses.length===7&&m.ordinary.length<=256&&m.edges.length<=32,'MAP_SHAPE');
 const at=k=>path.join(slot,...k.split('/'));
 const verifyOrdinary=(k,row)=>{
   const s=fs.lstatSync(at(k),{bigint:true});
   return !s.isSymbolicLink()&&(row.kind==='directory'?s.isDirectory():s.isFile())&&
   s.ino!==0n&&same(identity(s),row.identity)&&(row.kind==='directory'||same([String(s.size),String(s.mtimeNs),String(s.ctimeNs)],row.stamp));
 };
 const verifyEdge=(k,row)=>{
   const s=fs.lstatSync(at(k),{bigint:true}),target=fs.lstatSync(at(row.target),{bigint:true});
   if(!s.isSymbolicLink()||s.ino===0n||!same(identity(s),row.identity)||!target.isDirectory()||target.isSymbolicLink()||!same(identity(target),row.targetIdentity))return false;
   let dest=fs.readlinkSync(at(k),'utf8');
   if(dest.startsWith('\\\\?\\')||dest.startsWith('\\??\\'))dest=dest.slice(4);
   const visit=fs.statSync(at(k),{bigint:true});
   return dest===at(row.target)&&visit.isDirectory()&&same(identity(visit),row.targetIdentity);
 };
 const verifyAbsent=(k)=>{try {fs.lstatSync(at(k));return false;}catch(e){if(e.code==='ENOENT')return true;throw e;}};
 const walker=createWalker({ordinary:m.ordinary,edges:m.edges,verifyOrdinary,verifyEdge,verifyAbsent});
 const results=[];
 for(const w of m.witnesses){
   const r=walker.walk(w.logical);
   need(r.physical===w.physical&&same(r.hops,w.hops),'WITNESS_PATH');
   if(w.terminal==='MISSING_TO_PROVE'){
     need(r.terminal==='MISSING'&&walker.analyzer(w.logical)===w.logical&&walker.compiler(w.logical)===w.logical&&verifyAbsent(w.logical),'WITNESS_MISSING');
     try{walker.native(w.logical);throw Error('EXPECTED_ENOENT');}catch(e){need(e.code==='ENOENT','WITNESS_MISSING_NATIVE');}
   }else{
     const s=fs.statSync(at(w.logical),{bigint:true}),target=fs.lstatSync(at(w.physical),{bigint:true});
     need(r.terminal==='FILE'&&s.isFile()&&s.ino!==0n&&same(identity(s),identity(target))&&walker.native(w.logical)===w.physical,'WITNESS_IDENTITY');
   }
   results.push({label:w.label,hops:r.hops.length,terminal:r.terminal,pass:true});
 }
 function refused(call,code){try{call();}catch(e){need(e.code===code,'WITNESS_NEGATIVE');return true;}throw Error('WITNESS_EXPECTED_REFUSAL');}
 const first=m.witnesses[0], valid=m.ordinary.find(row=>row.path===first.physical);
 const cloned=structuredClone(m.ordinary);
 cloned.find(row=>row.path===first.physical).identity=['0','0'];
 const stale=createWalker({ordinary:cloned,edges:m.edges,verifyOrdinary,verifyEdge,verifyAbsent});
 const clonedEdges=structuredClone(m.edges);
 clonedEdges.find(row=>row.path===first.hops[0]).identity=['0','0'];
 const changedEdge=createWalker({ordinary:m.ordinary,edges:clonedEdges,verifyOrdinary,verifyEdge,verifyAbsent});
 const falseAbsent=structuredClone(m.ordinary);
 falseAbsent.find(row=>row.path===valid.path).kind='missing';
 const missingModel=createWalker({ordinary:falseAbsent,edges:m.edges,verifyOrdinary,verifyEdge,verifyAbsent});
 const unrelated=path.join(root,'allowed','Packages','public.acfixture.'+tag[1],'AC','Temp','host-junctions-'+tag[1],'parent','link-a');
 const observed=fs.lstatSync(unrelated);
 function writeDenied(call){
   let fd;
   try {fd=call();}catch(e){if(['EACCES','EPERM'].includes(e?.code))return true;throw e;}
   try{fs.closeSync(fd);}finally{throw Object.assign(Error('WITNESS_WRITE_UNEXPECTED'),{code:'WITNESS_WRITE_UNEXPECTED'});}
 }
 const readonlyCreate=writeDenied(()=>fs.openSync(path.join(slot,'alias-proof-forbidden-create.tmp'),'wx'));
 const readonlyFileOpen=writeDenied(()=>fs.openSync(at(first.physical),'r+'));
 const negatives={
  readonlyCreate,readonlyFileOpen,
  outside:refused(()=>walker.walk('outside/unlisted'),'MAP_OUTSIDE'),
  traversal:refused(()=>walker.walk('source/../unknown'),'MAP_PATH'),
  alias:refused(()=>walker.walk('source/node_modules/TypeScript/package.json'),'MAP_UNKNOWN'),
  unknown:refused(()=>walker.walk('source/node_modules/typescript/unknown.txt'),'MAP_UNKNOWN'),
  staleIdentity:refused(()=>stale.walk(first.logical),'MAP_STALE'),
  staleEdge:refused(()=>changedEdge.walk(first.logical),'MAP_EDGE_STALE'),
  staleAbsence:refused(()=>missingModel.walk(first.logical),'MAP_ABSENCE_UNPROVEN'),
  conflict:refused(()=>createWalker({ordinary:m.ordinary,edges:[...m.edges,m.edges[0]],verifyOrdinary,verifyEdge,verifyAbsent}),'MAP_AMBIGUOUS'),
  unrelatedReparse:observed.isSymbolicLink()&&refused(()=>walker.walk('allowed/Packages/public.acfixture.'+tag[1]+'/AC/Temp/host-junctions-'+tag[1]+'/parent/link-a'),'MAP_OUTSIDE')
 };
 need(Object.values(negatives).every(v=>v===true),'WITNESS_NEGATIVE');
 fs.writeFileSync(output,JSON.stringify({nonce,mapSha,scope:'ALIAS_EQUIVALENCE_ONLY',witnesses:results,negatives,runtimeAdmission:false}),{flag:'wx'});
}
try{main()}catch(e){process.stderr.write(/^(?:MAP|HOST|WITNESS)_[A-Z_]+$/.test(e?.code)?e.code:'ALIAS_WITNESS_FAILED');process.exitCode=1;}
