'use strict';
// Public trusted driver. Runs only after the actual root/child AppContainer gate is verified.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const {runOwned}=require('./run-owned.cjs');
const guard=require('./path-guard.cjs');
const requiredFiles=['candidate-lock.yaml','compile.cjs','expected-output.json','hyperv-guest.ps1','layout.json','node.exe','placement.cjs','source-index.json','source.zip','template-index.json','templates.zip'];
const digest=/^[a-f0-9]{64}$/;
const lockSha='d4c6ce449fbcf1b88a0911a92f3ffda57205d4e899993cae42807a67c42ec03b';
const nodeSha='86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6';
const canon=x=>path.win32.resolve(x).toUpperCase();
const same=(a,b)=>canon(a)===canon(b);
const inside=(root,at)=>{const r=path.win32.relative(root,at);return r&&!path.win32.isAbsolute(r)&&r!=='..'&&!r.startsWith('..\\');};
function need(ok,tag){if(!ok)throw Error(tag);}
function regular(at,limit){
 const st=fs.lstatSync(at);need(st.isFile()&&!st.isSymbolicLink()&&st.size>0&&st.size<=limit,'PAYLOAD_FILE');return st;
}
function json(at,limit){regular(at,limit);return JSON.parse(fs.readFileSync(at,'utf8'));}
function hashFile(at){
 const fd=fs.openSync(at,'r'),h=crypto.createHash('sha256'),buf=Buffer.allocUnsafe(1024*1024);
 try{let n;while((n=fs.readSync(fd,buf,0,buf.length,null))>0)h.update(buf.subarray(0,n));return h.digest('hex');}
 finally{fs.closeSync(fd);}
}
function checkSealed(cfg){
 const mf=path.join(cfg.controls,'manifest.json');need(digest.test(cfg.compileManifest)&&hashFile(mf)===cfg.compileManifest,'MANIFEST_DIGEST');
 const index=json(mf,8192);need(Object.keys(index).length===requiredFiles.length,'MANIFEST_COUNT');
 for(const name of requiredFiles){
  const at=path.join(cfg.controls,name);
  need(Object.hasOwn(index,name)&&digest.test(index[name]),'MANIFEST_MEMBER');
  regular(at,2*1024**3);need(hashFile(at)===index[name],'PAYLOAD_DIGEST');
 }
 need(index['candidate-lock.yaml']===lockSha&&index['node.exe']===nodeSha&&hashFile(process.execPath)===nodeSha,'PIN');
 return index;
}
function exactSlot(cfg){
 need(/^public\.acfixture\.[a-f0-9]{32}$/.test(cfg.appContainerName),'PROFILE_TAG');
 const tag=cfg.appContainerName.slice('public.acfixture.'.length);
 const temp=path.join(cfg.redirectRoot,'Temp'),expected=path.join(temp,'cli-build-'+tag);
 need(same(os.tmpdir(),temp)&&same(cfg.compileSlot,expected)&&inside(cfg.allowed,expected),'SLOT');
 need(guard.same(guard.ordinaryDirectory(temp,expected),expected),'SLOT_TYPE');
 const source=path.join(expected,'source'),templates=path.join(expected,'templates');
 need(fs.lstatSync(source).isDirectory()&&!fs.lstatSync(source).isSymbolicLink()&&fs.lstatSync(templates).isDirectory()&&!fs.lstatSync(templates).isSymbolicLink(),'INPUT_DIRS');
 return expected;
}
function parseMarker(r,prefix){
 need(r.status===0&&!r.error&&!r.signal&&r.stderr===''&&r.stdout.startsWith(prefix)&&r.stdout.endsWith('\n')&&r.stdout.trimEnd().split(/\r?\n/).length===1,'BUILD_COMMAND');
 return JSON.parse(r.stdout.slice(prefix.length));
}
function validateCompile(r){
 const o=parseMarker(r,'PUBLIC_CLI_COMPILE_RESULT_V1:');
 need(o.contributors===56&&o.products===280&&o.cliProjects===89&&Object.keys(o).length===4
   &&o.bundles&&Object.keys(o.bundles).length===2&&digest.test(o.bundles['bin.js'])&&digest.test(o.bundles['profile-boot.js']),'COMPILE_ORACLE');
 return o;
}
function knownFailure(r){
 const line=String(r?.stdout||'').trim();
 const m=line.match(/^PUBLIC_CLI_COMPILE_FAILED_V1:(\{.{1,350}\})$/);
 if(m){try{const x=JSON.parse(m[1]);if(['ADMISSION','SOURCE','TOOLS','TYPERT','PRODUCTS','TSC','BUNDLE'].includes(x.phase)){
  return {phase:x.phase,exit:Number.isInteger(x.exit)&&x.exit>=0&&x.exit<256?x.exit:null,timeout:x.timeout===true,accessDenied:x.accessDenied===true,nativeCode:typeof x.nativeCode==='string'&&/^[A-Z_]{1,40}$/.test(x.nativeCode)?x.nativeCode:null,missingModule:x.missingModule===true,typertAnalysis:x.typertAnalysis===true,tsCodes:Array.isArray(x.tsCodes)?x.tsCodes.filter(y=>/^TS\d{4,5}$/.test(y)).slice(0,12):[]};
 }}catch{}}
 const p=line.match(/^PUBLIC_CLI_PLACEMENT_FAILED_V1:([A-Z_]{1,32})$/);
 return p?{placement:p[1]}:{exit:Number.isInteger(r?.status)&&r.status>=0&&r.status<256?r.status:null,error:typeof r?.error?.code==='string'&&/^[A-Z_]{1,40}$/.test(r.error.code)?r.error.code:null};
}
async function runBuild(cfg){
 let phase='PRECHECK',slot,layout;
 const out={nonce:cfg.nonce,phase,success:false,manifest:false,placement:null,compile:null,postManifest:false,failure:null};
 const output=path.join(cfg.allowed,'compile-result.json');
 const progress=phase=>fs.writeFileSync(path.join(cfg.allowed,'driver-stage-'+phase+'.json'),JSON.stringify({nonce:cfg.nonce,phase}),{flag:'wx'});
 try{
  need(process.version==='v24.22.3'&&process.platform==='win32'&&process.arch==='x64'&&cfg.nonce&&digest.test(cfg.nonce),'RUNTIME');
  need(fs.readFileSync(path.join(cfg.allowed,'release'),'utf8')==='synthetic-complete','NO_RELEASE');progress('PRECHECK');
  slot=exactSlot(cfg);checkSealed(cfg);out.manifest=true;
  layout=json(path.join(cfg.controls,'layout.json'),4*1024**2);
  need(layout.final_markdown_lock_sha256===lockSha&&Object.keys(layout.artifact_integrities).length===472&&hashFile(path.join(slot,'candidate-lock.yaml'))===lockSha,'LOCK');
  const admitted=json(path.join(cfg.controls,'placement-admitted.json'),8192);
  need(admitted.manifest===cfg.compileManifest&&admitted.mode==='create'&&admitted.placements===873&&admitted.templates===472&&admitted.edges===3908&&admitted.verifiedLinks===3908&&same(admitted.slot,slot),'PLACEMENT_ADMISSION');
  out.placement={placements:873,templates:472,edges:3908,verifiedLinks:3908};
  const env={...process.env,PUBLIC_CLI_GUEST_PREFLIGHT:'VERIFIED',NODE_DISABLE_COMPILE_CACHE:'1'};
  phase='COMPILE';progress(phase);
  const b=await runOwned(process.execPath,['--preserve-symlinks','--preserve-symlinks-main',path.join(cfg.controls,'compile-ac.cjs'),path.join(slot,'source'),path.join(cfg.controls,'source-index.json')],{cwd:slot,env,timeout:1200000,maxBuffer:1024*1024});
  try{out.compile=validateCompile(b);}catch(e){out.failure=knownFailure(b);throw e;}
  phase='POST_MANIFEST';progress(phase);checkSealed(cfg);out.postManifest=true;
  for(const [name,sha] of Object.entries(out.compile.bundles)){const at=guard.ordinaryFile(slot,path.join(slot,'source','apps','cli','lib',name));regular(at,64*1024**2);need(hashFile(at)===sha,'BUNDLE_READBACK');}
  phase='COMPLETE';progress(phase);out.success=true;
 }catch(e){
  out.error=typeof e.message==='string'&&/^[A-Z_]{1,40}$/.test(e.message)?e.message:'SYSTEM';
  // Host verifies and removes only admitted junctions after the exact Job has gone.
 }
 out.phase=phase;
 const tmp=output+'.tmp';fs.writeFileSync(tmp,JSON.stringify(out),{flag:'wx'});fs.renameSync(tmp,output);
 return out.success?0:87;
}
module.exports={runBuild};
