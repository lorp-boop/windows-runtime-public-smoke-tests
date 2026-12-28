'use strict';
// Public trusted compatibility fixture only. No package or Harness code.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process'),crypto=require('node:crypto');
const {pathToFileURL}=require('node:url');
const knownErrors=new Set(['EACCES','EPERM','ENOENT','EEXIST','EINVAL','ETIMEDOUT','ENOSYS','ENOTSUP','ERR_CHILD_PROCESS_STDIO_MAXBUFFER','EISDIR','ENOTDIR','EBUSY']);
const code=e=>knownErrors.has(e?.code)?e.code:'other';
const canon=x=>path.win32.resolve(x).toUpperCase();
const same=(a,b)=>canon(a)===canon(b);
const inside=(root,at)=>{const r=path.win32.relative(root,at);return r&&!path.win32.isAbsolute(r)&&r!=='..'&&!r.startsWith('..\\');};
const safeDir=p=>{const s=fs.lstatSync(p);return s.isDirectory()&&!s.isSymbolicLink();};
const readBounded=p=>{const s=fs.lstatSync(p);if(!s.isFile()||s.isSymbolicLink()||s.size>4096)throw Error('RESULT_SHAPE');return fs.readFileSync(p,'utf8');};
async function runWithFiles(exe,args,cwd,env,slot,label){
 const files=['in','out','err'].map(x=>path.join(slot,label+'.'+x)),fds=[];
 let child,ended=false;
 try{
  for(const f of files)fds.push(fs.openSync(f,'wx+'));
  const r=await new Promise(resolve=>{
   let settled=false,terminating=false,terminationReason=null,timer,grace,monitor;
   const complete=v=>{if(settled)return;settled=true;clearTimeout(timer);clearTimeout(grace);clearInterval(monitor);resolve(v);};
   try{
    child=cp.spawn(exe,args,{cwd,env,windowsHide:true,stdio:fds});
    child.once('error',e=>complete({status:null,error:code(e)}));
    child.once('close',(status,signal)=>{ended=true;complete({status,signal,error:terminationReason});});
    const terminate=reason=>{
      if(settled||terminating)return;terminating=true;terminationReason=reason;clearTimeout(timer);clearInterval(monitor);
      try{child.kill();}catch{}
      grace=setTimeout(()=>complete({status:null,error:reason}),1500);
    };
    timer=setTimeout(()=>terminate('ETIMEDOUT'),10000);
    monitor=setInterval(()=>{
      try{if(fs.statSync(files[1]).size>4096||fs.statSync(files[2]).size>4096)terminate('output-limit');}catch{terminate('output-readback');}
    },100);
   }catch(e){complete({status:null,error:code(e)});}
  });
  while(fds.length)fs.closeSync(fds.pop());
  if(child&&!ended&&child.pid)return {status:null,error:r.error||'child-not-closed',stdout:'',stderr:''};
  return {status:r.status,error:r.error,stdout:readBounded(files[1]),stderr:readBounded(files[2])};
 } finally {
  while(fds.length)try{fs.closeSync(fds.pop());}catch{}
  // If a child hasn't closed, do not remove its handles/files or continue into another test.
  if(!child||ended||!child.pid){for(const f of files){try{const st=fs.lstatSync(f);if(st.isFile()&&!st.isSymbolicLink())fs.unlinkSync(f);}catch(e){if(e.code!=='ENOENT')throw e;}}}
 }
}
async function compatibility(cfg,role){
 const out={slot:false,defaultPipe:false,defaultPipeError:'not-run',ownedStdio:false,ownedStdioError:null,junctionProbe:false,junctionError:null,junctionModuleCjs:false,junctionModuleEsm:false,junctionModuleError:null,junctionWriteDenied:false,slotCleanup:false};
 let slot;
 const stage=tag=>{try{fs.writeFileSync(path.join(cfg.allowed,role+'.compat-stage'),tag,{flag:'w'});}catch{}};
 try{
  const temp=path.join(cfg.redirectRoot,'Temp');
  if(!same(os.tmpdir(),temp)||!safeDir(temp)||!inside(cfg.allowed,temp))return out;
  slot=path.join(temp,'cli-build-'+crypto.randomBytes(16).toString('hex'));
  if(!inside(temp,slot))return out;fs.mkdirSync(slot);out.slot=safeDir(slot);
  const marker='PUBLIC_AC_STDIO_FIXTURE_V1';
  const args=['-e','process.stdout.write("PUBLIC_AC_STDIO_FIXTURE_V1")'];
  stage('owned-stdio-start');
  try{
   const r=await runWithFiles(process.execPath,args,slot,process.env,slot,'stdio-fixture');
   out.ownedStdio=r.status===0&&r.stdout===marker&&r.stderr===''&&!r.error;
   out.ownedStdioError=r.error||(!out.ownedStdio?'unexpected-result':null);
  }catch(e){out.ownedStdioError=code(e);}
  stage('owned-stdio-end');
  if(out.ownedStdio){
   stage('host-junction-start');
   const moniker=cfg.appContainerName;
   if(!/^public\.acfixture\.[a-f0-9]{32}$/.test(moniker))throw Error('MONIKER');
   const tag=moniker.slice('public.acfixture.'.length);
   const base=path.join(temp,'host-junctions-'+tag);
   if(!same(base,cfg.junctionBase)||!inside(cfg.allowed,base)||!safeDir(base)||!['parent','child'].includes(role))throw Error('JUNCTION_SCOPE');
   const roleDir=path.join(base,role);
   if(!safeDir(roleDir))throw Error('JUNCTION_ROLE');
   let read=true,cjs=true,esm=true,denied=true;
   for(const label of ['a','b']){
    const target=path.join(roleDir,'target-'+label),link=path.join(roleDir,'link-'+label);
    const targetMarker=path.join(target,'marker.txt'),linkMarker=path.join(link,'marker.txt');
    if(!inside(roleDir,target)||!inside(roleDir,link)||!safeDir(target))throw Error('JUNCTION_SLOTS');
    const expected='public-host-junction-'+role+'-'+label;
    try{
     const x=fs.statSync(linkMarker,{bigint:true}),y=fs.lstatSync(targetMarker,{bigint:true});
     read=read&&x.isFile()&&y.isFile()&&x.ino!==0n&&x.dev===y.dev&&x.ino===y.ino&&fs.readFileSync(linkMarker,'utf8')===expected&&fs.readFileSync(targetMarker,'utf8')===expected;
    }catch(e){read=false;out.junctionError=code(e);}
    try{cjs=cjs&&require(path.join(link,'module.cjs'))===42;}catch(e){cjs=false;out.junctionModuleError=code(e);}
    try{esm=esm&&(await import(pathToFileURL(path.join(link,'module.mjs')).href)).answer===42;}catch(e){esm=false;out.junctionModuleError=code(e);}
    try{fs.writeFileSync(linkMarker,'forbidden-synthetic-write');denied=false;}
    catch(e){denied=denied&&['EACCES','EPERM'].includes(e.code);}
   }
   out.junctionProbe=read;out.junctionModuleCjs=cjs;out.junctionModuleEsm=esm;out.junctionWriteDenied=denied;
   stage('host-junction-end');
  }
 }catch(e){out.junctionError=code(e);}
 finally{
  stage('cleanup-start');
  if(slot&&fs.existsSync(slot)){
   try{if(safeDir(slot)&&fs.readdirSync(slot).length===0){fs.rmdirSync(slot);out.slotCleanup=!fs.existsSync(slot);}}catch{}
  }
 }
 stage('complete');
 return out;
}
module.exports={compatibility};
