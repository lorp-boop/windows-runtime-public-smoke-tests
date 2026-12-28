'use strict';
// Public trusted compatibility fixture only. No package or Harness code.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process'),crypto=require('node:crypto');
const guard=require('./path-guard.cjs');const {pathToFileURL}=require('node:url');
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
function cleanupFixture(slot){
 const fixture=path.join(slot,'junction-fixture');
 if(!fs.existsSync(fixture)){return true;}
 if(!inside(slot,fixture)||!safeDir(fixture))return false;
 const pairs=[['target-a','link-a','public-junction-a\n'],['target-b','link-b','public-junction-b\n']];
 for(const [tn,ln,marker] of pairs){
  const target=path.join(fixture,tn),link=path.join(fixture,ln);
  if(!inside(slot,target)||!inside(slot,link))return false;
  try{
   const st=fs.lstatSync(link);
   if(!st.isSymbolicLink()||!same(guard.checkJunction(slot,link,target),target)||!safeDir(target))return false;
   fs.unlinkSync(link);
   if(fs.existsSync(link)||!safeDir(target)||fs.readFileSync(path.join(target,'marker.txt'),'utf8')!==marker)return false;
  }catch(e){if(e.code!=='ENOENT')return false;}
  if(fs.existsSync(target)){
   if(!safeDir(target))return false;
   const names=fs.readdirSync(target);
   const expected={'marker.txt':marker,'module.cjs':'module.exports=42\n','module.mjs':'export const answer=42;\n'};
   if(names.length>3||names.some(n=>!Object.hasOwn(expected,n)))return false;
   for(const name of names){
    const f=path.join(target,name),st=fs.lstatSync(f);
    if(!st.isFile()||st.isSymbolicLink()||fs.readFileSync(f,'utf8')!==expected[name])return false;
    fs.unlinkSync(f);
   }
   fs.rmdirSync(target);
  }
 }
 if(fs.readdirSync(fixture).length!==0)return false;fs.rmdirSync(fixture);return true;
}
async function compatibility(cfg,role){
 const out={slot:false,defaultPipe:false,defaultPipeError:'not-run',ownedStdio:false,ownedStdioError:null,junctionProbe:false,junctionError:null,junctionModuleCjs:false,junctionModuleEsm:false,junctionModuleError:null,junctionCleanup:false,slotCleanup:false};
 let slot;
 const stage=tag=>{try{fs.writeFileSync(path.join(cfg.allowed,role+'.compat-stage'),tag,{flag:'w'});}catch{}};
 try{
  const temp=path.join(cfg.redirectRoot,'Temp');
  if(!same(os.tmpdir(),temp)||!safeDir(temp)||!inside(cfg.allowed,temp))return out;
  slot=path.join(temp,'cli-build-'+crypto.randomBytes(16).toString('hex'));
  if(!inside(temp,slot))return out;fs.mkdirSync(slot);out.slot=safeDir(slot);
  const marker='PUBLIC_AC_STDIO_FIXTURE_V1';
  const args=['-e','process.stdout.write("PUBLIC_AC_STDIO_FIXTURE_V1")'];
  // Do not exercise uncontained/default pipes again. Own file handles only, async bounded child control.
  stage('owned-stdio-start');
  try{
   const r=await runWithFiles(process.execPath,args,slot,process.env,slot,'stdio-fixture');
   out.ownedStdio=r.status===0&&r.stdout===marker&&r.stderr===''&&!r.error;
   out.ownedStdioError=r.error||(!out.ownedStdio?'unexpected-result':null);
  }catch(e){out.ownedStdioError=code(e);}
  stage('owned-stdio-end');
  if(out.ownedStdio){
   stage('junction-start');
   try{
    const pathCheck=(fn,p)=>{try{return {ok:same(fn(p),p),code:null};}catch(e){return {ok:false,code:code(e)};}};
    out.slotRealpath=pathCheck(fs.realpathSync,slot);out.slotNative=pathCheck(fs.realpathSync.native,slot);
    out.tempRealpath=pathCheck(fs.realpathSync,temp);out.tempNative=pathCheck(fs.realpathSync.native,temp);
    const env={...process.env,PUBLIC_CLI_GUEST_PREFLIGHT:'VERIFIED'};
    const r=await runWithFiles(process.execPath,['--preserve-symlinks','--preserve-symlinks-main',path.join(cfg.controls,'placement.cjs'),'probe',slot],slot,env,slot,'junction-fixture-run');
    out.junctionExit=Number.isInteger(r.status)&&r.status>=0&&r.status<256?r.status:null;
    out.junctionStderrClass=/EPERM|EACCES/i.test(r.stderr)?'permission':/ERR_MODULE_NOT_FOUND|MODULE_NOT_FOUND|Cannot find module/i.test(r.stderr)?'module':/SyntaxError/i.test(r.stderr)?'syntax':r.stderr?'other':'empty';
    const failedLine=r.stdout.split(/\r?\n/).find(x=>/^PUBLIC_CLI_PLACEMENT_FAILED_V1:[A-Z_]{1,32}$/.test(x));
    const diagLine=r.stdout.split(/\r?\n/).find(x=>/^PUBLIC_AC_JUNCTION_DIAG_V1:\{.*\}$/.test(x));
    out.junctionStdoutClass=/^PUBLIC_CLI_JUNCTIONS_V1:2\/2\s*$/.test(r.stdout)?'expected':failedLine?'placement-failed':r.stdout?'other':'empty';
    if(diagLine){try{out.junctionDiagnostic=JSON.parse(diagLine.slice('PUBLIC_AC_JUNCTION_DIAG_V1:'.length));}catch{}}

    out.junctionProbe=r.status===0&&r.stdout==='PUBLIC_CLI_JUNCTIONS_V1:2/2\n'&&r.stderr===''&&!r.error;
    out.junctionError=r.error||(!out.junctionProbe?(failedLine?.match(/^PUBLIC_CLI_PLACEMENT_FAILED_V1:([A-Z_]{1,32})$/)?.[1]||'unexpected-result'):null);
   }catch(e){out.junctionError=code(e);}
   if(out.junctionProbe){
    stage('junction-module-start');
    try{
     const fixture=path.join(slot,'junction-fixture');
     const link=path.join(fixture,'link-a'),target=path.join(fixture,'target-a');
     guard.checkJunction(slot,link,target);
     out.junctionModuleCjs=require(path.join(link,'module.cjs'))===42;
     out.junctionModuleEsm=(await import(pathToFileURL(path.join(link,'module.mjs')).href)).answer===42;
    }catch(e){out.junctionModuleError=code(e);}
    stage('junction-module-end');
   }
   stage('junction-end');
  }
 }catch(e){out.junctionError=code(e);}
 finally{
  stage('cleanup-start');
  if(slot&&fs.existsSync(slot)){
   try{out.junctionCleanup=cleanupFixture(slot);if(out.junctionCleanup&&fs.readdirSync(slot).length===0){fs.rmdirSync(slot);out.slotCleanup=!fs.existsSync(slot);}}catch{}
  }
 }
 stage('complete');
 return out;
}
module.exports={compatibility};
