'use strict';
// Public trusted compatibility fixture only. No package or Harness code.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process'),crypto=require('node:crypto');
const knownErrors=new Set(['EACCES','EPERM','ENOENT','EEXIST','EINVAL','ETIMEDOUT','ENOSYS','ENOTSUP','ERR_CHILD_PROCESS_STDIO_MAXBUFFER','EISDIR','ENOTDIR','EBUSY']);
const code=e=>knownErrors.has(e?.code)?e.code:'other';
const canon=x=>path.win32.resolve(x).toUpperCase();
const same=(a,b)=>canon(a)===canon(b);
const inside=(root,at)=>{const r=path.win32.relative(root,at);return r&&!path.win32.isAbsolute(r)&&r!=='..'&&!r.startsWith('..\\');};
const safeDir=p=>{const s=fs.lstatSync(p);return s.isDirectory()&&!s.isSymbolicLink();};
const readBounded=p=>{const s=fs.lstatSync(p);if(!s.isFile()||s.isSymbolicLink()||s.size>4096)throw Error('RESULT_SHAPE');return fs.readFileSync(p,'utf8');};
function runWithFiles(exe,args,cwd,env,slot,label){
 const files=['in','out','err'].map(x=>path.join(slot,label+'.'+x)),fds=[];
 try{
  for(const f of files)fds.push(fs.openSync(f,'wx+'));
  const r=cp.spawnSync(exe,args,{cwd,env,timeout:12000,windowsHide:true,stdio:fds});
  while(fds.length)fs.closeSync(fds.pop());
  return {status:r.status,error:r.error?code(r.error):null,stdout:readBounded(files[1]),stderr:readBounded(files[2])};
 } finally {
  while(fds.length)try{fs.closeSync(fds.pop());}catch{}
  for(const f of files){try{const st=fs.lstatSync(f);if(st.isFile()&&!st.isSymbolicLink())fs.unlinkSync(f);}catch(e){if(e.code!=='ENOENT')throw e;}}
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
   if(!st.isSymbolicLink()||!same(fs.realpathSync(link),target)||!safeDir(target))return false;
   fs.unlinkSync(link);
   if(fs.existsSync(link)||!safeDir(target)||fs.readFileSync(path.join(target,'marker.txt'),'utf8')!==marker)return false;
  }catch(e){if(e.code!=='ENOENT')return false;}
  if(fs.existsSync(target)){
   if(!safeDir(target))return false;
   const names=fs.readdirSync(target);
   if(names.length>1||(names.length===1&&names[0]!=='marker.txt'))return false;
   if(names.length===1){
    const f=path.join(target,'marker.txt'),st=fs.lstatSync(f);
    if(!st.isFile()||st.isSymbolicLink()||fs.readFileSync(f,'utf8')!==marker)return false;
    fs.unlinkSync(f);
   }
   fs.rmdirSync(target);
  }
 }
 if(fs.readdirSync(fixture).length!==0)return false;fs.rmdirSync(fixture);return true;
}
function compatibility(cfg,role){
 const out={slot:false,defaultPipe:false,defaultPipeError:null,ownedStdio:false,ownedStdioError:null,junctionProbe:false,junctionError:null,junctionCleanup:false,slotCleanup:false};
 let slot;
 try{
  const temp=path.join(cfg.redirectRoot,'Temp');
  if(!same(os.tmpdir(),temp)||!safeDir(temp)||!inside(cfg.allowed,temp))return out;
  slot=path.join(temp,'cli-build-'+crypto.randomBytes(16).toString('hex'));
  if(!inside(temp,slot))return out;fs.mkdirSync(slot);out.slot=safeDir(slot);
  const marker='PUBLIC_AC_STDIO_FIXTURE_V1';
  const args=['-e','process.stdout.write("PUBLIC_AC_STDIO_FIXTURE_V1")'];
  // Default pipes diagnostic only. Failure cannot authorize relaxed access; the owned-FD path is separately tested.
  try{
   const r=cp.spawnSync(process.execPath,args,{cwd:slot,env:process.env,timeout:8000,windowsHide:true,encoding:'utf8',maxBuffer:4096,stdio:['pipe','pipe','pipe']});
   out.defaultPipe=r.status===0&&r.stdout===marker&&!r.stderr&&!r.error;
   out.defaultPipeError=r.error?code(r.error):out.defaultPipe?null:'unexpected-result';
  }catch(e){out.defaultPipeError=code(e);}
  try{
   const r=runWithFiles(process.execPath,args,slot,process.env,slot,'stdio-fixture');
   out.ownedStdio=r.status===0&&r.stdout===marker&&r.stderr===''&&!r.error;
   out.ownedStdioError=r.error||(!out.ownedStdio?'unexpected-result':null);
  }catch(e){out.ownedStdioError=code(e);}
  if(out.ownedStdio){
   try{
    const env={...process.env,PUBLIC_CLI_GUEST_PREFLIGHT:'VERIFIED'};
    const r=runWithFiles(process.execPath,[path.join(cfg.controls,'placement.cjs'),'probe',slot],slot,env,slot,'junction-fixture-run');
    out.junctionProbe=r.status===0&&r.stdout==='PUBLIC_CLI_JUNCTIONS_V1:2/2\n'&&r.stderr===''&&!r.error;
    out.junctionError=r.error||(!out.junctionProbe?(r.stdout.trim().match(/^PUBLIC_CLI_PLACEMENT_FAILED_V1:([A-Z_]{1,32})$/)?.[1]||'unexpected-result'):null);
   }catch(e){out.junctionError=code(e);}
  }
 }catch(e){out.junctionError=code(e);}
 finally{
  if(slot&&fs.existsSync(slot)){
   try{out.junctionCleanup=cleanupFixture(slot);if(out.junctionCleanup&&fs.readdirSync(slot).length===0){fs.rmdirSync(slot);out.slotCleanup=!fs.existsSync(slot);}}catch{}
  }
 }
 return out;
}
module.exports={compatibility};
