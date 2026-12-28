'use strict';
// Public compiler transport: owned regular file FDs; no named pipes, NUL or inherited runner handles.
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),cp=require('node:child_process');const guard=require('./path-guard.cjs');
const cleanCode=e=>typeof e?.code==='string'&&/^[A-Z_]{1,40}$/.test(e.code)?e.code:'PROCESS_ERROR';
function regular(file,limit){
 const st=fs.lstatSync(file);
 if(!st.isFile()||st.isSymbolicLink()||st.size>limit)throw Error('OUTPUT_LIMIT');
 return fs.readFileSync(file,'utf8');
}
async function runOwned(exe,args,{cwd,env=process.env,timeout=300000,maxBuffer=1024*1024}={}){
 if(!Number.isInteger(timeout)||timeout<1||timeout>1200000||!Number.isInteger(maxBuffer)||maxBuffer<1||maxBuffer>1024*1024)throw Error('BOUNDS');
 const temp=guard.ordinaryRoot(os.tmpdir());
 const dir=fs.mkdtempSync(path.join(temp,'public-cli-stdio-'));
 const relative=path.relative(temp,dir);
 if(!/^public-cli-stdio-[A-Za-z0-9]{6}$/.test(relative)||!guard.same(guard.ordinaryDirectory(temp,dir),dir))throw Error('STDIO_SLOT');
 const files=['in','out','err'].map(x=>path.join(dir,x)),fds=[];
 let child,ended=false,readback=false;
 try{
  for(const f of files)fds.push(fs.openSync(f,'wx+'));
  const r=await new Promise(resolve=>{
   let settled=false,terminating=false,reason=null,timer,grace,monitor;
   const complete=v=>{if(settled)return;settled=true;clearTimeout(timer);clearTimeout(grace);clearInterval(monitor);resolve(v);};
   try{
    child=cp.spawn(exe,args,{cwd,env,shell:false,windowsHide:true,stdio:fds});
    child.once('error',e=>complete({status:null,signal:null,error:{code:cleanCode(e)}}));
    child.once('close',(status,signal)=>{ended=true;complete({status,signal,error:reason?{code:reason}:null});});
    const stop=c=>{
      if(settled||terminating)return;terminating=true;reason=c;clearTimeout(timer);clearInterval(monitor);
      try{child.kill();}catch{}
      grace=setTimeout(()=>complete({status:null,signal:null,error:{code:c}}),2000);
    };
    timer=setTimeout(()=>stop('ETIMEDOUT'),timeout);
    monitor=setInterval(()=>{
      try{if(fs.statSync(files[1]).size>maxBuffer||fs.statSync(files[2]).size>maxBuffer)stop('MAX_BUFFER');}catch{stop('OUTPUT_READBACK');}
    },100);
   }catch(e){complete({status:null,signal:null,error:{code:cleanCode(e)}});}
  });
  while(fds.length)fs.closeSync(fds.pop());
  if(child&&!ended&&child.pid)return {status:null,signal:null,error:r.error||{code:'CHILD_NOT_CLOSED'},stdout:'',stderr:''};
  try{const stdout=regular(files[1],maxBuffer),stderr=regular(files[2],maxBuffer);readback=true;return {...r,stdout,stderr};}
  catch{return {...r,error:r.error||{code:'OUTPUT_LIMIT'},stdout:'',stderr:''};}
 } finally {
  while(fds.length)try{fs.closeSync(fds.pop());}catch{}
  if(!child||ended||!child.pid){
   for(const f of files){try{const st=fs.lstatSync(f);if(!st.isFile()||st.isSymbolicLink())throw Error('STDIO_TYPE');fs.unlinkSync(f);}catch(e){if(e.code!=='ENOENT')throw e;}}
   if(fs.readdirSync(dir).length!==0||!fs.lstatSync(dir).isDirectory()||fs.lstatSync(dir).isSymbolicLink())throw Error('STDIO_CLEANUP');fs.rmdirSync(dir);
  }
 }
}
module.exports={runOwned};
