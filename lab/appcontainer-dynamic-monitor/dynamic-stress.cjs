'use strict';
// Entirely synthetic public four-member and churn monitor test; no dependency or Harness execution.
const cp=require('node:child_process'),fs=require('node:fs'),path=require('node:path');
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
function launch(script){
 const child=cp.spawn(process.execPath,['--preserve-symlinks','--preserve-symlinks-main','-e',script],{cwd:process.cwd(),env:process.env,windowsHide:true,stdio:[0,1,2]});
 const result=new Promise(resolve=>{child.once('error',()=>resolve(false));child.once('exit',(c,s)=>resolve(c===0&&!s));});
 return {child,result};
}
async function runStress(cfg){
 const a=launch('setTimeout(()=>{},102000)'),b=launch('setTimeout(()=>{},101000)');
 let rounds=0;for(let i=0;i<24;i++){const c=launch('setTimeout(()=>{},180)');if(!await c.result)return 86;rounds++;await sleep(3900);}
 const [x,y]=await Promise.all([a.result,b.result]);
 const success=x&&y&&rounds===24;
 const result={nonce:cfg.nonce,success,rounds,longChild:x&&y};
 const f=path.join(cfg.allowed,'dynamic-stress-result.json');fs.writeFileSync(f+'.tmp',JSON.stringify(result),{flag:'wx'});fs.renameSync(f+'.tmp',f);
 return success?0:85;
}
module.exports={runStress};
