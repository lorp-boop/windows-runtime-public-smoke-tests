'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const guard=require('./path-guard.cjs');
const {runOwned}=require('./run-owned.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const hash=/^[a-f0-9]{64}$/;
const phases=['MAP','IMPORT','LOCATE','DISCOVER','ANALYZE_GENERATE','WRITE'];
function need(v,c){if(!v)throw Error(c);}
async function runBuild(cfg) {
 const tag=/^public\.acfixture\.([a-f0-9]{32})$/.exec(cfg.appContainerName)?.[1];
 need(tag&&[cfg.nonce,cfg.aliasMapSha,cfg.fullMapSha].every(s=>hash.test(s))&&process.version==='v24.22.3'
  &&process.platform==='win32'&&process.arch==='x64'&&!process.env.NODE_OPTIONS&&!process.env.NODE_PATH,'TY_DRIVER_SCOPE');
 const release=guard.ordinaryFile(cfg.allowed,path.join(cfg.allowed,'release'));
 need(fs.readFileSync(release,'utf8')==='synthetic-complete','PRE_ADMISSION');
 const slot=guard.ordinaryDirectory(cfg.controls,path.join(cfg.controls,'cli-build-'+tag));
 need(guard.same(slot,cfg.compileSlot)&&sha(fs.readFileSync(process.execPath))===
  '86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6','TY_NODE_PIN');
 const temp=guard.ordinaryDirectory(cfg.allowed,path.join(cfg.redirectRoot,'Temp'));
 need(guard.same(temp,os.tmpdir()),'TEMP_SCOPE');
 const lane=path.join(temp,'typert-generation-'+tag);fs.mkdirSync(lane);
 const executable=guard.ordinaryFile(cfg.controls,path.join(cfg.controls,'typert-leaf.mjs'));
 const result=await runOwned(process.execPath,
  ['--preserve-symlinks','--preserve-symlinks-main','--max-old-space-size=4096',
   '--experimental-transform-types','--disable-warning=ExperimentalWarning',
   executable,slot,cfg.fullMapSha,cfg.aliasMapSha,cfg.nonce,temp],
  {cwd:lane,timeout:300000,maxBuffer:16384});
 if(result.error||result.signal||result.stdout!==''||result.stderr!==''||![0,41].includes(result.status)){
  let last='NONE';
  for(const name of phases){
   const f=path.join(lane,name+'.begin');
   if(!fs.existsSync(f))break;
   guard.ordinaryFile(temp,f);
   if(fs.lstatSync(f).size!==name.length||fs.readFileSync(f,'utf8')!==name)break;
   last=name;
  }
  const raw=result.error?.code||result.stderr.trim();
  const code=/^(?:TY|MAP)_[A-Z_]{1,48}$/.test(raw)||['ETIMEDOUT','EPERM','EACCES','ENOENT','MAX_BUFFER'].includes(raw)?raw:'TRANSPORT';
  fs.writeFileSync(path.join(cfg.allowed,'typert-generation-error.json'),
    JSON.stringify({nonce:cfg.nonce,mapSha:cfg.fullMapSha,phase:last,code}),{flag:'wx'});
  return 89;
 }
 const file=guard.ordinaryFile(cfg.allowed,path.join(cfg.allowed,'typert-generation-result.json'));
 need(fs.lstatSync(file).size<=4096,'TY_RECEIPT_BOUND');
 const obj=JSON.parse(fs.readFileSync(file,'utf8'));
 need(obj.scope==='TYPERT_GENERATION_ONLY'&&obj.nonce===cfg.nonce&&obj.mapSha===cfg.fullMapSha
  &&obj.outcome===(result.status===0?'GENERATED':'STOPPED'),'TY_RECEIPT');
 return 0;
}
module.exports={runBuild};
