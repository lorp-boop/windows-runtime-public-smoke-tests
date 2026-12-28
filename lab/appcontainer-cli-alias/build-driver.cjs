'use strict';
const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
const guard=require('./path-guard.cjs');const {runOwned}=require('./run-owned.cjs');
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const need=(v,c)=>{if(!v)throw Error(c);};
async function runBuild(cfg){
 const tag=/^public\.acfixture\.([a-f0-9]{32})$/.exec(cfg.appContainerName)?.[1];
 need(tag&&/^[a-f0-9]{64}$/.test(cfg.nonce)&&/^[a-f0-9]{64}$/.test(cfg.aliasMapSha)&&process.version==='v24.22.3'&&
 process.platform==='win32'&&process.arch==='x64'&&!process.env.NODE_OPTIONS&&!process.env.NODE_PATH,'ALIAS_SCOPE');
 const release=guard.ordinaryFile(cfg.allowed,path.join(cfg.allowed,'release'));
 need(fs.readFileSync(release,'utf8')==='synthetic-complete','PRE_ADMISSION');
 const slot=guard.ordinaryDirectory(cfg.controls,path.join(cfg.controls,'cli-build-'+tag));
 need(guard.same(slot,cfg.compileSlot)&&sha(fs.readFileSync(process.execPath))==='86fc4785327db5f5c7558dc6156c543b433c313e813a222e088086222ab4afa6','ALIAS_NODE_PIN');
 const map=guard.ordinaryFile(slot,path.join(slot,'alias-witness-map.json'));
 need(fs.lstatSync(map).size<=131072&&sha(fs.readFileSync(map))===cfg.aliasMapSha,'ALIAS_MAP_SEAL');
 const temp=guard.ordinaryDirectory(cfg.allowed,path.join(cfg.redirectRoot,'Temp'));need(guard.same(temp,os.tmpdir()),'TEMP_SCOPE');
 const cwd=path.join(temp,'alias-witness-lane-'+tag);fs.mkdirSync(cwd);
 const fixture=guard.ordinaryFile(cfg.controls,path.join(cfg.controls,'alias-witness-leaf.cjs'));
 const output=path.join(cfg.allowed,'alias-witness-result.json');
 const result=await runOwned(process.execPath,['--preserve-symlinks','--preserve-symlinks-main',fixture,slot,cfg.aliasMapSha,cfg.nonce,output],
 {cwd,timeout:30000,maxBuffer:16384});
 if(result.status!==0||result.error||result.signal||result.stdout!==''||result.stderr!==''){
  const code=result.error?.code||result.stderr.trim();
  if(/^(?:MAP|HOST|WITNESS|ALIAS)_[A-Z_]{1,48}$/.test(code)||['ETIMEDOUT','EPERM','EACCES','ENOENT','MAX_BUFFER'].includes(code))
   fs.writeFileSync(path.join(cfg.allowed,'alias-witness-error.json'),JSON.stringify({nonce:cfg.nonce,code,scope:'ALIAS_EQUIVALENCE_ONLY'}),{flag:'wx'});
  return 89;
 }
 const r=guard.ordinaryFile(cfg.allowed,output);
 need(fs.lstatSync(r).size<=8192,'ALIAS_RECEIPT_BOUND');
 const obj=JSON.parse(fs.readFileSync(r,'utf8'));need(obj.nonce===cfg.nonce&&obj.mapSha===cfg.aliasMapSha&&obj.runtimeAdmission===false,'ALIAS_RECEIPT');
 return 0;
}
module.exports={runBuild};
