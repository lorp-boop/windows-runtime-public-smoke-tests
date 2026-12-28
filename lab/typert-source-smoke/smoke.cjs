'use strict';
const fs=require('node:fs');const path=require('node:path');const crypto=require('node:crypto');const {spawnSync}=require('node:child_process');const {pathToFileURL}=require('node:url');
let active='startup';
function check(ok){if(!ok)throw new Error('invariant');}
function sha(p){return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');}
function walk(root,omit){
  const files=[];const pending=[root];
  while(pending.length){
    const dir=pending.pop();
    for(const entry of fs.readdirSync(dir,{withFileTypes:true})){
      const p=path.join(dir,entry.name);const rel=path.relative(root,p).split(path.sep).join('/');
      check(!entry.isSymbolicLink());
      if(omit&&rel==='node_modules')continue;
      if(entry.isDirectory())pending.push(p);
      else if(entry.isFile())files.push(rel);
      else throw new Error('unexpected filesystem member');
      check(files.length<35000);
    }
  }
  return files.sort();
}
function main(){
  check(process.platform==='win32'&&process.arch==='x64'&&process.version==='v24.22.3');
  const root=path.resolve(process.env.TYPERT_SOURCE||'');const temp=path.resolve(require('node:os').tmpdir());
  check(root.startsWith(temp+path.sep)&&path.basename(root)==='source');
  const original=JSON.parse(fs.readFileSync(path.join(__dirname,'source-index.json'),'utf8'));
  const outputs=JSON.parse(fs.readFileSync(path.join(__dirname,'expected-output.json'),'utf8'));
  const payloadIndex=JSON.parse(fs.readFileSync(path.join(__dirname,'manifest.json'),'utf8'));
  const modules=path.join(root,'node_modules');check(!fs.existsSync(modules));
  active='SOURCE';
  check(Object.keys(original).length===26549&&outputs.length===287);
  check(walk(root,true).join('\n')===Object.keys(original).sort().join('\n'));
  for(const [rel,meta] of Object.entries(original))check(fs.statSync(path.join(root,rel)).size===meta.size&&sha(path.join(root,rel))===meta.sha256);
  fs.cpSync(path.join(__dirname,'node_modules'),modules,{recursive:true,errorOnExist:true,force:false});
  const depEntries=Object.entries(payloadIndex).filter(([k])=>k.startsWith('node_modules/'));
  const verifyDeps=()=>{check(walk(modules,false).join('\n')===depEntries.map(([k])=>k.slice('node_modules/'.length)).sort().join('\n'));for(const [k,h] of depEntries)check(sha(path.join(root,k))===h);};
  verifyDeps();
  active='GEN';
  const moduleUrl=pathToFileURL(path.join(modules,'tsx','dist','esm','index.mjs')).href;
  const child=spawnSync(process.execPath,['--max-old-space-size=4096','--import',moduleUrl,path.join(root,'scripts','generate-typert.ts')],{cwd:root,encoding:'utf8',timeout:300000,maxBuffer:1048576,windowsHide:true});
  if(child.error){active=child.error.code==='ETIMEDOUT'?'TIMEOUT':'GEN';throw new Error('child failure');}
  if(child.status!==0){
    const d=(child.stdout||'')+(child.stderr||'');
    active=/ERR_MODULE_NOT_FOUND|Cannot find module|Cannot resolve/i.test(d)?'MISSING_EXEC_DEP':/heap out of memory/i.test(d)?'MEMORY':/TypertAnalysisError|generation failed|Typert analysis/i.test(d)?'ANALYSIS':'GEN';
    throw new Error('generator failed');
  }
  check(/wrote\s+58\s+Typert artifact\(s\)\s+for\s+58\s+package\(s\)/.test(child.stdout||''));
  active='OUTPUT';
  const actual=walk(root,true);
  check(actual.join('\n')===Object.keys(original).concat(outputs).sort().join('\n'));
  for(const [rel,meta] of Object.entries(original))check(fs.statSync(path.join(root,rel)).size===meta.size&&sha(path.join(root,rel))===meta.sha256);
  for(const rel of outputs){const s=fs.statSync(path.join(root,rel));check(s.isFile()&&s.size>0&&s.size<8*1024*1024);}
  verifyDeps();
  process.stdout.write('PUBLIC_TYPERT_RESULT_V1:'+JSON.stringify({packages:58,files:287,source_original:26549})+'\n');
}
try{main();}catch{process.stdout.write('PUBLIC_TYPERT_FAILED:'+active+'\n');process.exitCode=1;}
