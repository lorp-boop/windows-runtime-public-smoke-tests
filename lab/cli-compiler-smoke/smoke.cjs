'use strict';
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {spawnSync}=require('node:child_process');
const {pathToFileURL}=require('node:url');
let active='startup';
const passed=[];
function check(x){if(!x)throw new Error('assertion');}
function step(id,fn){active=id;return Promise.resolve().then(fn).then(()=>passed.push(id));}
async function main(){
  check(process.platform==='win32'&&process.arch==='x64'&&process.version==='v24.22.3');
  check(!fs.existsSync(path.join(__dirname,'node_modules','dts-resolver')));
  const work=fs.mkdtempSync(path.join(os.tmpdir(),'public-compiler-'));
  fs.cpSync(path.join(__dirname,'fixture'),work,{recursive:true});
  const nm=path.join(__dirname,'node_modules');
  function run(tool,args,expected=0){
    const c=spawnSync(process.execPath,[path.join(nm,tool),...args],{cwd:work,encoding:'utf8',timeout:45000,maxBuffer:1048576,windowsHide:true});
    check(c.error===undefined&&c.signal===null&&(Array.isArray(expected)?expected.includes(c.status):c.status===expected));
    return c.stdout+c.stderr;
  }
  await step('B01',()=>{run('typescript/bin/tsc',['-b','tsconfig.json','--pretty','false']);});
  await step('B02',async()=>{
    const core=path.join(work,'core','lib','index.d.ts'),app=path.join(work,'app','lib','index.js');
    check(fs.existsSync(core)&&/export declare function sum\(a: number, b: number\): number;/.test(fs.readFileSync(core,'utf8')));
    const out=await import(pathToFileURL(app).href);
    check(out.answer===42&&out.label==='verified');
  });
  await step('B03',()=>{
    const msg=run('typescript/bin/tsc',['--ignoreConfig','--pretty','false','--noEmit','--types','node','--typeRoots',path.join(nm,'@types'),'negative.ts'],[1,2]);
    check(/TS2322/.test(msg)&&!fs.existsSync(path.join(work,'negative.js')));
  });
  await step('B04',()=>{
    const out=run('tsx/dist/cli.mjs',['tsx-fixture.ts']);
    check(out.trim()==='TSX_OK:42');
  });
  await step('B05',async()=>{
    run('tsdown/dist/run.mjs',['--config','tsdown.config.mjs']);
    const b=path.join(work,'bundle','main.js');
    check(fs.existsSync(b));
    const out=await import(pathToFileURL(b).href);
    check(out.answer===42&&out.label==='verified');
    check(!fs.existsSync(path.join(work,'bundle','main.d.ts')));
  });
  check(passed.join(',')==='B01,B02,B03,B04,B05');
  process.stdout.write('PUBLIC_COMPILER_RESULT_V1:'+JSON.stringify({passed})+'\n');
}
main().catch(()=>{process.stdout.write('PUBLIC_COMPILER_FAILED:'+active+'\n');process.exitCode=1;});
