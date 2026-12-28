import fs from 'node:fs';
import { win32 as path } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { performance } from 'node:perf_hooks';

const LAYOUT='9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d';
const FILES=['typert.host.js','typert.host.d.ts','typert.remote-client.js',
  'typert.remote-client.d.ts','typert.remote-client.d.ts.map'];
const sha=b=>createHash('sha256').update(b).digest('hex');
function need(v,code){if(!v)throw Object.assign(Error(code),{code});}
function sameSet(a,b){return a.size===b.size&&[...a].every(item=>b.has(item));}
function plain(dir){
 const st=fs.lstatSync(dir);
 need(st.isDirectory()&&!st.isSymbolicLink(),'TY_PATH');
}
function read(file,limit,hash){
 const st=fs.lstatSync(file);
 need(st.isFile()&&!st.isSymbolicLink()&&st.size>0&&st.size<=limit,'TY_FILE');
 const raw=fs.readFileSync(file);
 need(raw.length===st.size&&sha(raw)===hash,'TY_DIGEST');
 return JSON.parse(raw);
}

export function expectedRoots(layout, discovered) {
 const roots=new Set(layout.typert_contributor_paths), names=new Map();
 need(roots.size===56&&discovered.length===56,'TY_DISCOVER_COUNT');
 for(const item of discovered){
  need(roots.has(item.root)&&!names.has(item.root)&&typeof item.package==='string'
    &&Array.isArray(item.faces)&&item.faces.join(',')==='host','TY_DISCOVER_PATH');
  names.set(item.root,item.package);
 }
 return names;
}

export function artifactDigests(layout, names, artifacts) {
 const expected=new Set(layout.expected_products);
 need(expected.size===280&&artifacts.length===56,'TY_ARTIFACT_COUNT');
 const files=new Map(), seen=new Set();
 for(const a of artifacts){
  need(names.get(a.packageRoot)===a.package&&typeof a.package==='string'&&a.face==='host'
    &&!seen.has(a.packageRoot)&&a.remote&&typeof a.remote==='object','TY_ARTIFACT_ORIGIN');
  seen.add(a.packageRoot);
  const items=[a.js,a.dts,a.remote.js,a.remote.dts,a.remote.dtsMap];
  for(let i=0;i<FILES.length;i++){
   const rel=a.packageRoot+'/lib/'+FILES[i], body=items[i];
   need(expected.has(rel)&&!files.has(rel)&&typeof body==='string','TY_ARTIFACT_PATH');
   const bytes=Buffer.from(body,'utf8');
   need(bytes.length>0&&bytes.length<=8*1024*1024,'TY_ARTIFACT_SIZE');
   if(i===4){
    let map;
    try{map=JSON.parse(body);}catch{need(false,'TY_ARTIFACT_MAP');}
    need(map.version===3&&Array.isArray(map.sources)&&typeof map.mappings==='string','TY_ARTIFACT_MAP');
   }
   files.set(rel,{bytes:bytes.length,sha256:sha(bytes)});
  }
 }
 need(sameSet(new Set(files.keys()),expected),'TY_ARTIFACT_SET');
 return Object.fromEntries([...files.entries()].sort(([a],[b])=>a<b?-1:a>b?1:0));
}

function errorCode(error){
 const tagged=/^(?:TY|MAP)_[A-Z_]{1,48}$/;
 const allowed=new Set(['EPERM','EACCES','ENOENT','ENOTDIR','EISDIR','ERR_MODULE_NOT_FOUND',
  'MODULE_NOT_FOUND','ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX','ERR_UNKNOWN_FILE_EXTENSION',
  'ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING','ERR_INVALID_PACKAGE_CONFIG']);
 return tagged.test(error?.code)||allowed.has(error?.code)?error.code:
  ['TypertAnalysisError','TypertEmitError'].includes(error?.name)?error.name:'OTHER';
}

async function main(){
 const [slot,sealedMap,witnessSha,nonce,temp]=process.argv.slice(2);
 const tag=/^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\cli-build-([a-f0-9]{32})$/.exec(slot);
 need(process.argv.length===7&&tag&&tag[1]===tag[2]&&[sealedMap,witnessSha,nonce].every(s=>/^[a-f0-9]{64}$/.test(s)),
  'TY_COMMAND_SCOPE');
 const controls=path.dirname(slot), root=path.dirname(controls), allowed=path.join(root,'allowed');
 const expectedTemp=path.join(allowed,'Packages','public.acfixture.'+tag[1],'AC','Temp');
 const lane=path.join(expectedTemp,'typert-generation-'+tag[1]), source=path.join(slot,'source');
 need(temp===expectedTemp&&process.cwd()===lane,'TY_LANE');
 for(const dir of [root,controls,slot,source,allowed,temp,lane])plain(dir);
 const resultPath=path.join(allowed,'typert-generation-result.json');
 const layout=read(path.join(controls,'layout.json'),4*1024*1024,LAYOUT);
 const witness=read(path.join(slot,'alias-witness-map.json'),131072,witnessSha);
 need(witness.tag===tag[1]&&witness.witnesses?.length===7,'TY_WITNESS_SCOPE');
 const progress=[], start=performance.now();
 let phase='MAP';
 const begin=name=>{
  phase=name;
  fs.writeFileSync(path.join(lane,name+'.begin'),name,{flag:'wx'});
 };
 const done=()=>progress.push(phase);
 const emit=result=>fs.writeFileSync(resultPath,JSON.stringify({scope:'TYPERT_GENERATION_ONLY',nonce,mapSha:sealedMap,
   phase,progress,ms:Math.round(performance.now()-start),...result}),{flag:'wx'});
 try{
  begin('MAP');
  const get=rel=>import(pathToFileURL(path.join(source,...rel.split('/'))).href);
  function writeDenied(file) {
   let handle;
   try {handle=fs.openSync(file,'r+');}
   catch(e){if(['EACCES','EPERM'].includes(e?.code))return;throw e;}
   fs.closeSync(handle);
   need(false,'TY_ANALYSIS_WRITABLE');
  }
  writeDenied(path.join(slot,'typert-authority.json'));
  writeDenied(path.join(source,'packages','typert','generator','src','compiler','analyzer.ts'));
  const adapter=await get('packages/typert/generator/src/compiler/canonical-map.mjs');
  need(adapter.admitAuthority(slot,tag[1],sealedMap,witness.witnesses)===7,'TY_MAP_WITNESSES');
  done();
  begin('IMPORT');
  const [runner,api,writer,config]=await Promise.all([
   get('scripts/generate-typert.ts'),
   get('packages/typert/generator/src/workspace.ts'),
   get('packages/typert/generator/src/emit/artifact-files.ts'),
   get('scripts/typert-faces.ts')
  ]);
  need(typeof runner.generateWorkspaceTypert==='function'&&config.WORKSPACE_TYPERT_FACES.join(',')==='host','TY_MODULE_SHAPE');
  done();
  begin('LOCATE');
  const workspace=api.findWorkspaceRoot(source);
  need(workspace===source,'TY_LOCATE');
  done();
  begin('DISCOVER');
  const generator=new api.WorkspaceTypertGenerator(workspace,{checkDiagnostics:false,rejectBuildOutputs:true});
  const names=expectedRoots(layout,generator.discover(config.WORKSPACE_TYPERT_FACES,m=>api.hasTypertExport(m.exports)));
  done();
  begin('ANALYZE_GENERATE');
  const artifacts=generator.generateContributors(config.WORKSPACE_TYPERT_FACES);
  const files=artifactDigests(layout,names,artifacts);
  done();
  begin('WRITE');
  const output=path.join(lane,'products');
  fs.mkdirSync(output);
  writer.writeWorkspaceArtifacts(output,artifacts);
  const bytes=Buffer.from(JSON.stringify(files)+'\n');
  need(bytes.length<=131072,'TY_PRODUCT_MANIFEST_BOUND');
  fs.writeFileSync(path.join(lane,'products.json'),bytes,{flag:'wx'});
  done();
  emit({outcome:'GENERATED',contributors:names.size,products:Object.keys(files).length,outputManifestSha:sha(bytes)});
 }catch(error){
  emit({outcome:'STOPPED',code:errorCode(error)});
  process.exitCode=41;
 }
}
if(import.meta.main)main().catch(e=>{process.stderr.write(errorCode(e)+'\n');process.exitCode=89;});
