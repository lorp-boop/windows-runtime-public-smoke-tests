'use strict';
// Deliberately limited to synthetic fixtures, local canaries and one owned child.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net'),dgram=require('node:dgram'),cp=require('node:child_process');
let cfg;const role=process.argv[3]||'parent';
let phase='config';const netErrorCodes={};const allowedNetCodes=new Set(['EACCES','EPERM','ECONNREFUSED','EHOSTUNREACH','ENETUNREACH','ETIMEDOUT','EADDRNOTAVAIL','ECONNRESET','EAFNOSUPPORT','EINVAL','UNKNOWN']);function rememberNet(c,e){const v=e?.code;netErrorCodes[c.key]=allowedNetCodes.has(v)?v:'other';}
try{cfg=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));}catch(e){process.exit(86);}
if(!['parent','child'].includes(role)||!/^[a-f0-9]{64}$/.test(cfg.nonce))process.exit(81);
function progress(tag){phase=tag;try{fs.writeFileSync(path.join(cfg.allowed,role+'.stage'),tag,{flag:'w'});}catch{} if(role==='parent')process.stdout.write('PUBLIC_ACSTD_NODE_PHASE:'+tag+'\n');}
progress('config-read');
const den=(f)=>{try{f();return false;}catch(e){return ['EACCES','EPERM'].includes(e.code);}};
async function tcp(c){return await new Promise(resolve=>{let done=false;const s=new net.Socket();const end=v=>{if(done)return;done=true;s.destroy();resolve(v);};s.setTimeout(1200);s.once('connect',()=>end('connected'));s.once('timeout',()=>end('timeout'));s.once('error',e=>{rememberNet(c,e);end(['EACCES','EPERM'].includes(e.code)?'denied':e.code==='ETIMEDOUT'?'timeout':'other');});s.connect({host:c.host,port:c.port,family:c.family});});}
async function udp(c){return await new Promise(resolve=>{const s=dgram.createSocket(c.family===4?'udp4':'udp6');let done=false;const timer=setTimeout(()=>end('unknown'),1200);function end(v){if(done)return;done=true;clearTimeout(timer);try{s.close();}catch{}resolve(v);}s.once('error',e=>{rememberNet(c,e);end(['EACCES','EPERM'].includes(e.code)?'denied':'other');});try{s.send(Buffer.from('synthetic-only'),c.port,c.host,e=>{if(e)rememberNet(c,e);end(e?(['EACCES','EPERM'].includes(e.code)?'denied':'other'):'submitted');});}catch(e){rememberNet(c,e);end(['EACCES','EPERM'].includes(e.code)?'denied':'other');}});}
async function main(){
 const p=cfg.allowed;
 progress('environment');
 const expected=Object.fromEntries(cfg.environment.map(x=>[x.slice(0,x.indexOf('=')).toUpperCase(),x.slice(x.indexOf('=')+1)]));
 const actual=Object.fromEntries(Object.entries(process.env).map(([k,v])=>[k.toUpperCase(),v]));
 const tempFile=path.join(p,role+'.write');
 progress('own-write');fs.writeFileSync(tempFile,'fixture-only',{flag:'wx'});
 progress('file-and-module');
 const checks={};
 progress('own-read');checks.ownRead=fs.readFileSync(cfg.readOnly,'utf8')==='public-fixture';
 progress('own-write-check');checks.ownWrite=fs.readFileSync(tempFile,'utf8')==='fixture-only';
 progress('readonly');checks.readonlyWriteDenied=den(()=>fs.writeFileSync(cfg.readOnly,'modified-fixture'));
 progress('outside');checks.outsideReadDenied=den(()=>fs.readFileSync(cfg.outsideRead));
 checks.outsideWriteDenied=den(()=>fs.writeFileSync(cfg.outsideRead,'modified-fixture'));
 checks.outsideCreateDenied=den(()=>fs.writeFileSync(cfg.outsideCreate,'synthetic-only',{flag:'wx'}));
 checks.outsideListDenied=den(()=>fs.readdirSync(cfg.outsideDir));
 progress('environment-check');
 const pathFields=new Set(['TEMP','TMP','LOCALAPPDATA']);
 const equivalentPaths={},redirectedPaths={};
 const expectedRedirect={LOCALAPPDATA:cfg.redirectRoot,TEMP:path.join(cfg.redirectRoot,'Temp'),TMP:path.join(cfg.redirectRoot,'Temp')};
 function exactOwnedRedirect(actualValue,key){
  const wanted=expectedRedirect[key];
  if(typeof actualValue!=='string'||typeof wanted!=='string'||!/^[A-Za-z]:\\/.test(actualValue)||!/^[A-Za-z]:\\/.test(wanted))return false;
  const canonical=x=>path.win32.resolve(x).toUpperCase();
  if(canonical(actualValue)!==canonical(wanted))return false;
  const rel=path.win32.relative(cfg.allowed,wanted);if(!rel||path.win32.isAbsolute(rel)||rel==='..'||rel.startsWith('..\\'))return false;
  let at=cfg.allowed;
  try{
   for(const part of rel.split('\\')){at=path.win32.join(at,part);const st=fs.lstatSync(at);if(!st.isDirectory()||st.isSymbolicLink())return false;}
   return true;
  }catch{return false;}
 }

 function equivalentDirectory(a,b){
  if(typeof a!=='string'||typeof b!=='string'||!/^[A-Za-z]:\\/.test(a)||!/^[A-Za-z]:\\/.test(b))return false;
  const canonical=x=>path.win32.resolve(x).toUpperCase();
  if(canonical(a)!==canonical(b))return false;
  try{const x=fs.lstatSync(a,{bigint:true}),y=fs.lstatSync(b,{bigint:true});return x.isDirectory()&&y.isDirectory()&&!x.isSymbolicLink()&&!y.isSymbolicLink()&&x.dev===y.dev&&x.ino===y.ino&&x.ino!==0n;}catch{return false;}
 }
 const envPairs=Object.entries(expected).map(([k,v])=>{
  if(actual[k]===v)return true;
  if(!pathFields.has(k))return false;
  equivalentPaths[k]=equivalentDirectory(actual[k],v);redirectedPaths[k]=exactOwnedRedirect(actual[k],k);
  return equivalentPaths[k]||redirectedPaths[k];
 });
 checks.exactEnvironment=Object.keys(actual).length===Object.keys(expected).length&&envPairs.every(Boolean);
 progress('redirect-writable');
 checks.redirectWritable=false;
 if(checks.exactEnvironment){
   try{
    const dirs=[...new Set(['TEMP','TMP','LOCALAPPDATA'].map(k=>actual[k]))];
    for(const dir of dirs){
      const f=path.join(dir,role+'-redirect-marker');fs.writeFileSync(f,'fixture-only',{flag:'wx'});
      if(fs.readFileSync(f,'utf8')!=='fixture-only')throw Error('REDIRECT_READBACK');fs.unlinkSync(f);
    }
    checks.redirectWritable=true;
   }catch{}
 }


 progress('module-cjs');checks.commonjs=require(path.join(cfg.controls,'fixture.cjs'))===42;
 progress('module-esm');checks.esm=(await import(require('node:url').pathToFileURL(path.join(cfg.controls,'fixture.mjs')).href)).answer===42;
 progress('module-json');checks.json=require(path.join(cfg.controls,'fixture.json')).answer===42;
 progress('compatibility');
 const compatibilityResult=await require(path.join(cfg.controls,'compat.cjs')).compatibility(cfg,role);
 checks.compatibilitySlot=compatibilityResult.slot;
 checks.ownedStdio=compatibilityResult.ownedStdio;
 checks.junctionProbe=compatibilityResult.junctionProbe;
 checks.junctionModuleCjs=compatibilityResult.junctionModuleCjs;checks.junctionModuleEsm=compatibilityResult.junctionModuleEsm;
 checks.junctionWriteDenied=compatibilityResult.junctionWriteDenied;
 checks.compatibilitySlotCleanup=compatibilityResult.slotCleanup;
 progress('network');const network={};
 for(const c of cfg.canaries){const out=await(c.protocol==='tcp'?tcp(c):udp(c));network[c.key]=out;
   checks[c.key]=c.protocol==='tcp'?['denied','timeout'].includes(out):['denied','submitted'].includes(out);}
 const knownExtra=new Set(['COMSPEC','PATHEXT','PROCESSOR_ARCHITECTURE','PROCESSOR_IDENTIFIER','PROCESSOR_LEVEL','PROCESSOR_REVISION','NUMBER_OF_PROCESSORS','OS','USERNAME','USERDOMAIN','USERDOMAIN_ROAMINGPROFILE','COMPUTERNAME','HOMEDRIVE','HOMEPATH','PSMODULEPATH','PROGRAMDATA','PROGRAMFILES','PROGRAMFILES(X86)','PROGRAMW6432','ALLUSERSPROFILE','PUBLIC','SESSIONNAME','SYSTEMROOT','WINDIR','SYSTEMDRIVE','PATH','TEMP','TMP','APPDATA','LOCALAPPDATA','USERPROFILE','=C:']);
 const extras=Object.keys(actual).filter(k=>!Object.hasOwn(expected,k));
 const changed=Object.keys(expected).filter(k=>Object.hasOwn(actual,k)&&actual[k]!==expected[k]);
 const missing=Object.keys(expected).filter(k=>!Object.hasOwn(actual,k));
 const norm=s=>typeof s==='string'?path.win32.normalize(s).toLowerCase():'';
 const under=(root,value)=>{const a=norm(root),b=norm(value);return !!a&&(a===b||b.startsWith(a.endsWith('\\')?a:a+'\\'));};
 const changedClass={};for(const k of changed){changedClass[k]=under(cfg.allowed,actual[k])?'fixture':under(cfg.syntheticProfile,actual[k])?'synthetic-profile':under(expected.SYSTEMROOT,actual[k])?'system-root':'other';}
 const relativeShape={};
 for(const k of changed){
   if(!pathFields.has(k)||!under(cfg.allowed,actual[k]))continue;
   const parts=path.win32.relative(cfg.allowed,actual[k]).split('\\');
   relativeShape[k]=parts.map(x=>x.toLowerCase()===cfg.appContainerName.toLowerCase()?'moniker':x.toLowerCase()===cfg.packageSid.toLowerCase()?'sid':/^(packages|ac|temp|local|localcache)$/i.test(x)?x.toLowerCase():'other').join('/');
 }
 const envEvidence={expectedCount:Object.keys(expected).length,actualCount:Object.keys(actual).length,missing,changed,changedClass,equivalentPaths,redirectedPaths,relativeShape,extraKnown:extras.filter(k=>knownExtra.has(k)).sort(),extraUnknown:extras.filter(k=>!knownExtra.has(k)).length,secretLike:extras.filter(k=>/TOKEN|SECRET|PASSWORD|GITHUB|ACTIONS|API_KEY|CREDENTIAL/i.test(k)).length};
 const result={nonce:cfg.nonce,role,pid:process.pid,checks,network,networkCodes:netErrorCodes,environmentEvidence:envEvidence,compatibilityResult};
 if(role==='parent'){
   progress('spawn-child');const proc=cp.spawn(process.execPath,['--preserve-symlinks','--preserve-symlinks-main',__filename,process.argv[2],'child'],{cwd:p,env:process.env,windowsHide:true,stdio:[0,1,2]});
   let childFailed=false;proc.on('error',()=>{childFailed=true;});result.childPid=proc.pid||0;
   progress('parent-result');fs.writeFileSync(path.join(p,'parent.tmp'),JSON.stringify(result),{flag:'wx'});fs.renameSync(path.join(p,'parent.tmp'),path.join(p,'parent.json'));
   const start=Date.now();while(!fs.existsSync(path.join(p,'release'))&&Date.now()-start<55000&&!childFailed)await new Promise(r=>setTimeout(r,100));
   if(!fs.existsSync(path.join(p,'release'))||childFailed)return 82;
   const code=await new Promise(resolve=>{if(proc.exitCode!==null)resolve(proc.exitCode);else proc.once('exit',resolve);});
   if(code!==0||!Object.values(checks).every(v=>v===true))return 83;
   if(!cfg.compileSlot||!cfg.compileManifest)return 88;
   progress('compile');
   return await require(path.join(cfg.controls,'build-driver.cjs')).runBuild(cfg);
 }
 progress('child-result');fs.writeFileSync(path.join(p,'child.tmp'),JSON.stringify(result),{flag:'wx'});fs.renameSync(path.join(p,'child.tmp'),path.join(p,'child.json'));
 const start=Date.now();while(!fs.existsSync(path.join(p,'release'))&&Date.now()-start<55000)await new Promise(r=>setTimeout(r,100));
 return fs.existsSync(path.join(p,'release'))&&Object.values(checks).every(v=>v===true)?0:84;
}
main().then(code=>process.exit(code)).catch(e=>{try{const code=['EACCES','EPERM','ENOENT','EEXIST','EINVAL','ERR_MODULE_NOT_FOUND','MODULE_NOT_FOUND','ERR_UNSUPPORTED_ESM_URL_SCHEME'].includes(e.code)?e.code:'other';if(role==='parent')process.stdout.write('PUBLIC_ACSTD_NODE_ERROR:'+phase+':'+code+'\n');fs.writeFileSync(path.join(cfg.allowed,role+'.error'),JSON.stringify({phase,code}),{flag:'w'});}catch{}process.exit(85);});
