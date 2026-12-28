'use strict';
// Hosted-only. No package or compiler is loaded by the host.
const fs=require('node:fs'),path=require('node:path').win32,crypto=require('node:crypto');
const {key}=require('./alias-walker.cjs');
const sha=x=>crypto.createHash('sha256').update(x).digest('hex');
const tuple=s=>[String(s.dev),String(s.ino)];
const same=(a,b)=>a.length===b.length&&a.every((item,i)=>item===b[i]);
const layoutSha='9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d';
const placementSha='fe26d0320fe9a0ff95bbf65befa45d4d1407c49087569ca56c7041e7933cf5f5';
const patched={
 'packages/typert/generator/src/compiler/analyzer.ts':'cdbd9c320bbab81fad07fd156af7bf4001d4c054f2482bc6e3b1876f4fdc8464',
 'packages/typert/generator/src/compiler/build-output-guard.ts':'fb7b5c1d28345567cc4629a63aebd12163366a3b448b4bb271a003d58b43ef71'
};
const added='packages/typert/generator/src/compiler/canonical-map.mjs';
function need(ok,code){if(!ok)throw Error(code);}
function plain(p,kind){
 const s=fs.lstatSync(p,{bigint:true});
 need(!s.isSymbolicLink()&&s.ino!==0n&&(kind==='directory'?s.isDirectory():s.isFile()),'AUTH_ORDINARY');
 return s;
}
function read(p,limit,hash){
 const s=plain(p,'file');need(s.size>0n&&s.size<=BigInt(limit),'AUTH_SIZE');
 const data=fs.readFileSync(p);
 need(BigInt(data.length)===s.size&&(hash===undefined||sha(data)===hash),'AUTH_DIGEST');
 return data;
}

function main(){
 const [mode,slot,manifestSha,adapterSha]=process.argv.slice(2);
 need(process.argv.length===6&&['seal','verify'].includes(mode)&&process.platform==='win32'
   &&process.env.RUNNER_ENVIRONMENT==='github-hosted'
   &&process.env.PUBLIC_CLI_HOST_DATA_PREP==='VERIFIED'
   &&process.env.GITHUB_REPOSITORY==='lorp-boop/windows-runtime-public-smoke-tests','AUTH_CONTEXT');
 const tag=/^[A-Za-z]:\\public-acstd-([a-f0-9]{32})\\controls\\cli-build-([a-f0-9]{32})$/.exec(slot);
 need(tag&&tag[1]===tag[2]&&/^[a-f0-9]{64}$/.test(manifestSha)&&/^[a-f0-9]{64}$/.test(adapterSha),'AUTH_SLOT');
 const controls=path.dirname(slot);
 for(const dir of [path.dirname(controls),controls,slot])plain(dir,'directory');
 const at=k=>path.join(slot,...k.split('/'));
 const layout=JSON.parse(read(path.join(controls,'layout.json'),4*1024*1024,layoutSha));
 const manifest=JSON.parse(read(path.join(controls,'manifest.json'),8192,manifestSha));
 const source=JSON.parse(read(path.join(controls,'source-index.json'),8*1024*1024,manifest['source-index.json']));
 need(Object.keys(source).length===26549&&manifest['source-index.json']?.match(/^[a-f0-9]{64}$/),'AUTH_SOURCE_INDEX');
 const placement=path.join(controls,'placement-host.cjs');
 read(placement,131072,placementSha);
 const graph=require(placement).plan(layout);
 const expected=new Map();
 for(const owner of graph.roots.values()){
  for(const entry of owner.edges){
   const logical=key(owner.target+'/node_modules/'+entry.alias);
   need(!expected.has(logical),'AUTH_EDGE_DUPLICATE');
   expected.set(logical,key(entry.target));
  }
 }
 need(expected.size===3908&&graph.roots.size===873,'AUTH_GRAPH');
 const omitted=layout.expected_symlinks.map(name=>key('source/'+name)).sort();
 const omittedSet=new Set(omitted.map(name=>name.normalize('NFC').toUpperCase()));
 need(omitted.length===13&&omittedSet.size===13,'AUTH_EXCLUSIONS');
 const seenSource=new Set(), allNames=new Set();
 const ordinary=[], edges=[];
 const directories=['source','placements'];
 while(directories.length){
  const k=directories.pop(), actual=at(k), s=fs.lstatSync(actual,{bigint:true});
  const f=k.normalize('NFC').toUpperCase();
  need(!allNames.has(f)&&!omittedSet.has(f)&&ordinary.length+edges.length<550000,'AUTH_ENTRY');
  allNames.add(f);
  const target=expected.get(k);
  if(target){
   need(s.isSymbolicLink()&&s.ino!==0n,'AUTH_EDGE_KIND');
   let dest=fs.readlinkSync(actual,'utf8');
   if(dest.startsWith('\\\\?\\')||dest.startsWith('\\??\\'))dest=dest.slice(4);
   need(dest===at(target),'AUTH_EDGE_DEST');
   const physical=plain(at(target),'directory'), walked=fs.statSync(actual,{bigint:true});
   need(walked.isDirectory()&&same(tuple(walked),tuple(physical)),'AUTH_EDGE_ID');
   edges.push({path:k,target,identity:tuple(s),targetIdentity:tuple(physical)});
   continue;
  }
  need(!s.isSymbolicLink()&&s.ino!==0n&&(s.isDirectory()||s.isFile()),'AUTH_UNPLANNED');
  const kind=s.isDirectory()?'directory':'file';
  ordinary.push({path:k,kind,identity:tuple(s),stamp:kind==='directory'?null:
    [String(s.size),String(s.mtimeNs),String(s.ctimeNs)]});
  if(kind==='directory'){
   for(const name of fs.readdirSync(actual).sort())directories.push(key(k+'/'+name));
  } else if(k.startsWith('source/')){
   const rel=k.slice(7), stock=source[rel];
   const digest=rel===added?adapterSha:patched[rel]||stock?.sha256;
   need((stock||rel===added)&&digest&&s.size<=64n*1024n*1024n,'AUTH_SOURCE_PATH');
   if(stock&&!patched[rel])need(BigInt(stock.size)===s.size,'AUTH_SOURCE_SIZE');
   // Public source inventory permits empty regular files. Hash exact bytes.
   const raw=fs.readFileSync(actual);
   need(BigInt(raw.length)===s.size&&sha(raw)===digest,'AUTH_SOURCE_HASH');
   seenSource.add(rel);
  }
 }
 need(seenSource.size===26550&&Object.keys(source).every(name=>seenSource.has(name))
      &&seenSource.has(added)&&edges.length===3908,'AUTH_INVENTORY');
 const byPath=(a,b)=>a.path<b.path?-1:a.path>b.path?1:0;
 const canonical=Buffer.from(JSON.stringify({version:1,tag:tag[1],ordinary:ordinary.sort(byPath),
    edges:edges.sort(byPath),excluded:omitted})+'\n');
 need(canonical.length<=128*1024*1024,'AUTH_CAP');
 const file=path.join(slot,'typert-authority.json');
 if(mode==='seal')fs.writeFileSync(file,canonical,{flag:'wx'});
 need(read(file,128*1024*1024,sha(canonical)).equals(canonical),'AUTH_READBACK');
 console.log('PUBLIC_TY_AUTHORITY_V1:'+JSON.stringify({mode,mapSha:sha(canonical),rows:ordinary.length,edges:edges.length}));
}
try{main();}catch(e){console.log('PUBLIC_TY_AUTHORITY_FAILURE_V1:'+(/^AUTH_[A-Z_]+$/.test(e?.message)?e.message:'AUTH_CHECK_FAILED'));process.exitCode=1;}
