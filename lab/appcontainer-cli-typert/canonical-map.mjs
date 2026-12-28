// Resolver only for the immutable AppContainer Typert analysis copy.
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { win32 as path } from 'node:path';

const require = createRequire(import.meta.url);
const fold = p => p.normalize('NFC').toUpperCase();
const identity = s => [String(s.dev), String(s.ino)];
const stamp = s => [String(s.size), String(s.mtimeNs), String(s.ctimeNs)];
const equal = (a,b) => Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v,i)=>v===b[i]);
const sha = data => createHash('sha256').update(data).digest('hex');
function fail(code) { throw Object.assign(Error(code),{code}); }
function need(v,code) { if(!v)fail(code); }
let active;

// Physical inventory and junction table are finite. A junction consumes path
// components. Its target must already be a physical directory in the table.
export function makeAuthority({document,key,ordinary,edge,absent,memoize=false}) {
  const rows=new Map(), links=new Map(), folded=new Set(), excluded=new Set();
  for(const name of document.excluded) excluded.add(fold(key(name)));
  const allowedPath = name => {
    const f=fold(name);
    for(const omitted of excluded) need(f!==omitted&&!f.startsWith(omitted+'/'),'MAP_EXCLUDED');
  };
  function put(table,row) {
    const name=key(row.path), f=fold(name);
    need(name===row.path&&!folded.has(f)&&!excluded.has(f),'MAP_AMBIGUOUS');
    folded.add(f);
    table.set(name,row);
  }
  for(const row of document.ordinary) {
    need(['directory','file'].includes(row.kind),'MAP_KIND');
    put(rows,row);
  }
  for(const row of document.edges) put(links,row);
  const parentOf = name=>name.slice(0,name.lastIndexOf('/'));
  for(const [name,row] of links) {
    need(key(row.target)===row.target&&rows.get(row.target)?.kind==='directory'
      &&rows.get(parentOf(name))?.kind==='directory','MAP_EDGE_TARGET');
  }
  for (const root of ['source','placements']) need(rows.get(root)?.kind==='directory','MAP_ROOT');
  const verified=new Set();
  const cache=new Map();
  function verify(table,name,row,check,code) {
    if(memoize&&verified.has(name))return;
    need(table.get(name)===row&&check(name,row)===true,code);
    if(memoize)verified.add(name);
  }
  function ordinaryAt(name) {
    const row=rows.get(name);
    need(row,'MAP_UNKNOWN');
    verify(rows,name,row,ordinary,'MAP_STALE');
    return row;
  }
  function walk(input) {
    const logical=key(input);
    allowedPath(logical);
    if(memoize&&cache.has(logical))return cache.get(logical);
    const parts=logical.split('/'), hops=[];
    let current='';
    for(let i=0;i<parts.length;i++){
      const prev=current;
      current=current?current+'/'+parts[i]:parts[i];
      const f=fold(current);
      need(!excluded.has(f),'MAP_EXCLUDED');
      const link=links.get(current);
      if(link){
        need(hops.length<16,'MAP_HOP_LIMIT');
        // Validate physical ancestors and target without following any new link.
        let at='';
        for(const segment of link.target.split('/')){
          at=at?at+'/'+segment:segment;
          need(ordinaryAt(at).kind==='directory','MAP_TARGET_NOT_PHYSICAL');
        }
        verify(links,current,link,edge,'MAP_EDGE_STALE');
        hops.push(current);current=link.target;continue;
      }
      const row=rows.get(current);
      if (!row) {
        // Alias/case spelling and omitted Git links are never treated as absence.
        need(!folded.has(f),'MAP_UNKNOWN');
        need(prev&&rows.get(prev)?.kind==='directory','MAP_ANCESTOR');
        allowedPath([current,...parts.slice(i+1)].join('/'));
        // The entire physical directory was sealed; probe only this safe first absent component.
        // Never cache absence, including requests below an absent directory.
        need(absent(current)===true,'MAP_ABSENCE_UNPROVEN');
        return {logical,physical:[current,...parts.slice(i+1)].join('/'),terminal:'MISSING',hops};
      }
      need(ordinaryAt(current).kind==='directory'||i===parts.length-1,'MAP_NOT_DIRECTORY');
    }
    const result={logical,physical:current,terminal:rows.get(current).kind.toUpperCase(),hops};
    if(memoize&&cache.size<250000)cache.set(logical,result);
    return result;
  }
  return {walk};
}

function nodeObservers(slot){
  const at=k=>path.join(slot,...k.split('/'));
  return {
    ordinary(k,row){
      const s=fs.lstatSync(at(k),{bigint:true});
      return !s.isSymbolicLink()&&s.ino!==0n&&equal(identity(s),row.identity)
        &&(row.kind==='directory'?s.isDirectory():s.isFile()&&equal(stamp(s),row.stamp));
    },
    edge(k,row){
      const s=fs.lstatSync(at(k),{bigint:true});
      if(!s.isSymbolicLink()||s.ino===0n||!equal(identity(s),row.identity))return false;
      let target=fs.readlinkSync(at(k),'utf8');
      if(target.startsWith('\\\\?\\')||target.startsWith('\\??\\'))target=target.slice(4);
      if(target!==at(row.target))return false;
      const t=fs.statSync(at(k),{bigint:true});
      return t.isDirectory()&&equal(identity(t),row.targetIdentity);
    },
    absent(k){
      try{fs.lstatSync(at(k));return false;}
      catch(e){if(e.code==='ENOENT')return true;throw e;}
    }
  };
}

export function admitAuthority(slot,tag,seal,witnesses) {
  need(!active&&/^[a-f0-9]{64}$/.test(seal),'MAP_INSTALL');
  const mapPath=path.join(slot,'typert-authority.json');
  const f=fs.lstatSync(mapPath);
  need(f.isFile()&&!f.isSymbolicLink()&&f.size>0&&f.size<=128*1024*1024,'MAP_BOUND');
  const bytes=fs.readFileSync(mapPath);
  need(bytes.length===f.size&&sha(bytes)===seal,'MAP_SEAL');
  const document=JSON.parse(bytes);
  need(document.version===1&&document.tag===tag&&document.ordinary.length<=550000
    &&document.edges.length===3908&&document.excluded.length===13,'MAP_SHAPE');
  const {key}=require(path.join(path.dirname(slot),'alias-walker.cjs'));
  const api=makeAuthority({document,key,...nodeObservers(slot),memoize:true});
  for(const witness of witnesses){
    const value=api.walk(witness.logical);
    need(value.physical===witness.physical&&equal(value.hops,witness.hops)
      &&value.terminal===(witness.terminal==='MISSING_TO_PROVE'?'MISSING':'FILE'),'MAP_WITNESS');
  }
  active={slot,api};
  return witnesses.length;
}

function resolveFile(input,native=false){
  need(active&&typeof input==='string','MAP_NOT_ADMITTED');
  const normalized=input.replaceAll('/','\\');
  need(normalized.startsWith(active.slot+'\\'),'MAP_OUTSIDE');
  const r=active.api.walk(normalized.slice(active.slot.length+1));
  if(r.terminal==='MISSING'){
    if(native)fail('ENOENT');
    return input;
  }
  return path.join(active.slot,...r.physical.split('/'));
}
export function analyzerPath(file){return resolveFile(file);}
export function compilerPath(file){return resolveFile(file);}
export function nativePath(file){return resolveFile(file,true);}
