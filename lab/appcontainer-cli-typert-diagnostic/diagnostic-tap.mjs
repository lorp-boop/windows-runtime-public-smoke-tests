// Diagnostic data only. This module never reads an error message, stack or TS messageText.
const observed = new WeakMap();
const categories = ['Warning', 'Error', 'Suggestion', 'Message'];
const kinds = new Set(['TS_CONFIG_READ', 'TS_CONFIG_PARSE', 'TS_PROGRAM', 'WORKSPACE_IMPORT_UNRESOLVED',
  'WORKSPACE_BUILD_OUTPUT', 'WORKSPACE_BUILD_AND_UNRESOLVED', 'EXPORT_SOURCE_MISSING', 'REMOTE_ENDPOINT_CONFLICT',
  'REMOTE_ID_CONFLICT', 'PUBLIC_TYPE_RULE', 'UNSUPPORTED_LITERAL', 'EXPORT_BINDING_RECOVERY',
  'TYPERT_EXPORT_SHAPE', 'TYPERT_FILES', 'REMOTE_WITHOUT_METHODS', 'REMOTE_EXPORT_SHAPE', 'REMOTE_FILES']);
let authority;

function need(ok, code) { if (!ok) throw Error(code); }
function numeric(value, min, max) {
  return Number.isSafeInteger(value) && value >= min && value <= max ? value : null;
}

export function admitDiagnosticIndex(root, index) {
  need(!authority && typeof root === 'string' && !/[\\/]$/.test(root), 'DIAG_STATE');
  const keys = Object.keys(index).map(key => [key, Buffer.from(key, 'utf8')]);
  need(keys.length === 26549, 'DIAG_INDEX_SIZE');
  keys.sort((a,b) => Buffer.compare(a[1],b[1]));
  authority = { root: root.replaceAll('\\','/'), ordinals: new Map(keys.map(([key], i)=>[key,i+1])) };
}

function fileOrdinal(value) {
  if (typeof value !== 'string' || value.length > 4096) return null;
  let normalized = value.replaceAll('\\','/');
  if (normalized.startsWith(authority.root+'/')) normalized=normalized.slice(authority.root.length+1);
  // Match exact spellings in the sealed source inventory. Never resolve a supplied path.
  return authority.ordinals.get(normalized) ?? null;
}

function sample(role,file,line=null,column=null,tsCode=null,tsCategory=null,nodeKind=null) {
  const ordinal=fileOrdinal(file);
  return {role,ordinal,line:ordinal===null?null:numeric(line,1,10000000),
    column:ordinal===null?null:numeric(column,1,1000000),tsCode:numeric(tsCode,1,99999),
    tsCategory:categories.includes(tsCategory)?tsCategory:null,nodeKind:numeric(nodeKind,0,65535)};
}

function record(error,kind,face,collect) {
  // Preserve the actual instance and the original throw even if collection fails.
  try {
    if (authority&&kinds.has(kind)&&error&&typeof error==='object'&&!observed.has(error)) {
      const {samples,counts}=collect();
      observed.set(error,{kind,face:['host','client'].includes(face)?face:null,samples,counts});
    }
  } catch {}
  return error;
}

const counts=(diagnostics=0,loads=0,unresolved=0)=>({diagnostics,loads,unresolved});

export function noteTs(error,kind,diagnostics,face=null,fallbackFile=null) {
  return record(error,kind,face,()=>{
    const result=[];
    for(const d of diagnostics.slice(0,8)){
      const file=d.file?.fileName??fallbackFile;
      let line=null,column=null;
      if(fileOrdinal(file)!==null&&d.file&&numeric(d.start,0,100000000)!==null) {
        const pos=d.file.getLineAndCharacterOfPosition(d.start);
        line=pos.line+1;column=pos.character+1;
      }
      result.push(sample('TS_DIAGNOSTIC',file,line,column,d.code,categories[d.category]));
    }
    return {samples:result,counts:counts(diagnostics.length)};
  });
}

export function noteBoundary(error,face,config,loads,unresolved) {
  const kind=loads.length?(unresolved.length?'WORKSPACE_BUILD_AND_UNRESOLVED':'WORKSPACE_BUILD_OUTPUT')
    :'WORKSPACE_IMPORT_UNRESOLVED';
  return record(error,kind,face,()=>{
    const samples=[sample('CONFIG',config)];
    for(const item of loads.slice(0,2)) {
      samples.push(sample('BUILD_OUTPUT',item.file));
      if(item.importers.length) samples.push(sample('IMPORTER',item.importers[0].file));
    }
    for(const item of unresolved.slice(0,2)) {
      samples.push(sample('UNRESOLVED_IMPORTER',item.file));
      if(item.source!==undefined) samples.push(sample('SOURCE_SUGGESTION',item.source));
    }
    return {samples,counts:counts(0,loads.length,unresolved.length)};
  });
}

export function noteSite(error,kind,face,file,line=null,column=null,nodeKind=null) {
  return record(error,kind,face,()=>({samples:[sample('SITE',file,line,column,null,null,nodeKind)],counts:counts()}));
}

export function detailsOf(error) {
  return observed.get(error)??{kind:'UNCLASSIFIED',face:null,samples:[],counts:counts()};
}
