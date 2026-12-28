'use strict';
// A pure, bounded lexical walker. It grants no access and never touches the filesystem.
// Runtime must bind independently sealed ordinary and edge inventories to actual OS identities.
const RESERVED = /^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])$/i;
function fail(code) { throw Object.assign(new Error(code), { code }); }
function need(v, code) { if (!v) fail(code); }
function parts(input) {
  need(typeof input === 'string' && input.length > 0 && input.length <= 2048 &&
    !input.startsWith('/') && !input.startsWith('\\') && !/[:<>"|?*\x00-\x1f\x7f-\x9f]/.test(input), 'MAP_PATH');
  const p = input.replaceAll('\\', '/').split('/');
  need(p.length <= 160 && p.every(x => x && x.length <= 255 && x !== '.' && x !== '..' &&
    !/[. ]$/.test(x) && !RESERVED.test(x.split('.')[0].trimEnd()) && x.toLowerCase() !== '.git'), 'MAP_PATH');
  return p;
}
function key(input) {
  const p = parts(input);
  need(['source', 'placements'].includes(p[0]), 'MAP_OUTSIDE');
  return p.join('/');
}
function index(records, kind, cap) {
  need(Array.isArray(records) && records.length <= cap, 'MAP_CAP');
  const result = new Map(), folded = new Set();
  for (const row of records) {
    const k = key(row.path), f = k.normalize('NFC').toUpperCase();
    need(k === row.path && !folded.has(f), 'MAP_AMBIGUOUS');
    need(kind === 'edge' ? typeof row.target === 'string' && key(row.target) === row.target
      : ['directory','file','missing'].includes(row.kind), 'MAP_RECORD');
    folded.add(f);
    result.set(k, Object.freeze({...row}));
  }
  return result;
}
function createWalker({ ordinary, edges, verifyOrdinary, verifyEdge, verifyAbsent }) {
  need([verifyOrdinary,verifyEdge,verifyAbsent].every(f=>typeof f === 'function'),'MAP_OBSERVERS');
  const rows = index(ordinary,'ordinary',550000);
  const links = index(edges,'edge',25000);
  const names = new Set([...rows.keys()].map(k=>k.normalize('NFC').toUpperCase()));
  for (const [k,e] of links) {
    need(!names.has(k.normalize('NFC').toUpperCase()) && rows.get(e.target)?.kind === 'directory', 'MAP_EDGE_TARGET');
    const parent=k.slice(0,k.lastIndexOf('/'));
    need(rows.get(parent)?.kind === 'directory','MAP_EDGE_PARENT');
  }
  const checkDir = k => {
    const row=rows.get(k);
    need(row?.kind==='directory','MAP_ANCESTOR');
    need(verifyOrdinary(k,row)===true,'MAP_STALE');
  };
  function walk(input) {
    const original=key(input), remaining=original.split('/');
    const consumed=[], traversed=[];
    let current='', hops=0, steps=0;
    while (remaining.length) {
      need(++steps <= 1024,'MAP_STEP_LIMIT');
      const name=remaining.shift();
      current=current ? current+'/'+name : name;
      const link=links.get(current);
      if (link) {
        need(++hops <= 16, 'MAP_HOP_LIMIT');
        need(verifyEdge(current,link)===true,'MAP_EDGE_STALE');
        traversed.push(current);
        const target = link.target.split('/');
        // Validate every ordinary physical ancestor (including the target), never prefix-match arbitrary aliases.
        let parent='';
        for(const component of target) {
          parent=parent?parent+'/'+component:component;
          need(!links.has(parent), 'MAP_TARGET_NOT_PHYSICAL');
          checkDir(parent);
        }
        current=link.target;
        continue;
      }
      const row=rows.get(current);
      need(row, 'MAP_UNKNOWN');
      if(row.kind==='missing'){
        need(remaining.length===0 && verifyAbsent(current,row)===true,'MAP_ABSENCE_UNPROVEN');
        return { original, physical:current, terminal:'MISSING', hops:traversed };
      }
      need(verifyOrdinary(current,row)===true,'MAP_STALE');
      if(remaining.length)need(row.kind==='directory','MAP_NOT_DIRECTORY');
      consumed.push(current);
    }
    const row=rows.get(current);
    need(row && row.kind!=='missing','MAP_UNKNOWN');
    return { original, physical:current, terminal:row.kind.toUpperCase(), hops:traversed };
  }
  return Object.freeze({ walk,
    native(input) { const result=walk(input);if(result.terminal==='MISSING')fail('ENOENT');return result.physical; },
    analyzer(input) { const result=walk(input);return result.terminal==='MISSING'?result.original:result.physical; },
    compiler(input) { const result=walk(input);return result.terminal==='MISSING'?result.original:result.physical; }
  });
}
module.exports={ createWalker, key };
