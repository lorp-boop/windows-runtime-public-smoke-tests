'use strict';
// Public test-only anchored Windows path verifier. No broad ACL, no external path lookup.
const fs=require('node:fs'),path=require('node:path');
function need(ok,tag){if(!ok)throw Error(tag);}
function absolute(p){
 need(typeof p==='string'&&/^[A-Za-z]:\\/.test(p)&&!p.includes('\0'),'ABSOLUTE');
 need(!p.slice(2).includes(':'),'ADS');
 return path.win32.resolve(p);
}
const canon=p=>absolute(p).toUpperCase();
const same=(a,b)=>canon(a)===canon(b);
function relative(root,at){
 const r=path.win32.relative(absolute(root),absolute(at));
 need(r!==''&&!path.win32.isAbsolute(r)&&r!=='..'&&!r.startsWith('..\\'),'ESCAPE');
 return r;
}
function ordinaryRoot(root){
 const absoluteRoot=absolute(root),s=fs.lstatSync(absoluteRoot);
 need(s.isDirectory()&&!s.isSymbolicLink(),'ROOT_REPARSE');
 return absoluteRoot;
}
function walk(root,at,finalKind='directory'){
 const base=ordinaryRoot(root),target=absolute(at);
 if(same(base,target)){need(finalKind==='directory','ROOT_KIND');return base;}
 const rel=relative(base,target).split('\\');
 let current=base;
 for(let i=0;i<rel.length;i++){
  need(rel[i]&&rel[i]!=='.'&&rel[i]!=='..','PATH');
  current=path.win32.join(current,rel[i]);
  const st=fs.lstatSync(current);
  need(!st.isSymbolicLink(),'REPARSE');
  need(i<rel.length-1||finalKind==='directory'?st.isDirectory():st.isFile(),'PATH_KIND');
 }
 need(same(current,target),'CANONICAL');
 return current;
}
function readLocalJunction(link){
 let target=fs.readlinkSync(link,'utf8');
 // Windows uses an NT namespace prefix for a junction. Only ordinary local drive paths allowed.
 if(target.startsWith('\\\\?\\')||target.startsWith('\\??\\'))target=target.slice(4);
 return absolute(target);
}
function checkJunction(root,link,target){
 const base=ordinaryRoot(root),l=absolute(link),t=walk(base,target,'directory');
 relative(base,l);walk(base,path.win32.dirname(l),'directory');
 const st=fs.lstatSync(l);need(st.isSymbolicLink(),'LINK_KIND');
 need(same(readLocalJunction(l),t),'LINK_TARGET');
 const x=fs.statSync(l,{bigint:true}),y=fs.lstatSync(t,{bigint:true});
 need(x.isDirectory()&&y.isDirectory()&&x.ino!==0n&&x.dev===y.dev&&x.ino===y.ino,'LINK_IDENTITY');
 return t;
}
module.exports={ordinaryRoot,ordinaryDirectory:(root,at)=>walk(root,at,'directory'),ordinaryFile:(root,at)=>walk(root,at,'file'),readLocalJunction,checkJunction,same};
