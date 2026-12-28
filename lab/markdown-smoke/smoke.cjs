'use strict';
const assert=require('node:assert/strict');
let active='startup';const passed=[];
function step(id,fn){active=id;return Promise.resolve().then(fn).then(()=>passed.push(id));}
async function main(){
 assert.equal(process.platform,'win32');assert.equal(process.version,'v24.22.3');
 const {fromMarkdown}=await import('mdast-util-from-markdown');const {gfm}=await import('micromark-extension-gfm');const {gfmFromMarkdown}=await import('mdast-util-gfm');const {math}=await import('micromark-extension-math');const {mathFromMarkdown}=await import('mdast-util-math');const katex=require('katex');
 await step('M01',()=>{const ast=fromMarkdown('# Fixture\n\n| A | B |\n| - | - |\n| demo | 42 |',{extensions:[gfm()],mdastExtensions:[gfmFromMarkdown()]});assert.equal(ast.children[0].type,'heading');assert.equal(ast.children[1].type,'table');assert.equal(ast.children[1].children[1].children[1].children[0].value,'42');});
 await step('M02',()=>{const ast=fromMarkdown('Inline $x^2$\n\n$$\nx + 1\n$$',{extensions:[math()],mdastExtensions:[mathFromMarkdown()]});assert.ok(ast.children[0].children.some(x=>x.type==='inlineMath'&&x.value==='x^2'));assert.equal(ast.children[1].type,'math');});
 await step('M03',()=>{const html=katex.renderToString('x^2+1',{throwOnError:true});assert.ok(html.includes('katex')&&html.includes('annotation'));});
 await step('M04',()=>{assert.equal(Object.hasOwn(Object.prototype,'trust'),false);Object.defineProperty(Object.prototype,'trust',{value:true,configurable:true,writable:true});try{const html=katex.renderToString('\\href{https://example.invalid}{demo}',{throwOnError:false});assert.ok(!/\bhref\s*=\s*["']https:\/\/example\.invalid/i.test(html));}finally{delete Object.prototype.trust;}assert.equal(Object.hasOwn(Object.prototype,'trust'),false);});
 assert.equal(passed.join(','),'M01,M02,M03,M04');process.stdout.write('PUBLIC_MARKDOWN_RESULT_V1:'+JSON.stringify({passed})+'\n');
}
main().catch(()=>{process.stdout.write('PUBLIC_MARKDOWN_FAILED:'+active+'\n');process.exitCode=1;});
