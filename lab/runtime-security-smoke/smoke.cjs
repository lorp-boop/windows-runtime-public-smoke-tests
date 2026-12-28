'use strict';
const assert=require('node:assert/strict');const http=require('node:http');const crypto=require('node:crypto');
let active='startup';const passed=[];
function step(id,fn){active=id;return Promise.resolve().then(fn).then(()=>passed.push(id));}
async function listen(s){await new Promise((ok,no)=>{s.once('error',no);s.listen(0,'127.0.0.1',ok)});return new URL('http://127.0.0.1:'+s.address().port);}
async function close(s){if(!s)return; if(s.closeAllConnections)s.closeAllConnections();await new Promise(ok=>s.close(ok));}
async function main(){
 assert.equal(process.platform,'win32');assert.equal(process.version,'v24.22.3');
 await step('S01',async()=>{
   const {Hono}=await import('hono');const {serve,getRequestListener}=await import('@hono/node-server');
   assert.equal(typeof serve,'function');assert.equal(typeof getRequestListener,'function');
   const app=new Hono();app.use('/check',async(c,next)=>{if(c.req.header('X-Fixture')!=='demo')return c.json({denied:true},403);await next();});
   app.get('/check',c=>c.json({status:'ok'}));const s=http.createServer(getRequestListener(app.fetch));
   try{const u=await listen(s);let a=await fetch(new URL('/check',u));assert.equal(a.status,403);a=await fetch(new URL('/check',u),{headers:{'X-Fixture':'demo'}});assert.deepEqual(await a.json(),{status:'ok'});}finally{await close(s)}
 });
 await step('S02',async()=>{
   const {McpServer}=await import('@modelcontextprotocol/sdk/server/mcp.js');
   const {StreamableHTTPServerTransport}=await import('@modelcontextprotocol/sdk/server/streamableHttp.js');
   const {Client,StreamableHTTPClientTransport}=await import('@modelcontextprotocol/client');const z=await import('zod/v4');
   const m=new McpServer({name:'synthetic-server',version:'1.0.0'});
   m.registerTool('echo',{description:'Synthetic echo',inputSchema:{value:z.string()}},async({value})=>({content:[{type:'text',text:value}]}));
   const tr=new StreamableHTTPServerTransport({sessionIdGenerator:()=>crypto.randomUUID()});await m.connect(tr);
   const s=http.createServer((req,res)=>{tr.handleRequest(req,res).catch(()=>{if(!res.headersSent)res.writeHead(500);res.end();})});
   const c=new Client({name:'synthetic-client',version:'1.0.0'},{capabilities:{}});
   try{const u=await listen(s);const ct=new StreamableHTTPClientTransport(new URL('/mcp',u));await c.connect(ct);
       const listed=await c.listTools();assert.ok(listed.tools.some(x=>x.name==='echo'));
       const out=await c.callTool({name:'echo',arguments:{value:'verified'}});assert.equal(out.content[0].text,'verified');
   }finally{try{await c.close()}catch{};try{await m.close()}catch{};await close(s);}
 });
 await step('S03',async()=>{
   const {Client,StreamableHTTPClientTransport}=await import('@modelcontextprotocol/client');
   let hits=0;const target=http.createServer((req,res)=>{hits++;res.writeHead(400);res.end();});let initial=null;
   const c=new Client({name:'synthetic-redirect-client',version:'1.0.0'},{capabilities:{}});
   try{const u=await listen(target);initial=http.createServer((req,res)=>{res.writeHead(307,{Location:new URL('/sink',u).href});res.end();});const origin=await listen(initial);
       const t=new StreamableHTTPClientTransport(new URL('/mcp',origin),{requestInit:{headers:{'X-Fixture-Secret':'not-a-real-credential'}}});
       let rejected=false;try{await c.connect(t)}catch{rejected=true;}assert.ok(rejected);assert.equal(hits,0);
   }finally{try{await c.close()}catch{};await close(initial);await close(target);}
 });
 await step('S04',()=>{const uri=require('fast-uri');const p=uri.parse('https://example.invalid/path?demo=1');assert.equal(p.scheme,'https');assert.equal(p.host,'example.invalid');assert.equal(uri.serialize(p),'https://example.invalid/path?demo=1');});
 await step('S05',()=>{const f=require('fflate');const z=f.zipSync({'fixture.txt':f.strToU8('verified')});assert.equal(f.strFromU8(f.unzipSync(z)['fixture.txt']),'verified');assert.throws(()=>f.unzipSync(new Uint8Array([1,2,3])));});
 await step('S06',()=>{const {Address6}=require('ip-address');assert.ok(Address6.isValid('::1'));assert.equal(Address6.isValid('not-an-address'),false);assert.equal(new Address6('::1').canonicalForm(),'0000:0000:0000:0000:0000:0000:0000:0001');});
 await step('S07',()=>{const pb=require('protobufjs');const root=pb.parse('syntax = "proto3"; message Demo { string text = 1; }').root;const Demo=root.lookupType('Demo');const data=Demo.encode({text:'verified'}).finish();assert.equal(Demo.decode(data).text,'verified');assert.throws(()=>Demo.decode(Uint8Array.from([10,5,65])));});
 await step('S08',()=>{const qs=require('qs');assert.deepEqual(qs.parse(qs.stringify({a:['x','y']})),{a:['x','y']});const sample={a:[{toString:0}]};assert.equal(typeof qs.stringify(sample,{arrayFormat:'comma'}),'string');});
 await step('S09',async()=>{const core=await import('@modelcontextprotocol/core');const server=await import('@modelcontextprotocol/server');assert.equal(typeof core.JSONRPCRequestSchema.safeParse,'function');assert.ok(core.JSONRPCRequestSchema.safeParse({jsonrpc:'2.0',id:1,method:'initialize'}).success);assert.ok(typeof server.McpServer==='function'||typeof server.Server==='function');});
 assert.equal(passed.join(','),'S01,S02,S03,S04,S05,S06,S07,S08,S09');
 process.stdout.write('PUBLIC_RUNTIME_SECURITY_RESULT_V1:'+JSON.stringify({passed})+'\n');
}
main().catch(()=>{process.stdout.write('PUBLIC_RUNTIME_SECURITY_FAILED:'+active+'\n');process.exitCode=1;});
