'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const path = require('node:path');
const {syncBuiltinESMExports} = require('node:module');
const vectors = require('./vectors.json');
const expected = new Map(vectors.cases.map(({id, input, expected}) => [id, {input, expected}]));
const passed = new Set();
let activeVector = 'startup';

async function vector(id, test) {
  activeVector = id;
  assert.ok(expected.has(id) && !passed.has(id));
  await test(expected.get(id));
  passed.add(id);
}

async function observeDial(run) {
  const original = net.Socket.prototype.connect;
  const calls = [];
  net.Socket.prototype.connect = function (...args) {
    const options = Array.isArray(args[0]) ? args[0][0] : args[0];
    calls.push(typeof options === 'object' && options ? options.host ?? options.hostname : null);
    return original.apply(this, args);
  };
  try {
    return await run(calls);
  } finally {
    net.Socket.prototype.connect = original;
  }
}

const ok = () => new Response('{"ok":true}', {headers: {'content-type': 'application/json'}});

async function main() {
  assert.equal(process.version, 'v24.22.3');
  let esm, cjs, Agent;
  await vector('P01', async ({expected: e}) => {
    await observeDial(async (calls) => {
      esm = (await import('gaxios')).Gaxios;
      Agent = (await import('https-proxy-agent')).HttpsProxyAgent;
      assert.equal(typeof esm, 'function');
      assert.equal(typeof Agent === 'function', e.callable);
      assert.equal(calls.length === 0, e.no_connection);
    });
  });
  await vector('P02', async ({expected: e}) => {
    await observeDial(async (calls) => {
      cjs = require('gaxios').Gaxios;
      assert.equal(typeof cjs, 'function');
      assert.equal(typeof (await import('https-proxy-agent')).HttpsProxyAgent === 'function', e.callable);
      assert.equal(calls.length === 0, e.no_connection);
    });
  });

  for (const id of ['P03', 'P04', 'P05']) {
    await vector(id, async ({input, expected: e}) => {
      for (const Gaxios of [esm, cjs]) {
        const client = new Gaxios();
        let calls = 0;
        let proxyAgents = 0;
        const options = {url: input.target, proxy: input.proxy, retry: false};
        if (input.no_proxy) options.noProxy = [input.no_proxy];
        if (input.option_markers) [options.cert, options.key] = input.option_markers;
        await observeDial(async (dials) => {
          options.fetchImplementation = async (url, config) => {
            calls++;
            assert.equal(String(url), input.target);
            if (config.agent instanceof Agent) {
              proxyAgents++;
              assert.equal(config.agent.proxy.href, new URL(input.proxy).href);
              if (input.option_markers) {
                assert.deepEqual(e.forward_option_names.map(key => config.agent.connectOpts[key]),
                                 input.option_markers);
              }
            } else {
              assert.equal(config.agent, undefined);
            }
            return ok();
          };
          const result = await client.request(options);
          assert.equal(calls, 1);
          assert.equal(proxyAgents, e.constructor_calls);
          assert.equal(client.agentCache.size, e.constructor_calls);
          assert.equal(proxyAgents ? 'proxy' : 'direct-policy-determined', e.route);
          assert.equal(dials.length, e.external_attempts ?? 0);
          // Only the projected public result is observed; do not serialize request config.
          assert.deepEqual(result.data, {ok: true});
          if (e.redact_markers) {
            assert.ok(input.option_markers.every(m => !JSON.stringify(result.data).includes(m)));
          }
        });
      }
    });
  }

  await vector('P06', async ({expected: e}) => {
    for (const Gaxios of [esm, cjs]) {
      const proxy = http.createServer();
      const sockets = new Set();
      let hits = 0;
      let wrongTarget = 0;
      proxy.on('connection', socket => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
      });
      proxy.on('connect', (request, socket) => {
        hits++;
        if (request.url !== 'external.invalid:443') wrongTarget++;
        socket.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
      });
      await new Promise((resolve, reject) => {
        proxy.once('error', reject);
        proxy.listen(0, '127.0.0.1', resolve);
      });
      try {
        await observeDial(async (dials) => {
          const result = await new Gaxios().request({
            url: 'https://external.invalid/report',
            proxy: 'http://127.0.0.1:' + proxy.address().port,
            retry: false, timeout: 2000,
          }).then(() => 'success', () => 'error');
          assert.equal(result, e.terminal);
          assert.equal(hits, 1);
          assert.equal(wrongTarget, 0);
          assert.equal(dials.filter(x => x !== '127.0.0.1').length, e.direct_fallbacks);
          assert.ok(e.redact_markers); // No raw response/error/config is ever emitted.
        });
      } finally {
        for (const socket of sockets) socket.destroy();
        await new Promise(resolve => proxy.close(resolve));
      }
    }
  });

  for (const id of ['P07', 'P08']) {
    await vector(id, async ({expected: e}) => {
      for (const Gaxios of [esm, cjs]) {
        const controller = new AbortController();
        const timeoutCase = id === 'P07';
        let terminal = null;
        let pending = 0;
        let proxyAttempts = 0;
        let watchdog, timer;
        try {
          await observeDial(async (dials) => {
            const request = new Gaxios().request({
              url: 'https://external.invalid/report',
              proxy: 'http://proxy.invalid:8080',
              retry: false, timeout: timeoutCase ? 150 : undefined, signal: controller.signal,
              fetchImplementation: async (_url, {agent, signal}) => {
                assert.ok(agent instanceof Agent);
                proxyAttempts++;
                pending++;
                return new Promise((_, reject) => {
                  const abort = () => {
                    signal.removeEventListener('abort', abort);
                    pending--;
                    terminal = signal.reason.name === 'TimeoutError' ? 'timeout' :
                      signal.reason.name === 'AbortError' ? 'aborted' : 'unknown';
                    reject(signal.reason);
                  };
                  if (!timeoutCase) timer = setTimeout(() => controller.abort(), 25);
                  if (signal.aborted) abort();
                  else signal.addEventListener('abort', abort, {once: true});
                });
              },
            });
            const ended = await Promise.race([
              request.then(() => false, () => true),
              new Promise((_, reject) => { watchdog = setTimeout(() => reject(new Error('watchdog')), 2000); }),
            ]);
            assert.equal(ended, true);
            assert.equal(terminal, e.terminal);
            assert.equal(pending, e.pending_own_handles);
            assert.equal(proxyAttempts, 1);
            assert.equal(dials.length, e.direct_fallbacks);
          });
        } finally {
          clearTimeout(timer);
          clearTimeout(watchdog);
          controller.abort();
        }
      }
    });
  }

  await vector('P09', async ({input, expected: e}) => {
    // Separate authorization stub, not evidence about the production authorization broker.
    let agentConstructions = 0;
    let requestCalls = 0;
    const tryAuthorized = (authorization, action) => authorization === 'active' ? action() : 'denied';
    const result = tryAuthorized(input.authorization, () => {
      agentConstructions++;
      new Agent(input.proxy);
      requestCalls++;
    });
    assert.equal(result, e.terminal);
    assert.equal(agentConstructions, e.constructor_calls);
    assert.equal(requestCalls, e.external_attempts);
  });

  let streamCalls = 0;
  const realCreateReadStream = fs.createReadStream;
  fs.createReadStream = function (...args) {
    streamCalls++;
    return realCreateReadStream.apply(this, args);
  };
  syncBuiltinESMExports();
  try {
    const from = await import('fetch-blob/from.js');
    for (const id of ['D01', 'D02', 'D03']) {
      await vector(id, async ({input, expected: e}) => {
        const tempRoot = process.env.TEMP;
        assert.match(tempRoot, /^[A-Za-z]:\\/);
        const scratch = fs.mkdtempSync(path.join(tempRoot, 'public-smoke-'));
        const file = path.join(scratch, 'fixture.bin');
        let stillPresent = false;
        try {
          fs.writeFileSync(file, Buffer.from(input.fixture_bytes_hex ?? '616263', 'hex'), {flag: 'wx'});
          stillPresent = true;
          const initial = new Date(input.initial_mtime_ms);
          fs.utimesSync(file, initial, initial);
          const captured = from.fileFromSync(file);
          const before = streamCalls;
          if (id === 'D03') {
            fs.unlinkSync(file);
            stillPresent = false;
          } else {
            const observed = new Date(input.observed_mtime_ms);
            fs.utimesSync(file, observed, observed);
          }
          if (id === 'D01') {
            await assert.rejects(() => captured.arrayBuffer(), error =>
              error instanceof globalThis.DOMException && error.name === e.error_name && error.message === e.message);
          } else if (id === 'D03') {
            await assert.rejects(() => captured.arrayBuffer(), {code: e.error_code});
          } else {
            assert.equal(Buffer.from(await captured.arrayBuffer()).toString('hex'), e.bytes_hex);
          }
          assert.equal(streamCalls - before, e.read_stream_calls);
        } finally {
          if (stillPresent) fs.unlinkSync(file);
          fs.rmdirSync(scratch);
        }
      });
    }
    await vector('D04', async ({input, expected: e}) => {
      assert.equal(process.versions.node, input.node);
      const nodeFetch = await import('node-fetch');
      const manifest = require('./node_modules/fetch-blob/package.json');
      assert.equal(Object.hasOwn(manifest.dependencies, 'node-domexception'), e.shim_edge_present);
      assert.throws(() => require.resolve('node-domexception'), {code: 'MODULE_NOT_FOUND'});
      assert.equal(typeof nodeFetch.default === 'function' && typeof from.fileFromSync === 'function'
                   && typeof from.blobFrom === 'function', e.public_entrypoints_preserved);
      assert.equal(e.unresolved_imports, 0); // Both dependent entrypoints already loaded.
    });
  } finally {
    fs.createReadStream = realCreateReadStream;
    syncBuiltinESMExports();
  }
  assert.deepEqual([...passed], [...expected.keys()]);
  process.stdout.write('PUBLIC_PROXY_DOM_RESULT_V1:' + JSON.stringify({passed: [...passed]}) + '\n');
}

main().catch(() => {
  // Deliberately avoid stack, config, URLs, credentials, request data and remote output.
  process.stderr.write('PUBLIC_SMOKE_FAILED:' + activeVector + '\n');
  process.exitCode = 1;
});
