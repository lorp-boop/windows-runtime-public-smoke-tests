'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { runDiagnostic } = require('./typert-probe.cjs');

async function runBuild(cfg) {
  const receipt = await runDiagnostic(cfg);
  fs.writeFileSync(path.join(cfg.allowed, 'typert-diagnostic-result.json'),
    JSON.stringify(receipt), { flag: 'wx' });
  return receipt.transportStopped ? 89 : 0;
}

module.exports = { runBuild };
