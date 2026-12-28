'use strict';
// Data-only plan for the hosted Windows equivalence run. No junctions or programs are started.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const digest = data => createHash('sha256').update(data).digest('hex');

const LAYOUT = '9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d';
const PLACEMENT = '77ad08dbf9c43aba6980b79201dad0f0e9e795d4808428530f1415bb53e47697';
function need(ok, code) { if (!ok) throw Error(code); }

function exact(file, cap, expected) {
  const stat = fs.lstatSync(file);
  need(stat.isFile() && stat.size > 0 && stat.size <= cap, 'INPUT_SHAPE');
  const bytes = fs.readFileSync(file);
  need(bytes.length === stat.size && digest(bytes) === expected, 'INPUT_DIGEST');
  return bytes;
}

function build(layout, placement) {
  const graph = layout.placements;
  const reference = placement.plan(layout);
  need(reference.roots.size === 873 && reference.edgeCount === 3908
    && Object.keys(layout.artifact_integrities).length === 472
    && layout.typert_contributor_paths.length === 56 && layout.expected_products.length === 280
    && layout.expected_symlinks.length === 13, 'PIN_COUNTS');
  const ownerByPath = new Map([...reference.roots].map(([id, item]) => [item.target, id]));
  need(ownerByPath.size === reference.roots.size, 'PHYSICAL_PLACEMENT_COLLISION');
  const topology = [];
  const counts = {};
  const fanIn = new Map();
  const edges = new Map();
  for (const [owner, item] of reference.roots) {
    for (const { alias, target } of item.edges) {
      const targetId = ownerByPath.get(target);
      need(targetId && graph[owner][alias] === targetId, 'PLAN_DISAGREEMENT');
      const key = item.target + '/node_modules/' + alias;
      const folded = key.toUpperCase().normalize('NFC');
      need(!edges.has(folded), 'EDGE_COLLISION');
      const edge = { path: key, target, owner, targetId };
      edges.set(folded, edge);
      topology.push(edge);
      const index = owner.split(':')[0] + '->' + targetId.split(':')[0];
      counts[index] = (counts[index] || 0) + 1;
      fanIn.set(targetId, (fanIn.get(targetId) || 0) + 1);
    }
  }

  function trace(label, id, aliases, tail = 'package.json') {
    const root = reference.roots.get(id);
    need(root && aliases.length > 0 && aliases.length <= 4, 'WITNESS_SCOPE');
    let raw = root.target;
    const observed = [];
    for (const alias of aliases) {
      const edgeName = reference.roots.get(id).target + '/node_modules/' + alias;
      const edge = edges.get(edgeName.toUpperCase().normalize('NFC'));
      need(edge && edge.path === edgeName && edge.owner === id, 'WITNESS_UNKNOWN');
      raw += '/node_modules/' + alias;
      observed.push(edge.path);
      id = edge.targetId;
    }
    need(tail === 'package.json' || tail === 'fixture-canonical-proof-absent.json', 'WITNESS_TAIL');
    return { label, logical: raw + '/' + tail, physical: reference.roots.get(id).target + '/' + tail,
      hops: observed, terminal: tail === 'package.json' ? 'REGULAR_EXPECTED' : 'MISSING_TO_PROVE' };
  }

  const jridgewell = ['@jridgewell/gen-mapping','@jridgewell/trace-mapping','@jridgewell/resolve-uri'];
  const witnesses = [
    trace('direct-registry', 'workspace:.', ['typescript']),
    trace('same-registry-placement', 'workspace:packages/typert/generator', ['typescript']),
    trace('scoped-workspace', 'workspace:apps/cli', ['@deepseek-ai/cordis']),
    trace('same-workspace-placement', 'workspace:packages/typert/generator', ['@deepseek-ai/cordis']),
    trace('mixed-three-hops', 'workspace:packages/typert/generator', jridgewell),
    trace('mixed-four-hops', 'workspace:packages/experimental/client-ui-im-connector',
      ['@deepseek-ai/dsh-im','@deepseek-ai/cordis-plugin-im-markdown','hast-util-raw','parse5']),
    trace('missing-leaf-three-hops', 'workspace:packages/typert/generator', jridgewell, 'fixture-canonical-proof-absent.json'),
  ];
  need(witnesses[0].physical === witnesses[1].physical
    && witnesses[2].physical === witnesses[3].physical, 'SHARED_TARGET');
  const repeatedContexts = new Map();
  for (const id of reference.roots.keys()) {
    if (!id.startsWith('snapshot:')) continue;
    const artifact = id.split('(')[0];
    repeatedContexts.set(artifact, (repeatedContexts.get(artifact) || 0) + 1);
  }
  return { schema: 'typert-full-pnpm-alias-plan-v4', pinnedLayoutSha256: LAYOUT,
    pinnedPlacementSha256: PLACEMENT, physicalPlacements: reference.roots.size,
    aliases: topology.length, canonicalTopologySha256: digest(JSON.stringify(topology)), edgeKinds: counts,
    peakFanIn: Math.max(...fanIn.values()), omittedGitSymlinks: layout.expected_symlinks.length,
    artifactIdentitiesWithMultipleContexts: [...repeatedContexts.values()].filter(n => n > 1).length,
    maxWitnessHops: Math.max(...witnesses.map(w => w.hops.length)),
    maxWitnessRelativeCharacters: Math.max(...witnesses.map(w => w.logical.length)),
    witnesses, windowsIdentityEvidence: false, generatorExecuted: false };
}

if (require.main === module) {
  const [layoutPath, placementPath] = process.argv.slice(2);
  need(process.argv.length === 4, 'ARGUMENTS');
  const layout = JSON.parse(exact(layoutPath, 16 * 1024 * 1024, LAYOUT));
  exact(placementPath, 131072, PLACEMENT);
  const placement = require(path.resolve(placementPath));
  process.stdout.write(JSON.stringify(build(layout, placement), null, 2) + '\n');
}

module.exports = { build };
