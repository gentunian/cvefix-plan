#!/usr/bin/env node
'use strict';

const path = require('path');
const { execFile } = require('child_process');
const fs = require('fs');
const { load, loadFromLockObject } = require('../lib/loader');
const { isRemote, loadRemote } = require('../lib/remote');
const { Registry, detectRegistry } = require('../lib/registry');
const { Session } = require('../lib/session');
const { createServer } = require('../lib/server');

const HELP = `
cvefix-plan — explore installed dependencies and plan version bumps

Usage:
  cvefix-plan [project] [--port 4870] [--no-open]
      Start the web UI. Without a project it opens empty: drop a package-lock.json
      on the tree, load it from the clipboard, or paste it.

  cvefix-plan plan <package> <version> [project] [--from <installed-version>] [--json]
      Print what has to change so <package> resolves to <version>.

  <project> is a local folder, a package-lock.json file, or a repository URL, e.g.
      https://github.com/owner/repo
      https://github.com/owner/repo/tree/<branch>/<dir>
      github:owner/repo#<ref>      gitlab:group/repo
  URLs are read from their package.json + package-lock.json (v2+) without cloning.
  Private repositories: set GITHUB_TOKEN or GITLAB_TOKEN.

Options:
  --registry <url>   Registry to query (default: from npm config)
  --port <n>         Port for the UI (default 4870, 0 = random)
  --no-open          Don't open a browser
  -h, --help         Show this help
`;

function parseArgs(argv) {
  const opts = { _: [], port: 4870, open: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--no-open') opts.open = false;
    else if (a === '--json') opts.json = true;
    else if (a === '--port') opts.port = Number(argv[++i]);
    else if (a === '--registry') opts.registry = argv[++i];
    else if (a === '--from') opts.from = argv[++i];
    else opts._.push(a);
  }
  return opts;
}

function openBrowser(url) {
  const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
  const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
  execFile(cmd, args, () => {});
}

function printPlan(plan) {
  const line = (s = '') => process.stdout.write(s + '\n');
  line(`\n${plan.name}: ${plan.from} → ${plan.to}  ${plan.resolvable ? '✔ reachable by bumping' : '✖ needs an override'}\n`);
  const walk = (step, indent) => {
    for (const l of step.parents) {
      const pad = '  '.repeat(indent);
      const who = l.isRoot ? 'package.json' : `${l.name}@${l.version}`;
      const msg = {
        ok: `accepts it (${l.key}: "${l.range}")`,
        uncomparable: `uses a non-semver spec "${l.range}" — check manually`,
        'edit-root': `change "${l.key}": "${l.range}" → "${l.newRange}"`,
        bump: `bump to ${l.step?.to} (range there: ${l.dropped ? 'dependency removed' : `"${l.newRange}"`})`,
        blocked: l.unavailable
          ? `can't look for a newer version (${l.unavailable}; private package?)`
          : `no published version accepts it (latest ${l.latest} wants "${l.latestRange ?? 'n/a'}")`,
      }[l.status];
      line(`${pad}← ${who}: ${msg}`);
      if (l.status === 'blocked' && l.via?.length) {
        line(`${pad}    why ${l.name} is in your tree:`);
        for (const v of l.via) line(`${pad}      ${v.dev ? '(dev) ' : ''}${v.chain.length > 1 ? v.chain.join(' → ') : v.chain[0] + ' (listed in your package.json)'}`);
      }
      if (l.step) walk(l.step, indent + 1);
    }
  };
  for (const r of plan.roots) {
    line(`${r.name}@${r.from} (${r.id})`);
    walk(r, 1);
  }
  if (plan.warnings.length) line('\nWarnings:\n' + plan.warnings.map((w) => '  ' + w).join('\n'));
  line('\nCommands:');
  for (const c of plan.commands) line(`  ${c.cmd}\n      # ${c.why}`);
  if (!plan.resolvable) {
    const o = plan.overrides[plan.overrides.preferred] || plan.overrides.npm;
    line('\nAdd to package.json:\n' + JSON.stringify(o, null, 2).replace(/^/gm, '  '));
  }
  line();
}

async function loadTarget(target) {
  if (isRemote(target)) return loadRemote(target);
  const full = path.resolve(target);
  if (fs.statSync(full).isFile()) {
    // A lockfile path: use a package.json next to it when there is one.
    const text = (f) => fs.readFileSync(f, 'utf8');
    const sibling = path.join(path.dirname(full), 'package.json');
    let lock;
    try {
      lock = JSON.parse(text(full));
    } catch (e) {
      throw new Error(`Can't parse ${full}: ${e.message}`);
    }
    const pkg = fs.existsSync(sibling) ? JSON.parse(text(sibling)) : null;
    return loadFromLockObject(lock, { pkg, label: full });
  }
  return load(full);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) return process.stdout.write(HELP);

  const isPlan = opts._[0] === 'plan';
  const target = isPlan ? opts._[3] || '.' : opts._[0];
  let regCwd = target && !isRemote(target) ? path.resolve(target) : process.cwd();
  try {
    if (require('fs').statSync(regCwd).isFile()) regCwd = path.dirname(regCwd);
  } catch {}
  const registry = new Registry(opts.registry || detectRegistry(regCwd), { cwd: regCwd });
  const graph = target ? await loadTarget(target) : null;
  const session = graph && new Session(graph, registry);
  const dir = graph?.root;

  if (isPlan) {
    const [, name, to] = opts._;
    if (!name || !to) throw new Error('Usage: cvefix-plan plan <package> <version> [project-dir]');
    const versions = [...new Set(session.instancesOf(name).map((n) => n.version))];
    if (!versions.length) throw new Error(`${name} is not installed in ${dir}`);
    const froms = opts.from ? [opts.from] : versions;
    const plans = [];
    for (const from of froms) if (from !== to) plans.push(await session.plan(name, from, to));
    if (opts.json) process.stdout.write(JSON.stringify(plans, null, 2) + '\n');
    else if (!plans.length) process.stdout.write(`${name} is already at ${to}\n`);
    else plans.forEach(printPlan);
    return;
  }

  const server = createServer(session, registry);
  server.listen(opts.port, '127.0.0.1', () => {
    const url = `http://127.0.0.1:${server.address().port}/`;
    if (graph) console.log(`cvefix-plan: ${graph.nodes.size - 1} packages loaded from ${graph.source} (${graph.manager})`);
    else console.log('cvefix-plan: no project given; drop or paste a package-lock.json in the UI');
    console.log(`Open ${url}  (Ctrl+C to stop)`);
    if (opts.open) openBrowser(url);
  });
}

main().catch((e) => {
  console.error('cvefix-plan: ' + e.message);
  process.exit(1);
});
