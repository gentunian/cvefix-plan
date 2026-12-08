'use strict';
// Builds the installed dependency graph of a project.
//
// Two sources are supported:
//  - node_modules on disk (works for npm, yarn classic and pnpm, because we
//    follow symlinks and apply Node's own module resolution to real paths)
//  - package-lock.json / npm-shrinkwrap.json v2+ when nothing is installed
//
// Both produce the same shape:
//   nodes:   Map<id, { id, name, version, isRoot, deps: [{ name, range, type }] }>
//   edges:   Map<id, Map<depName, targetId | null>>
//   resolveFrom(id, name) -> targetId | null   (Node-style lookup from a node)

const fs = require('fs');
const path = require('path');

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function detectManager(root) {
  if (fs.existsSync(path.join(root, 'pnpm-lock.yaml'))) return 'pnpm';
  if (fs.existsSync(path.join(root, 'yarn.lock'))) return 'yarn';
  if (fs.existsSync(path.join(root, 'bun.lockb')) || fs.existsSync(path.join(root, 'bun.lock'))) return 'bun';
  return 'npm';
}

// Ordered so that when a name appears in several fields the first one wins.
function depsOf(pkg, isRoot) {
  const out = new Map();
  const add = (field, type) => {
    for (const [name, range] of Object.entries(pkg[field] || {})) {
      if (out.has(name)) continue;
      let t = type;
      if (type === 'peer' && pkg.peerDependenciesMeta?.[name]?.optional) t = 'peerOptional';
      out.set(name, { name, range: String(range), type: t });
    }
  };
  add('dependencies', 'prod');
  add('optionalDependencies', 'optional');
  if (isRoot) add('devDependencies', 'dev');
  add('peerDependencies', 'peer');
  return [...out.values()];
}

function makeNode(id, pkg, fallbackName, isRoot) {
  return {
    id,
    name: pkg.name || fallbackName || '(root)',
    version: pkg.version || '0.0.0',
    isRoot,
    deps: depsOf(pkg, isRoot),
  };
}

// Mark every node that is only reachable through the root's devDependencies.
function markDev(graph) {
  const prod = new Set(['']);
  const queue = [''];
  while (queue.length) {
    const id = queue.shift();
    const node = graph.nodes.get(id);
    for (const dep of node.deps) {
      if (id === '' && dep.type === 'dev') continue;
      const t = graph.edges.get(id).get(dep.name);
      if (t != null && !prod.has(t)) {
        prod.add(t);
        queue.push(t);
      }
    }
  }
  for (const node of graph.nodes.values()) node.dev = !prod.has(node.id);
}

function loadFromNodeModules(root, rootPkg) {
  const nodes = new Map();
  const edges = new Map();
  const dirs = new Map(); // id -> real directory
  const idOf = (dir) => (dir === root ? '' : path.relative(root, dir).split(path.sep).join('/'));

  function climb(start, name) {
    let dir = start;
    for (;;) {
      if (path.basename(dir) !== 'node_modules') {
        const cand = path.join(dir, 'node_modules', name);
        if (fs.existsSync(path.join(cand, 'package.json'))) return fs.realpathSync(cand);
      }
      if (dir === root) return null;
      const parent = path.dirname(dir);
      if (parent === dir) return null;
      dir = parent;
    }
  }

  const findCache = new Map();
  function findPkgDir(fromDir, name) {
    const key = fromDir + '\0' + name;
    if (!findCache.has(key)) {
      const inside = fromDir === root || fromDir.startsWith(root + path.sep);
      // Packages outside the project (linked workspaces) fall back to the root.
      findCache.set(key, climb(fromDir, name) ?? (inside ? null : climb(root, name)));
    }
    return findCache.get(key);
  }

  function addNode(dir, pkg, isRoot) {
    const id = idOf(dir);
    nodes.set(id, makeNode(id, pkg, path.basename(dir), isRoot));
    edges.set(id, new Map());
    dirs.set(id, dir);
    return id;
  }

  addNode(root, rootPkg, true);
  const queue = [''];
  while (queue.length) {
    const id = queue.shift();
    const dir = dirs.get(id);
    for (const dep of nodes.get(id).deps) {
      const target = findPkgDir(dir, dep.name);
      let tid = null;
      if (target) {
        tid = idOf(target);
        if (!nodes.has(tid)) {
          const pj = readJson(path.join(target, 'package.json')) || {};
          addNode(target, { ...pj, name: pj.name || dep.name }, false);
          queue.push(tid);
        }
      }
      edges.get(id).set(dep.name, tid);
    }
  }

  const resolveFrom = (id, name) => {
    const dir = dirs.get(id);
    if (!dir) return null;
    const t = findPkgDir(dir, name);
    return t && nodes.has(idOf(t)) ? idOf(t) : null;
  };

  return { nodes, edges, resolveFrom, source: 'node_modules' };
}

// rootKey: the project's own key in the lockfile ('' normally, e.g. 'packages/web'
// for a workspace analysed on its own). Internally the project is always id ''.
function loadFromLockfile(rootPkg, lock, lockName, rootKey = '') {
  const pk = lock.packages;
  const toKey = (id) => (id === '' ? rootKey : id);
  const toId = (key) => (key === rootKey ? '' : key);
  const nodes = new Map();
  const edges = new Map();
  const nameFromKey = (key) => key.slice(key.lastIndexOf('node_modules/') + 'node_modules/'.length);

  const follow = (key) => toId(pk[key]?.link ? pk[key].resolved : key);

  function resolveKey(fromId, name) {
    let base = toKey(fromId);
    for (;;) {
      const cand = (base ? base + '/' : '') + 'node_modules/' + name;
      if (pk[cand]) return follow(cand);
      if (!base) return null;
      const i = base.lastIndexOf('/node_modules/');
      base = i < 0 ? '' : base.slice(0, i);
    }
  }

  function addNode(key, isRoot) {
    const entry = isRoot ? rootPkg : pk[key] || {};
    nodes.set(key, makeNode(key, entry, nameFromKey(key), isRoot));
    edges.set(key, new Map());
  }

  addNode('', true);
  const queue = [''];
  while (queue.length) {
    const id = queue.shift();
    for (const dep of nodes.get(id).deps) {
      const tid = resolveKey(id, dep.name);
      if (tid != null && !nodes.has(tid)) {
        addNode(tid, false);
        if (!pk[tid]?.name) nodes.get(tid).name = dep.name;
        queue.push(tid);
      }
      edges.get(id).set(dep.name, tid);
    }
  }

  const resolveFrom = (id, name) => {
    const t = resolveKey(id, name);
    return t != null && nodes.has(t) ? t : null;
  };

  return { nodes, edges, resolveFrom, source: lockName };
}

/**
 * The project's own manifest. package-lock.json v2+ keeps a copy of the root
 * package.json's name, version and dependency ranges under packages[''], so a
 * folder with only a lockfile still works.
 */
function rootFromLock(lock, key = '') {
  const entry = lock?.packages?.[key];
  return entry ? { ...entry, name: entry.name || (key ? key.split('/').pop() : '(root)') } : null;
}

function readLock(root) {
  const lockName = ['npm-shrinkwrap.json', 'package-lock.json'].find((f) => fs.existsSync(path.join(root, f)));
  if (!lockName) return {};
  const file = path.join(root, lockName);
  try {
    return { lockName, lock: JSON.parse(fs.readFileSync(file, 'utf8')) };
  } catch (e) {
    throw new Error(`Can't parse ${file}: ${e.message}`);
  }
}

function load(projectDir) {
  const root = fs.realpathSync(path.resolve(projectDir));
  const pkgFile = path.join(root, 'package.json');
  let rootPkg = null;
  if (fs.existsSync(pkgFile)) {
    try {
      rootPkg = JSON.parse(fs.readFileSync(pkgFile, 'utf8'));
    } catch (e) {
      throw new Error(`Can't parse ${pkgFile}: ${e.message}`);
    }
  }
  const { lockName, lock } = readLock(root);
  const lockV1 = lock && !lock.packages;
  rootPkg ||= rootFromLock(lock);
  if (!rootPkg) {
    throw new Error(
      lockV1
        ? `${lockName} in ${root} is lockfileVersion ${lock.lockfileVersion ?? 1} and there is no package.json. ` +
            `cvefix-plan needs a package.json or a lockfile from npm 7+ (lockfileVersion 2 or 3).`
        : `No package.json or package-lock.json in ${root}.`
    );
  }

  let graph;
  if (fs.existsSync(path.join(root, 'node_modules'))) {
    graph = loadFromNodeModules(root, rootPkg);
  } else {
    if (!lock?.packages) {
      throw new Error(
        lockV1
          ? `${lockName} in ${root} is lockfileVersion ${lock.lockfileVersion ?? 1}; without node_modules cvefix-plan needs lockfileVersion 2 or 3 (npm 7+). ` +
              `Regenerate it with: npm install --package-lock-only`
          : `Nothing installed in ${root}: run your package manager's install first (or provide a package-lock.json with lockfileVersion >= 2).`
      );
    }
    graph = loadFromLockfile(rootPkg, lock, lockName);
  }

  return finalize(graph, { root, rootPkg, manager: detectManager(root) });
}

function finalize(graph, { root, rootPkg, manager }) {
  graph.root = root;
  graph.rootPkg = rootPkg;
  graph.manager = manager;
  markDev(graph);
  return graph;
}

/**
 * Build a graph from lockfile contents handed over by the UI (dropped file,
 * clipboard, paste). `pkg` is an optional package.json object.
 */
function loadFromLockObject(lock, { pkg = null, label = 'package-lock.json' } = {}) {
  if (!lock || typeof lock !== 'object' || Array.isArray(lock)) throw new Error('That is not a package-lock.json (expected a JSON object).');
  if (!('lockfileVersion' in lock)) {
    if (lock.dependencies || lock.devDependencies) throw new Error('That looks like a package.json. Drop or paste the package-lock.json (you can add the package.json too).');
    throw new Error('That is not a package-lock.json (no "lockfileVersion" field).');
  }
  if (!lock.packages) {
    throw new Error(`This lockfile is lockfileVersion ${lock.lockfileVersion}; cvefix-plan needs version 2 or 3 (npm 7+). Regenerate it with: npm install --package-lock-only`);
  }
  const rootPkg = pkg || rootFromLock(lock);
  if (!rootPkg) throw new Error('The lockfile has no root entry (packages[""]); add the package.json as well.');
  return finalize(loadFromLockfile(rootPkg, lock, label), { root: label, rootPkg, manager: 'npm' });
}

module.exports = { load, depsOf, loadFromLockfile, loadFromLockObject, finalize, rootFromLock };
