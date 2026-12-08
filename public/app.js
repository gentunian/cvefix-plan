'use strict';

const $ = (sel) => document.querySelector(sel);
const state = {
  info: null,
  packages: [],
  vulnerable: null,
  selected: null,
  expanded: new Set(['r:']),
  versionCache: new Map(),
  lastPlan: null,
  view: 'tree', // 'board' (Wiz fix board) or 'tree'
};

// ---------- helpers ----------

async function api(path, body) {
  const res = await fetch(path, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

function toast(msg, isError) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (isError ? ' error' : '');
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), isError ? 6000 : 2500);
}

function copyButton(text) {
  return h('button', {
    class: 'copy',
    title: 'Copy',
    onclick: async (e) => {
      e.stopPropagation();
      try {
        await navigator.clipboard.writeText(text);
        toast('Copied');
      } catch {
        toast('Copy failed — select the text manually', true);
      }
    },
  }, 'Copy');
}

const clean = (...xs) => xs.flat(Infinity).filter((x) => x != null && x !== false);

const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, title }, text);

// ---------- packages / search ----------

async function loadPackages() {
  const data = await api('/api/packages');
  state.packages = data.packages;
  if (data.vulnerable) state.vulnerable = data.vulnerable;
  renderResults();
  renderVulnerable();
}

function renderResults() {
  const q = $('#search').value.trim().toLowerCase();
  let list = state.packages;
  if (q) {
    list = list
      .filter((p) => p.name.toLowerCase().includes(q))
      .sort((a, b) => rank(a.name, q) - rank(b.name, q) || a.name.localeCompare(b.name));
  }
  $('#pkg-count').textContent = list.length;
  const ul = $('#results');
  ul.replaceChildren(...list.slice(0, 300).map(pkgItem));
  if (list.length > 300) ul.append(h('li', { class: 'muted more' }, `…${list.length - 300} more, keep typing`));
}

function rank(name, q) {
  const n = name.toLowerCase();
  if (n === q) return 0;
  if (n.startsWith(q) || n.split('/').pop().startsWith(q)) return 1;
  return 2;
}

function pkgItem(p) {
  const versions = [...new Set(p.instances.map((i) => i.version))];
  const changed = p.instances.some((i) => i.changed);
  const vuln = p.instances.some((i) => i.vulns.length);
  const allDev = p.instances.every((i) => i.dev);
  return h(
    'li',
    { class: 'pkg' + (state.selected === p.name ? ' active' : ''), onclick: () => selectPackage(p.name) },
    h('span', { class: 'pkg-name' }, p.name),
    h('span', { class: 'pkg-vers' }, versions.join(', ')),
    vuln && badge('vuln', '!', 'Has known advisories'),
    changed && badge('changed', '•', 'Changed in current scenario'),
    allDev && badge('dev', 'dev')
  );
}

function renderVulnerable() {
  const box = $('#vuln-box');
  if (!state.vulnerable) return (box.hidden = true);
  box.hidden = false;
  $('#vuln-count').textContent = state.vulnerable.length;
  const ul = $('#vuln-list');
  if (!state.vulnerable.length) return ul.replaceChildren(h('li', { class: 'muted' }, 'No known advisories 🎉'));
  ul.replaceChildren(
    ...state.vulnerable.map((v) => {
      const sev = worstSeverity(v.advisories);
      return h(
        'li',
        { class: 'pkg', onclick: () => selectPackage(v.name, v.version) },
        h('span', { class: 'pkg-name' }, v.name),
        h('span', { class: 'pkg-vers' }, v.version),
        badge('sev sev-' + sev, sev)
      );
    })
  );
}

function worstSeverity(advs) {
  const order = ['critical', 'high', 'moderate', 'low', 'info'];
  return order.find((s) => advs.some((a) => a.severity === s)) || 'info';
}

// ---------- tree ----------

async function renderTree() {
  const tree = $('#tree');
  const info = state.info;
  const root = h(
    'li',
    { class: 'node open', dataset: { key: 'r:' } },
    h('div', { class: 'row root' }, h('span', { class: 'toggle' }, '▾'), h('span', { class: 'name' }, info.name), h('span', { class: 'ver' }, info.version)),
    h('ul')
  );
  const fresh = h('ul', { class: 'tree', id: 'tree' }, root);
  await loadChildren(root.querySelector('ul'), 'r:', 'r:', new Set(['r:']));
  tree.replaceWith(fresh);
}

async function loadChildren(ul, ref, key, ancestors) {
  ul.replaceChildren(h('li', { class: 'muted loading' }, 'Loading…'));
  let items;
  try {
    items = await api('/api/children?ref=' + encodeURIComponent(ref));
  } catch (e) {
    ul.replaceChildren(h('li', { class: 'error' }, e.message));
    return;
  }
  items.sort((a, b) => a.name.localeCompare(b.name));
  const lis = items.map((it) => treeRow(it, key, ancestors));
  ul.replaceChildren(...lis.map((x) => x.li));
  await Promise.all(lis.filter((x) => x.expand).map((x) => x.expand()));
}

function treeRow(it, parentKey, ancestors) {
  const key = parentKey + '>' + (it.ref || 'x:' + it.name);
  const circular = it.ref && ancestors.has(it.ref);
  const expandable = it.ref && !it.leaf && !circular;
  const childUl = h('ul');
  const li = h('li', { class: 'node', dataset: { key, name: it.name } });
  const toggle = h('span', { class: 'toggle' }, expandable ? '▸' : '');

  const expand = async () => {
    li.classList.add('open');
    toggle.textContent = '▾';
    state.expanded.add(key);
    await loadChildren(childUl, it.ref, key, new Set(ancestors).add(it.ref));
  };
  const collapse = () => {
    li.classList.remove('open');
    toggle.textContent = '▸';
    childUl.replaceChildren();
    for (const k of [...state.expanded]) if (k === key || k.startsWith(key + '>')) state.expanded.delete(k);
  };

  const ver = [];
  if (it.previous) ver.push(h('s', {}, it.previous), ' → ');
  else if (it.status === 'new' && it.replaces) ver.push(h('s', {}, it.replaces), ' → ');
  if (it.version) ver.push(it.version);

  const row = h(
    'div',
    {
      class: 'row status-' + it.status + (it.name === state.selected ? ' hit' : ''),
      onclick: () => (expandable ? (li.classList.contains('open') ? collapse() : expand()) : null),
    },
    toggle,
    h('span', { class: 'name', title: 'Show package details', onclick: (e) => (e.stopPropagation(), selectPackage(it.name, it.version)) }, it.name),
    h('span', { class: 'ver' }, ver),
    h('span', { class: 'range', title: 'Range requested by the parent' }, it.key !== it.name ? `${it.key}: ${it.range}` : it.range),
    it.type !== 'prod' && badge('type', it.type),
    it.status === 'changed' && badge('changed', it.rootEdit ? 'edit package.json' : 'changed', it.rootEdit ? 'The range in your package.json must be raised' : null),
    it.status === 'new' && badge('new', 'new install', 'Not installed today; the package manager would fetch this version'),
    it.status === 'override' && badge('override', 'needs override', `${it.version} does not satisfy "${it.range}"`),
    it.status === 'invalid' && badge('invalid', 'range violated', 'Already installed outside the requested range (existing override?)'),
    it.status === 'missing' && badge('missing', 'not installed'),
    it.status === 'unresolved' && badge('missing', 'non-registry spec'),
    it.status === 'error' && badge('invalid', 'error', it.error),
    it.vulns?.length > 0 && badge('vuln', 'vulnerable', `${it.vulns.length} advisory(ies)`),
    circular && badge('type', 'circular')
  );
  li.append(row, childUl);
  return { li, expand: expandable && state.expanded.has(key) ? expand : null };
}

async function reveal(chain) {
  // chain: [{id}, ...] from root to target
  let key = 'r:';
  for (const step of chain.slice(1)) {
    key += '>r:' + step.id;
    state.expanded.add(key);
  }
  state.expanded.delete(key); // don't expand the target itself
  await renderTree();
  const row = document.querySelector(`[data-key="${CSS.escape(key)}"] > .row`);
  if (row) {
    row.scrollIntoView({ block: 'center', behavior: 'smooth' });
    row.classList.add('flash');
    setTimeout(() => row.classList.remove('flash'), 1600);
  }
}

function markHits() {
  document.querySelectorAll('#tree .node').forEach((li) => {
    li.querySelector(':scope > .row')?.classList.toggle('hit', li.dataset.name === state.selected);
  });
}

// ---------- detail ----------

// Header: short chips, full value on hover. Long ones shrink with "…" first.
function projectChips(info) {
  const chip = (cls, title, ...kids) => h('span', { class: 'chip ' + cls, title }, ...kids);
  const out = [chip('keep', `${info.packageCount} packages in the tree`, `${Number(info.packageCount).toLocaleString('en')} packages`)];

  // "package-lock.json @ github.com/owner/repo[/sub]@ref" from a remote load
  const m = /^(.+?) @ (github\.com|gitlab\.com)\/(.+)@([^@\s]+)$/.exec(info.source || '');
  if (m) {
    const [, file, host, where, ref] = m;
    const [owner, repo, ...sub] = where.split('/');
    const short = /^[0-9a-f]{40}$/i.test(ref) ? ref.slice(0, 7) : ref;
    const href = host === 'github.com'
      ? `https://github.com/${owner}/${repo}/tree/${ref}${sub.length ? '/' + sub.join('/') : ''}`
      : `https://gitlab.com/${owner}/${repo}/-/tree/${ref}${sub.length ? '/' + sub.join('/') : ''}`;
    out.push(chip('src', `${file} at ${host}/${where} @ ${ref}`,
      h('a', { href, target: '_blank', rel: 'noreferrer' }, `${[owner, repo, ...sub].join('/')} @ ${short}`)));
  } else if (info.source) {
    const full = info.root && info.root !== info.source ? `${info.source} (${info.root})` : info.source;
    out.push(chip('src', full, info.source.split(/[\\/]/).slice(-2).join('/')));
  }
  if (info.manager) out.push(chip('keep', 'Package manager', info.manager));
  if (info.registry) {
    let host = info.registry;
    try {
      host = new URL(info.registry).host;
    } catch {}
    out.push(chip('reg', `Registry: ${info.registry}`, host));
  }
  return out;
}

function setPanel(which, shown) {
  const cls = which === 'side' ? 'hide-side' : 'hide-detail';
  document.body.classList.toggle(cls, !shown);
  const btn = $(which === 'side' ? '#tog-side' : '#tog-detail');
  const label = which === 'side' ? 'left' : 'right';
  btn.setAttribute('aria-pressed', String(shown));
  btn.title = `${shown ? 'Hide' : 'Show'} the ${label} sidebar ( ${which === 'side' ? '[' : ']'} )`;
  try {
    localStorage.setItem('cvefix-plan:' + cls, shown ? '0' : '1');
  } catch {}
}
const panelShown = (which) => !document.body.classList.contains(which === 'side' ? 'hide-side' : 'hide-detail');

async function selectPackage(name, preferVersion) {
  if (!panelShown('detail')) setPanel('detail', true);
  state.selected = name;
  renderResults();
  markHits();
  const p = state.packages.find((x) => x.name === name);
  const detail = $('#detail');
  if (!p) {
    detail.replaceChildren(h('h2', {}, name), h('p', { class: 'muted' }, 'Not installed in this project (it only appears as a would-be new install).'));
    return;
  }

  const groups = new Map();
  for (const i of p.instances) {
    if (!groups.has(i.version)) groups.set(i.version, []);
    groups.get(i.version).push(i);
  }
  const groupEls = [...groups].sort(([a], [b]) => (a < b ? 1 : -1)).map(([version, insts]) => versionGroup(name, version, insts));

  detail.replaceChildren(...clean(
    h('div', { class: 'detail-head' },
      h('h2', {}, name),
      h('a', { href: `https://www.npmjs.com/package/${name}`, target: '_blank', rel: 'noreferrer' }, 'npm ↗')),
    groups.size > 1 && h('p', { class: 'muted' }, `${groups.size} different versions are installed. Each can be moved separately.`),
    ...groupEls
  ));
  const target = groupEls.find((g) => g.dataset.version === preferVersion) || groupEls[0];
  target?.scrollIntoView({ block: 'nearest' });
}

function versionGroup(name, version, insts) {
  const box = h('div', { class: 'group', dataset: { version } });
  let withDev = false; // this card's "dev deps" checkbox
  const changed = insts.some((i) => i.changed);
  const original = insts[0].original;
  box.append(
    h('div', { class: 'group-head' },
      h('span', { class: 'big-ver' }, changed ? [h('s', {}, original), ' → ', version] : version),
      h('span', { class: 'muted' }, `${insts.length} location${insts.length > 1 ? 's' : ''}`),
      insts.every((i) => i.dev) && badge('dev', 'dev only'),
      insts.some((i) => i.direct) && badge('type', 'direct'),
      insts.some((i) => i.vulns.length) && badge('vuln', 'vulnerable'),
      h('label', { class: 'dev-toggle', title: 'Include devDependencies in "Why is it installed?"' },
        h('input', { type: 'checkbox', checked: withDev, onchange: (e) => { withDev = e.target.checked; loadWhy(); } }),
        'dev deps'))
  );

  // Why is it installed?
  const why = h('div', { class: 'why' }, h('div', { class: 'muted' }, 'Loading dependency paths…'));
  box.append(h('h4', {}, 'Why is it installed?'), why);
  const loadWhy = () => {
    const q = insts.map((i) => 'id=' + encodeURIComponent(i.id)).join('&') + (withDev ? '' : '&dev=0');
    api('/api/why?' + q).then((tree) => {
      why.replaceChildren(...whyLines(tree, withDev));
    }).catch((e) => why.replaceChildren(h('div', { class: 'error' }, e.message)));
  };
  loadWhy();

  // Version picker
  const pick = h('div', { class: 'picker' }, h('div', { class: 'muted' }, 'Loading versions from the registry…'));
  const planBox = h('div', { class: 'plan' });
  box.append(h('h4', {}, 'Move to version'), pick, planBox);
  loadVersions(name, version).then((info) => renderPicker(pick, planBox, info)).catch((e) => pick.replaceChildren(h('div', { class: 'error' }, e.message)));

  const last = state.lastPlan;
  if (last && last.name === name && last.to === version) renderPlan(planBox, last);
  return box;
}

// `npm list <pkg>`-style lines for the tree returned by /api/why.
function whyLines(root, withDev = true) {
  const out = [h('div', { class: 'ls-line' }, `${state.info.name}`)];
  const walk = (node, prefix, chain) => {
    node.children.forEach((c, i) => {
      const last = i === node.children.length - 1;
      const path = [...chain, { id: c.id }];
      out.push(h('div', { class: 'ls-line clickable', title: 'Reveal in tree', onclick: () => reveal(path) },
        h('span', { class: 'sep' }, prefix + (last ? '└── ' : '├── ')),
        h('span', { class: c.target ? 'tgt' : '' }, `${c.name}@${c.version}`),
        c.deduped ? h('span', { class: 'muted' }, ' deduped') : null));
      walk(c, prefix + (last ? '    ' : '│   '), path);
    });
  };
  walk(root, '', [{ id: '' }]);
  if (out.length === 1) out.push(h('div', { class: 'muted' }, withDev ? '(empty)' : '(empty: only needed by dev dependencies)'));
  return out;
}

async function loadVersions(name, current) {
  const k = name + '@' + current;
  if (!state.versionCache.has(k)) {
    const p = api(`/api/versions?name=${encodeURIComponent(name)}&current=${encodeURIComponent(current)}`);
    state.versionCache.set(k, p);
    p.catch(() => state.versionCache.delete(k));
  }
  return state.versionCache.get(k);
}

function renderPicker(pick, planBox, info) {
  const showPre = h('input', { type: 'checkbox' });
  const select = h('select', { class: 'versions' });
  const fill = () => {
    const prev = select.value;
    select.replaceChildren(
      ...info.versions
        .filter((v) => showPre.checked || !v.prerelease || v.current)
        .map((v) => {
          const tags = [];
          if (v.current) tags.push('installed');
          if (v.version === info.latest) tags.push('latest');
          if (v.inRange && !v.current) tags.push('in range');
          if (v.vulns.length) tags.push(`⚠ ${v.vulns.length} advisory`);
          if (v.deprecated) tags.push('deprecated');
          return h('option', { value: v.version }, v.version + (tags.length ? '  —  ' + tags.join(' · ') : ''));
        })
    );
    if (prev) select.value = prev;
  };
  fill();
  showPre.addEventListener('change', fill);
  select.value = suggest(info);

  const btn = h('button', { class: 'primary' }, 'Try version');
  btn.addEventListener('click', async () => {
    if (select.value === info.current) return toast('That is the installed version');
    btn.disabled = true;
    btn.textContent = 'Working it out…';
    try {
      const plan = await api('/api/plan', { name: info.name, from: info.current, to: select.value });
      state.lastPlan = plan;
      state.versionCache.clear();
      renderPlan(planBox, plan);
      await Promise.all([loadPackages(), renderScenario()]);
      await renderTree();
      planBox.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
    } catch (e) {
      toast(e.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Try version';
    }
  });

  const parents = info.parents.length
    ? h('div', { class: 'ranges' },
        h('span', { class: 'muted' }, 'Requested as: '),
        ...[...new Map(info.parents.map((p) => [`${p.name}|${p.range}`, p])).values()].map((p) =>
          h('code', { title: `${p.name}@${p.version}` }, `${p.id === '' ? 'package.json' : p.name} → ${p.range}`)))
    : null;

  pick.replaceChildren(...clean(
    h('div', { class: 'pick-row' }, select, btn),
    h('label', { class: 'small muted' }, showPre, ' show prereleases'),
    parents,
    advisoriesEl(info)
  ));
}

/** Preselect the lowest newer version without advisories (fallback: latest). */
function suggest(info) {
  const asc = [...info.versions].reverse();
  const cur = asc.findIndex((v) => v.current);
  const newer = asc.slice(cur + 1).filter((v) => !v.prerelease && !v.deprecated);
  if (info.advisories.length) {
    const clean = newer.find((v) => !v.vulns.length);
    if (clean) return clean.version;
  }
  return info.latest && info.latest !== info.current ? info.latest : (newer[0]?.version ?? info.current);
}

function advisoriesEl(info) {
  const notes = [
    info.advisoryError && h('div', { class: 'muted small' }, `npm advisory data unavailable: ${info.advisoryError}`),
    info.cveError && h('div', { class: 'muted small' }, `NVD lookup failed (${info.cveError}); CVEs not yet in npm audit data may be missing.`),
  ];
  const relevant = info.advisories;
  if (!relevant.length) return h('div', {}, ...clean(...notes, !info.advisoryError && h('div', { class: 'muted small' }, 'No advisories found (npm audit data and NVD).')));
  return h('details', { class: 'advisories', open: info.versions.find((v) => v.current)?.vulns.length > 0 },
    h('summary', {}, `${relevant.length} advisor${relevant.length > 1 ? 'ies' : 'y'} for this package`),
    h('ul', {}, relevant.map((a) =>
      h('li', {},
        badge('sev sev-' + a.severity, a.severity), ' ',
        h('a', { href: a.url, target: '_blank', rel: 'noreferrer' }, a.title), ' ',
        h('code', {}, a.vulnerable_versions),
        a.cve && !a.reviewed ? badge('type', 'unreviewed', `${a.cve}: not yet reviewed by GitHub, so npm audit does not report it. Range read from the CVE description (${a.source}).`) : null,
        info.versions.find((v) => v.current)?.vulns.includes(a.id) ? badge('vuln', 'affects installed') : null))),
    ...clean(...notes));
}

function renderPlan(box, plan) {
  const statusText = {
    ok: (l) => [`accepts it (`, h('code', {}, l.range), `)`],
    uncomparable: (l) => [`uses non-semver spec `, h('code', {}, l.range), ` — check manually`],
    'edit-root': (l) => [`change `, h('code', {}, `"${l.key}": "${l.range}"`), ` → `, h('code', {}, `"${l.newRange}"`)],
    bump: (l) => [`bump to `, h('strong', {}, l.step.to), l.dropped ? ' (no longer depends on it)' : [' (wants ', h('code', {}, l.newRange), ')'], l.deprecated ? badge('invalid', 'deprecated', l.deprecated) : null],
    blocked: (l) => l.unavailable
      ? [`can't look for a newer version: `, h('span', { class: 'muted' }, l.unavailable), ' (private package?)']
      : [`no published version accepts it — latest ${l.latest ?? '?'} still wants `, h('code', {}, l.latestRange ?? 'n/a')],
  };
  const stepEl = (s) =>
    h('ul', { class: 'steps' }, s.parents.map((l) =>
      h('li', { class: 'link link-' + l.status },
        h('span', { class: 'who' }, l.isRoot ? 'package.json' : `${l.name}@${l.version}`),
        ' ', ...statusText[l.status](l),
        l.step ? stepEl(l.step) : null,
        l.status === 'blocked' && l.via?.length ? viaEl(l) : null)));
  const viaEl = (l) =>
    h('div', { class: 'via' },
      h('div', { class: 'small' }, `Why ${l.name} is in your tree (${l.via.length} direct dependenc${l.via.length === 1 ? 'y' : 'ies'}):`),
      h('ul', {}, l.via.map((v) =>
        h('li', {},
          h('a', { href: '#', onclick: (e) => { e.preventDefault(); selectPackage(v.name, v.version); } }, h('strong', {}, v.name)),
          v.dev ? badge('dev', 'dev') : null, ' ',
          h('span', { class: 'muted small' }, v.chain.length > 1 ? '→ ' + v.chain.slice(1).join(' → ') : 'listed in your package.json')))));

  const o = plan.overrides;
  const tabs = ['npm', 'yarn', 'pnpm', 'bun'];
  const pre = h('pre', {});
  const tabBar = h('div', { class: 'tabs' });
  const showTab = (t) => {
    const text = JSON.stringify(o[t], null, 2);
    pre.replaceChildren(text, copyButton(text));
    tabBar.querySelectorAll('button').forEach((b) => b.classList.toggle('on', b.dataset.t === t));
  };
  tabs.forEach((t) => tabBar.append(h('button', { dataset: { t }, onclick: () => showTab(t) }, t)));
  showTab(o.preferred in o ? o.preferred : 'npm');
  const overrideBody = [
    h('p', { class: 'small' }, 'Add to package.json, then reinstall. Overrides force the version even where a dependent asks for something else, so run your tests.'),
    tabBar,
    pre,
  ];

  box.replaceChildren(...clean(
    h('div', { class: 'banner ' + (plan.resolvable ? 'good' : 'bad') },
      plan.resolvable
        ? `✔ ${plan.name}@${plan.to} is reachable by bumping ${plan.bumps.length - 1 || 'no other'} package${plan.bumps.length === 2 ? '' : 's'}`
        : `✖ Some dependents never accept ${plan.name}@${plan.to}: an override is needed`),
    h('h4', {}, 'What has to change'),
    ...plan.roots.map((r) => h('div', { class: 'root-step' }, h('div', {}, h('strong', {}, `${r.name} ${r.from} → ${r.to}`), h('span', { class: 'muted small' }, '  ', r.id)), stepEl(r))),
    plan.warnings.length ? h('div', { class: 'warn' }, plan.warnings.map((w) => h('div', {}, '⚠ ' + w))) : null,
    h('h4', {}, 'Commands'),
    h('ol', { class: 'cmds' }, plan.commands.map((c) => h('li', {}, h('div', { class: 'cmd' }, h('code', {}, c.cmd), copyButton(c.cmd)), h('div', { class: 'muted small' }, c.why)))),
    plan.resolvable
      ? h('details', {}, h('summary', {}, 'Alternative: force it with an override'), ...overrideBody)
      : h('div', {}, h('h4', {}, 'Override'), ...overrideBody)
  ));
}

// ---------- scenario ----------

// ---------- Wiz scan from a GitHub Actions job ----------

async function loadFromGha() {
  const input = $('#gha-url');
  const st = $('#gha-status');
  const btn = $('#gha-go');
  const url = input.value.trim();
  if (!url) {
    st.className = 'small error';
    st.textContent = 'Paste the job link first.';
    input.focus();
    return;
  }
  btn.disabled = true;
  st.className = 'small muted';
  st.textContent = 'Reading the job, its Wiz report and the lockfile at that commit, then trying each fix. This can take a minute…';
  try {
    const r = await api('/api/gha', { url });
    state.info = r.info;
    resetClientState();
    state.view = 'board';
    closeScan();
    await refreshAll();
    const fixed = r.wiz.results.filter((x) => FIXED.has(x.status)).length;
    const npm = r.wiz.results.filter((x) => x.status !== 'not-in-lockfile').length;
    toast(`Wiz · ${r.wiz.app}: ${npm} package${npm === 1 ? '' : 's'} in the lockfile, ${fixed} fixed`);
    input.value = '';
    st.className = 'small muted';
    st.textContent = '';
  } catch (e) {
    st.className = 'small error';
    st.textContent = e.message;
  } finally {
    btn.disabled = false;
  }
}

const FIXED = new Set(['in-range', 'bump', 'edit-root', 'fixed-by-earlier']);
const WIZ_GROUPS = [
  ['override', 'Needs an override', 'override'],
  ['error', "Couldn't try", 'invalid'],
  ['no-fix', 'No fix version in the report', 'invalid'],
  ['edit-root', 'Fixed: edit package.json', 'changed'],
  ['bump', 'Fixed: bump parents', 'changed'],
  ['in-range', 'Fixed: lockfile update only', 'new'],
  ['fixed-by-earlier', 'Fixed by an earlier change', 'new'],
];

function setView(v) {
  const hasBoard = !$('#view-tabs').hidden;
  state.view = hasBoard ? v : 'tree';
  const board = state.view === 'board';
  $('#board').hidden = !board;
  $('#tree').hidden = board || !!state.info?.empty;
  $('#legend').hidden = board;
  $('#tree-title').hidden = hasBoard;
  for (const b of document.querySelectorAll('#view-tabs button')) b.classList.toggle('active', b.dataset.view === state.view);
}

// Who keeps a package from moving, in a few words.
function holdersText(r) {
  const p = r.plan;
  if (!p) return null;
  const by = new Map();
  for (const b of p.blocked || []) {
    const k = `${b.parent}@${b.parentVersion}`;
    if (!by.has(k)) by.set(k, b);
  }
  const parts = [...by.values()].map((b) => {
    const latest = b.latest == null ? ' (not on the registry: private?)' : b.latest === b.parentVersion ? ' (latest)' : `, latest ${b.latest} wants ${b.latestRange}`;
    return `${b.parent} ${b.parentVersion}${latest} wants ${b.child} ${b.range}`;
  });
  const shown = parts.slice(0, 2).join(' · ') + (parts.length > 2 ? ` · +${parts.length - 2} more` : '');
  const tops = [...new Set((p.blocked || []).flatMap((b) => (b.via || []).map((v) => v.name)))];
  return shown + (tops.length ? ` · from ${tops.slice(0, 3).join(', ')}${tops.length > 3 ? '…' : ''}` : '');
}

function reasonText(r) {
  const p = r.plan;
  const others = p ? [...new Map(p.bumps.filter((b) => b.name !== r.name).map((b) => [b.name + b.from, b])).values()] : [];
  switch (r.status) {
    case 'override':
      return 'Held back: ' + holdersText(r);
    case 'bump':
      return 'via ' + others.map((b) => `${b.name} ${b.from} → ${b.to}`).join(', ');
    case 'edit-root':
      return 'package.json: ' + p.rootEdits.map((e) => `${e.name} ${e.range} → ${e.newRange}`).join(', ');
    case 'in-range':
      return 'Already allowed by every dependent; refresh the lockfile';
    case 'fixed-by-earlier':
      return 'Already moved by an earlier fix on this board';
    case 'no-fix':
      return 'The report has no fix version for this package';
    case 'error':
      return r.error || "Couldn't try this version";
    default:
      return null;
  }
}

const LANES = [
  ['override', 'Needs override', 'override', 'The fix version is outside what a dependent allows, even at its latest version. Add the override below.'],
  ['bump', 'Bump parents', 'changed', 'Newer versions of the dependents allow the fix.'],
  ['edit-root', 'Edit package.json', 'changed', 'Raise a direct dependency range.'],
  ['in-range', 'In range', 'new', 'Dependents already allow the fix: refresh the lockfile.'],
  ['fixed-by-earlier', 'Fixed by another row', 'new', ''],
  ['no-fix', 'No fix yet', 'invalid', ''],
  ['error', "Couldn't try", 'invalid', ''],
];

async function renderWiz() {
  const box = $('#wiz-box');
  const board = $('#board');
  let w = null;
  try {
    w = state.info?.empty ? null : await api('/api/wiz');
  } catch {
    w = null;
  }
  if (!w) {
    box.hidden = true;
    board.hidden = true;
    $('#view-tabs').hidden = true;
    return setView('tree');
  }
  const scen = await api('/api/scenario').catch(() => null);
  const inLock = w.results.filter((r) => r.status !== 'not-in-lockfile');
  const outside = w.results.filter((r) => r.status === 'not-in-lockfile');
  const fixedN = inLock.filter((r) => FIXED.has(r.status)).length;

  const open = (r) => {
    if (r.plan) state.lastPlan = r.plan;
    selectPackage(r.name, r.plan ? r.to : r.version);
  };

  const advLinks = (r) => h('div', { class: 'board-ids' }, r.advisories.map((a) =>
    h('a', { href: a.url || `https://github.com/advisories?query=${encodeURIComponent(a.id)}`, target: '_blank', rel: 'noreferrer', onclick: (e) => e.stopPropagation(), title: a.fix ? `fixed in ${a.fix}` : 'no fix in the report' }, a.id)));

  const row = (r) => h('div', { class: 'board-row', onclick: () => open(r), title: 'Open in the tree' },
    h('div', { class: 'board-main' },
      h('div', {},
        h('span', { class: 'board-pkg' }, r.name, ' ', r.to && r.status !== 'no-fix' ? `${r.version} → ${r.to}` : r.version),
        ' ', badge('sev sev-' + r.severity, r.severity),
        r.major ? [' ', badge('invalid', 'major', `Only fixed in a newer major (${r.version} → ${r.to}). Check for breaking changes.`)] : null,
        r.unfixed?.length ? [' ', badge('invalid', `${r.unfixed.length} still open`, `No fix in the report for ${r.unfixed.join(', ')}`)] : null),
      reasonText(r) && h('div', { class: 'board-sub' }, reasonText(r))),
    advLinks(r));

  const lanes = LANES.map(([status, label, cls, help]) => {
    const rs = inLock.filter((r) => r.status === status);
    if (!rs.length) return null;
    return h('div', { class: 'board-lane' },
      h('div', { class: 'board-lane-head' }, badge(cls, rs.length), ' ', h('strong', {}, label), help ? h('span', { class: 'muted small' }, ' · ', help) : null),
      rs.map(row));
  });

  const tiles = h('div', { class: 'board-tiles' },
    LANES.filter(([st]) => ['override', 'bump', 'edit-root', 'in-range', 'no-fix', 'error'].includes(st))
      .map(([st, label]) => [label, inLock.filter((r) => r.status === st).length])
      .filter(([, n], i) => n || i < 4)
      .map(([label, n]) => h('div', { class: 'board-tile' + (n ? '' : ' zero') }, h('div', { class: 'muted small' }, label), h('div', { class: 'board-n' }, n))),
    h('div', { class: 'board-tile zero' }, h('div', { class: 'muted small' }, 'Not in lockfile'), h('div', { class: 'board-n' }, outside.length)));

  const byType = new Map();
  for (const r of outside) byType.set(r.type || 'other', (byType.get(r.type || 'other') || 0) + 1);

  const pj = scen && Object.keys(scen.packageJson || {}).length ? JSON.stringify(scen.packageJson, null, 2) : null;
  const cmds = scen?.commands || [];
  const cmdText = cmds.map((c) => c.cmd).join('\n');

  const meta = h('div', { class: 'muted small' },
    w.url ? h('a', { href: w.url, target: '_blank', rel: 'noreferrer' }, w.jobName || 'job') : (w.jobName || 'job'),
    w.sha && ' · ', w.sha && h('code', {}, w.sha.slice(0, 7)), w.branch ? ` · ${w.branch}` : '',
    ` · ${w.findings} findings, ${inLock.length} package${inLock.length === 1 ? '' : 's'} in this lockfile`);

  board.replaceChildren(...clean(
    h('div', { class: 'board-head' }, h('h2', {}, 'Fix board · ', w.app), meta),
    w.stale && h('div', { class: 'warn' }, 'You reset the tried changes, so this board is out of date. ', h('button', { class: 'link-btn', onclick: rerunWiz }, 'Run the fixes again')),
    tiles,
    !inLock.length && h('p', { class: 'muted' }, 'None of the findings are packages in this lockfile.'),
    ...lanes,
    (pj || cmds.length) && !w.stale && h('div', { class: 'board-out' },
      pj && h('div', {},
        h('div', { class: 'board-lane-head' }, h('strong', {}, 'package.json'), h('span', { class: 'muted small' }, ' · merge into yours')),
        packageJsonBlock(scen)),
      cmds.length && h('div', {},
        h('div', { class: 'board-lane-head' }, h('strong', {}, 'Then run'), ' ', copyButton(cmdText)),
        h('ul', { class: 'cmds' }, cmds.map((c) => h('li', { title: c.why }, h('code', {}, c.cmd)))))),
    outside.length && h('details', { class: 'board-outside' },
      h('summary', { class: 'muted small' }, `${outside.length} findings not in this lockfile (${[...byType].map(([t, n]) => `${n} ${t}`).join(', ')})`),
      h('ul', { class: 'small' }, outside.map((r) => h('li', {}, h('code', {}, `${r.name} ${r.version}`), ' ', badge('sev sev-' + r.severity, r.severity), ' ', h('span', { class: 'muted' }, r.advisories.map((a) => a.id).join(', '))))))
  ));

  // Sidebar: the run's Wiz apps (switch without reloading the lockfile), or a summary.
  box.hidden = false;
  const run = w.run;
  if (run && run.jobs.length) {
    const failed = (j) => j.status === 'failure' || j.status === 'timed_out';
    const passed = (j) => j.status === 'success';
    const svg = (d) => {
      const el = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      el.setAttribute('viewBox', '0 0 24 24');
      el.setAttribute('aria-hidden', 'true');
      el.innerHTML = d;
      return el;
    };
    const icon = (j) => {
      const kind = failed(j) ? 'bad' : passed(j) ? 'ok' : 'other';
      const path = {
        bad: '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M9 9l6 6M15 9l-6 6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
        ok: '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2"/><path d="M8.5 12.5l2.5 2.5 4.5-5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
        other: '<circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="3 3"/>',
      }[kind];
      const el = svg(path);
      el.setAttribute('class', 'wiz-ico ' + kind);
      return el;
    };
    const statusText = (j) => (failed(j) ? 'Wiz scan failed' : passed(j) ? 'Wiz scan passed' : `Wiz job ${j.status || 'unknown'}`);
    const branchIcon = svg('<circle cx="6" cy="5" r="2" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="6" cy="19" r="2" fill="none" stroke="currentColor" stroke-width="1.8"/><circle cx="18" cy="7" r="2" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M6 7v10M18 9c0 5-6 4-12 8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>');
    branchIcon.setAttribute('class', 'wiz-branch-ico');

    box.replaceChildren(
      h('div', { class: 'wiz-head' },
        h('h3', {}, 'Wiz scans ', h('span', { class: 'count' }, run.jobs.length)),
        h('a', { class: 'wiz-run', href: run.url, target: '_blank', rel: 'noreferrer', title: `${run.owner}/${run.repo} · open the run on GitHub` }, `Run ${run.runId} ↗`)),
      h('div', { class: 'wiz-meta-row' },
        run.branch ? [branchIcon, h('span', { class: 'chip wiz-branch', title: run.branch }, run.branch)] : null,
        h('code', { title: run.sha }, run.sha.slice(0, 7))),
      h('ul', { class: 'wiz-apps' }, run.jobs.map((j) => {
        const active = j.jobId === w.jobId;
        const st = j.stats;
        return h('li', {
          class: 'wiz-app' + (active ? ' active' : '') + (failed(j) ? ' failed' : ''),
          title: `${j.jobName}\n${statusText(j)}${active ? '' : ' · click to load its report'}`,
          onclick: active ? () => setView('board') : () => switchWizApp(j),
        },
          icon(j),
          h('div', { class: 'wiz-app-main' },
            h('div', { class: 'wiz-app-name' }, j.app),
            active && st ? h('div', { class: 'wiz-app-sub' }, `${st.inLock} in lockfile · ${st.fixed} fixed`) : null),
          !active && st ? h('span', { class: 'wiz-app-count', title: `${st.inLock} findings in this lockfile, ${st.fixed} fixed` }, `${st.inLock} found`) : null,
          active ? h('span', { class: 'wiz-app-chev', 'aria-hidden': 'true' }, '›') : null);
      })));
  } else {
    box.replaceChildren(
      h('h3', {}, 'Wiz · ', w.app),
      h('div', { class: 'small muted' }, `${inLock.length} in lockfile · ${fixedN} fixed · ${inLock.length - fixedN} need attention`),
      h('button', { class: 'link-btn small', onclick: () => setView('board') }, 'Open fix board'));
  }

  $('#view-tabs').hidden = false;
  setView(state.view);
}

async function switchWizApp(job) {
  const busy = $('#busy');
  busy.querySelector('div').textContent = `Loading the Wiz report for ${job.app} and trying each fix…`;
  busy.hidden = false;
  try {
    await api('/api/wiz/app', { jobId: job.jobId });
    state.lastPlan = null;
    state.versionCache.clear();
    state.view = 'board';
    await Promise.all([loadPackages(), renderTree(), renderScenario(), renderWiz()]);
    if (state.selected) selectPackage(state.selected);
  } catch (e) {
    toast(e.message, true);
  } finally {
    busy.hidden = true;
    busy.querySelector('div').textContent = 'Building tree…';
  }
}

async function rerunWiz() {
  const busy = $('#busy');
  busy.hidden = false;
  try {
    await api('/api/wiz/run', {});
    state.lastPlan = null;
    state.versionCache.clear();
    await Promise.all([loadPackages(), renderTree(), renderScenario(), renderWiz()]);
    if (state.selected) selectPackage(state.selected);
  } catch (e) {
    toast(e.message, true);
  } finally {
    busy.hidden = true;
  }
}

// The package.json fields to merge, with the direct-dependency changes spelled out.
function packageJsonBlock(scen) {
  const json = JSON.stringify(scen.packageJson, null, 2);
  return h('div', { class: 'pj-block' },
    scen.rootEdits?.length ? h('ul', { class: 'pj-edits small' }, scen.rootEdits.map((e) =>
      h('li', {}, h('span', { class: 'muted' }, e.field, ' · '), h('code', {}, e.name), ' ', h('s', { class: 'muted' }, e.from), ' → ', h('code', {}, e.to)))) : null,
    h('pre', {}, copyButton(json), json));
}

async function renderScenario() {
  const s = await api('/api/scenario');
  const box = $('#scenario');
  $('#btn-reset').disabled = !s.changes.length;
  if (!s.changes.length) return (box.hidden = true);
  box.hidden = false;
  box.replaceChildren(
    h('h3', {}, 'Tried changes ', h('span', { class: 'count' }, s.changes.length)),
    h('ul', { class: 'changes' }, s.changes.map((c) =>
      h('li', { onclick: () => selectPackage(c.name, c.to) }, h('span', { class: 'pkg-name' }, c.name), ' ', h('s', {}, c.from), ' → ', c.to, c.forced ? badge('override', 'override') : null))),
    Object.keys(s.packageJson).length
      ? h('details', {}, h('summary', {}, 'package.json changes'), packageJsonBlock(s))
      : h('div', { class: 'muted small' }, 'No package.json edits needed — lockfile updates only.'),
    s.commands?.length
      ? h('details', {}, h('summary', {}, 'Commands'), h('pre', {}, s.commands.map((c) => `${c.cmd}\n    # ${c.why}`).join('\n'), copyButton(s.commands.map((c) => c.cmd).join('\n'))))
      : null
  );
}

// ---------- loading a lockfile (drop / clipboard / paste / file) ----------

const MAX_BYTES = 64 * 1024 * 1024;

/** Work out what a piece of text is: a lockfile, a package.json, or neither. */
function classify(text) {
  const t = (text || '').trim();
  if (!t) return { kind: 'empty' };
  if (/^# (THIS IS AN AUTOGENERATED FILE|yarn lockfile)/m.test(t) || /^__metadata:/m.test(t)) return { kind: 'unsupported', message: 'That is a yarn.lock. Only package-lock.json can be loaded this way.' };
  if (/^lockfileVersion: /m.test(t)) return { kind: 'unsupported', message: 'That is a pnpm-lock.yaml. Only package-lock.json can be loaded this way.' };
  let json;
  try {
    json = JSON.parse(t);
  } catch (e) {
    return { kind: 'invalid', message: `Not valid JSON: ${e.message}` };
  }
  if (!json || typeof json !== 'object' || Array.isArray(json)) return { kind: 'invalid', message: 'Expected a JSON object.' };
  if ('lockfileVersion' in json) {
    if (!json.packages) return { kind: 'invalid', message: `lockfileVersion ${json.lockfileVersion} is too old; npm 7+ lockfiles (version 2 or 3) are needed. Regenerate with npm install --package-lock-only.` };
    const count = Object.keys(json.packages).filter((k) => k).length;
    return { kind: 'lock', text: t, name: json.name, version: json.version, count, summary: `✔ package-lock.json v${json.lockfileVersion} · ${json.name || 'unnamed'}${json.version ? '@' + json.version : ''} · ${count} packages` };
  }
  if (json.name || json.dependencies || json.devDependencies) return { kind: 'pkg', text: t, summary: `✔ package.json · ${json.name || 'unnamed'}` };
  return { kind: 'invalid', message: 'This JSON is neither a package-lock.json nor a package.json.' };
}

/** items: [{ name, text }] from any source. Picks the lockfile (+ optional package.json) and loads it. */
async function loadFromTexts(items, source) {
  let lock = null;
  let pkg = null;
  const problems = [];
  for (const it of items) {
    const c = classify(it.text);
    if (c.kind === 'lock' && !lock) lock = { ...c, file: it.name };
    else if (c.kind === 'pkg' && !pkg) pkg = c;
    else if (c.kind !== 'empty') problems.push((it.name ? it.name + ': ' : '') + (c.message || 'not used'));
  }
  if (!lock) {
    toast(pkg ? 'That is a package.json. Add the package-lock.json too.' : problems[0] || 'Nothing to load', true);
    return false;
  }
  const label = `${lock.file || 'package-lock.json'} (${source})`;
  return loadLock(lock.text, pkg?.text ?? null, label);
}

async function loadLock(lockText, pkgText, label) {
  const busy = $('#busy');
  busy.hidden = false;
  try {
    state.info = await api('/api/load', { lock: lockText, pkg: pkgText, label });
    resetClientState();
    await refreshAll();
    toast(`Loaded ${state.info.packageCount} packages`);
    return true;
  } catch (e) {
    toast(e.message, true);
    return false;
  } finally {
    busy.hidden = true;
  }
}

async function readFiles(fileList) {
  const files = [...fileList];
  if (files.some((f) => f.size > MAX_BYTES)) {
    toast('File too large (64 MB max)', true);
    return [];
  }
  return Promise.all(files.map(async (f) => ({ name: f.name, text: await f.text() })));
}

async function fromClipboard() {
  let text;
  try {
    text = await navigator.clipboard.readText();
  } catch {
    openPasteDialog('Clipboard access was blocked by the browser. Paste here with ⌘V / Ctrl+V instead.');
    return;
  }
  if (!text.trim()) return toast('The clipboard is empty', true);
  const c = classify(text);
  if (c.kind !== 'lock') {
    openPasteDialog(c.kind === 'pkg' ? 'The clipboard holds a package.json. Paste the package-lock.json above (and the package.json below if you like).' : `Clipboard: ${c.message}`);
    if (c.kind === 'pkg') $('#paste-pkg').value = text;
    $('#paste-pkg').closest('details').open = c.kind === 'pkg';
    validatePaste();
    return;
  }
  if (await loadFromTexts([{ name: 'package-lock.json', text }], 'clipboard')) closeScan();
}

/** Close the Scan dialog without triggering its "Build tree" action. */
function closeScan() {
  const d = $('#paste-dialog');
  if (d.open) d.close('');
}

// Live validation for the paste boxes.
function bindValidation(textarea, statusEl, onChange) {
  let timer;
  textarea.addEventListener('input', () => {
    clearTimeout(timer);
    timer = setTimeout(onChange, 200);
  });
  return () => onChange();
}

function showStatus(el, c, want) {
  el.className = 'small ' + (c.kind === want ? 'ok' : c.kind === 'empty' ? 'muted' : 'error');
  el.textContent =
    c.kind === want ? c.summary
    : c.kind === 'empty' ? ''
    : c.kind === 'pkg' && want === 'lock' ? 'This is a package.json. The package-lock.json goes here.'
    : c.kind === 'lock' && want === 'pkg' ? 'This is a lockfile. It goes in the box above.'
    : c.message;
}

function validatePaste() {
  const lc = classify($('#paste-lock').value);
  const pc = classify($('#paste-pkg').value);
  showStatus($('#paste-lock-status'), lc, 'lock');
  showStatus($('#paste-pkg-status'), pc, 'pkg');
  $('#paste-go').disabled = !(lc.kind === 'lock' && (pc.kind === 'empty' || pc.kind === 'pkg'));
}

function validateInline() {
  const c = classify($('#paste-inline').value);
  const st = $('#paste-inline-status');
  if (c.kind === 'empty') {
    st.className = 'muted small';
    st.textContent = 'Tip: ⌘V / Ctrl+V anywhere on the page works too.';
  } else showStatus(st, c, 'lock');
  $('#paste-inline-go').disabled = c.kind !== 'lock';
}

function openPasteDialog(message) {
  const d = $('#paste-dialog');
  d.querySelector('p.muted').textContent = message || (state.info?.empty ? 'Load a Wiz scan job from GitHub Actions, or a package-lock.json.' : 'This replaces the current tree. Your tried changes are dropped.');
  d.returnValue = '';
  if (!d.open) d.showModal();
  validatePaste();
  $('#paste-lock').focus();
}

function setupLoading() {
  const input = $('#file-input');
  const openPicker = () => {
    input.value = '';
    input.click();
  };
  input.addEventListener('change', async () => {
    const items = await readFiles(input.files);
    if (items.length && (await loadFromTexts(items, 'file'))) closeScan();
  });
  $('#btn-scan').addEventListener('click', () => openPasteDialog());
  $('#gha-go').addEventListener('click', loadFromGha);
  for (const b of document.querySelectorAll('#view-tabs button')) b.addEventListener('click', () => setView(b.dataset.view));
  $('#gha-url').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      loadFromGha();
    }
  });
  $('#scan-drop [data-act="open"]').addEventListener('click', openPicker);
  $('#scan-drop [data-act="clip"]').addEventListener('click', fromClipboard);
  $('#empty-state [data-act="open"]').addEventListener('click', openPicker);
  $('#empty-state [data-act="clip"]').addEventListener('click', fromClipboard);

  // Inline paste box (empty state)
  bindValidation($('#paste-inline'), $('#paste-inline-status'), validateInline);
  $('#paste-inline-go').addEventListener('click', async () => {
    if (await loadFromTexts([{ name: 'package-lock.json', text: $('#paste-inline').value }], 'pasted')) $('#paste-inline').value = '';
  });

  // Paste dialog
  bindValidation($('#paste-lock'), $('#paste-lock-status'), validatePaste);
  bindValidation($('#paste-pkg'), $('#paste-pkg-status'), validatePaste);
  $('#paste-dialog').addEventListener('close', async () => {
    const d = $('#paste-dialog');
    if (d.returnValue !== 'go') return;
    const items = [{ name: 'package-lock.json', text: $('#paste-lock').value }, { name: 'package.json', text: $('#paste-pkg').value }];
    if (await loadFromTexts(items, 'pasted')) {
      $('#paste-lock').value = '';
      $('#paste-pkg').value = '';
    }
  });

  // ⌘V / Ctrl+V anywhere outside a text field loads a lockfile straight away.
  document.addEventListener('paste', (e) => {
    const t = e.target;
    if (t.closest?.('input, textarea, select, [contenteditable], dialog')) return;
    const text = e.clipboardData?.getData('text') || '';
    const c = classify(text);
    if (c.kind === 'lock') {
      e.preventDefault();
      loadFromTexts([{ name: 'package-lock.json', text }], 'pasted');
    } else if (c.kind === 'pkg' || c.kind === 'unsupported' || (c.kind === 'invalid' && /^\s*[{[]/.test(text))) {
      e.preventDefault();
      toast(c.kind === 'pkg' ? 'That is a package.json. Paste the package-lock.json.' : c.message, true);
    }
  });

  // Drop zone: the whole tree panel.
  const pane = $('#tree-pane');
  const overlay = $('#drop-overlay');
  let depth = 0;
  const accepts = (e) => [...(e.dataTransfer?.types || [])].some((t) => t === 'Files' || t === 'text/plain');
  pane.addEventListener('dragenter', (e) => {
    if (!accepts(e)) return;
    e.preventDefault();
    depth++;
    overlay.hidden = false;
  });
  pane.addEventListener('dragover', (e) => {
    if (!accepts(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
  });
  pane.addEventListener('dragleave', () => {
    if (--depth <= 0) {
      depth = 0;
      overlay.hidden = true;
    }
  });
  pane.addEventListener('drop', async (e) => {
    e.preventDefault();
    depth = 0;
    overlay.hidden = true;
    const dt = e.dataTransfer;
    if (dt.files?.length) {
      const items = await readFiles(dt.files);
      if (items.length) await loadFromTexts(items, 'dropped');
    } else {
      const text = dt.getData('text/plain');
      if (text) await loadFromTexts([{ name: 'package-lock.json', text }], 'dropped');
    }
  });
  // Drop zone inside the Scan dialog.
  const scanDrop = $('#scan-drop');
  scanDrop.addEventListener('dragover', (e) => {
    if (!accepts(e)) return;
    e.preventDefault();
    e.dataTransfer.dropEffect = 'copy';
    scanDrop.classList.add('over');
  });
  scanDrop.addEventListener('dragleave', (e) => {
    if (!scanDrop.contains(e.relatedTarget)) scanDrop.classList.remove('over');
  });
  scanDrop.addEventListener('drop', async (e) => {
    e.preventDefault();
    scanDrop.classList.remove('over');
    const dt = e.dataTransfer;
    const items = dt.files?.length ? await readFiles(dt.files) : [{ name: 'package-lock.json', text: dt.getData('text/plain') }];
    if (items.length && items.some((i) => i.text) && (await loadFromTexts(items, 'dropped'))) closeScan();
  });
  // Don't let a file dropped beside the panel navigate the page away.
  window.addEventListener('dragover', (e) => e.preventDefault());
  window.addEventListener('drop', (e) => {
    if (!pane.contains(e.target) && !scanDrop.contains(e.target)) {
      e.preventDefault();
      if (e.dataTransfer?.files?.length) toast('Drop it on the dependency tree panel', true);
    }
  });
}

// ---------- boot ----------

function resetClientState() {
  state.selected = null;
  state.expanded = new Set(['r:']);
  state.versionCache.clear();
  state.lastPlan = null;
  state.vulnerable = null;
  state.packages = [];
  $('#search').value = '';
  $('#detail').innerHTML = state.detailEmpty;
}

function applyInfo() {
  const info = state.info;
  const empty = !!info.empty;
  document.title = empty ? 'cvefix-plan' : `cvefix-plan · ${info.name}`;
  $('#proj-name').textContent = empty ? 'cvefix-plan' : info.name + (info.version ? '@' + info.version : '');
  $('#proj-meta').replaceChildren(...(empty ? [h('span', { class: 'muted small' }, 'No project loaded')] : projectChips(info)));
  $('#empty-state').hidden = !empty;
  $('#tree').hidden = empty || state.view === 'board';
  $('#btn-audit').disabled = empty;
  $('#search').disabled = empty;
  document.body.classList.toggle('is-empty', empty);
}

async function refreshAll() {
  applyInfo();
  if (state.info.empty) {
    $('#results').replaceChildren(h('li', { class: 'muted more' }, 'Load a package-lock.json to start.'));
    $('#pkg-count').textContent = '';
    $('#vuln-box').hidden = true;
    $('#wiz-box').hidden = true;
    $('#scenario').hidden = true;
    $('#btn-reset').disabled = true;
    return;
  }
  await Promise.all([loadPackages(), renderTree(), renderScenario(), renderWiz()]);
}

async function boot() {
  state.detailEmpty = $('#detail').innerHTML;
  setupLoading();
  state.info = await api('/api/info');
  await refreshAll();

  $('#search').addEventListener('input', renderResults);
  $('#search').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      const first = $('#results .pkg');
      if (first) first.click();
    }
  });
  document.addEventListener('keydown', (e) => {
    if (e.target.closest('input, textarea, select, dialog') || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '/') {
      e.preventDefault();
      if (!panelShown('side')) setPanel('side', true);
      $('#search').focus();
    }
    if (e.key === '[') setPanel('side', !panelShown('side'));
    if (e.key === ']') setPanel('detail', !panelShown('detail'));
  });

  // Theme: auto (follow the OS) -> light -> dark.
  const THEMES = { auto: ['light', 'follows the system'], light: ['dark', 'light'], dark: ['auto', 'dark'] };
  const applyTheme = (mode) => {
    if (mode === 'auto') delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = mode;
    const b = $('#tog-theme');
    b.dataset.mode = mode;
    b.title = `Theme: ${THEMES[mode][1]}. Click for ${THEMES[mode][0] === 'auto' ? 'the system setting' : THEMES[mode][0]}.`;
    try {
      localStorage.setItem('cvefix-plan:theme', mode);
    } catch {}
  };
  applyTheme(document.documentElement.dataset.theme || 'auto');
  $('#tog-theme').addEventListener('click', () => applyTheme(THEMES[$('#tog-theme').dataset.mode][0]));

  $('#tog-side').addEventListener('click', () => setPanel('side', !panelShown('side')));
  $('#tog-detail').addEventListener('click', () => setPanel('detail', !panelShown('detail')));
  try {
    if (localStorage.getItem('cvefix-plan:hide-side') === '1') setPanel('side', false);
    if (localStorage.getItem('cvefix-plan:hide-detail') === '1') setPanel('detail', false);
  } catch {}

  $('#btn-reset').addEventListener('click', async () => {
    await api('/api/reset', {});
    state.lastPlan = null;
    state.versionCache.clear();
    await Promise.all([loadPackages(), renderTree(), renderScenario(), renderWiz()]);
    if (state.selected) selectPackage(state.selected);
    toast('Back to the installed tree');
  });

  $('#btn-audit').addEventListener('click', async (e) => {
    const b = e.currentTarget;
    b.disabled = true;
    b.textContent = 'Checking…';
    try {
      const r = await api('/api/audit', {});
      state.vulnerable = r.vulnerable;
      await loadPackages();
      await renderTree();
      toast(`${r.vulnerable.length} vulnerable package version${r.vulnerable.length === 1 ? '' : 's'}`);
    } catch (err) {
      toast(err.message, true);
    } finally {
      b.disabled = false;
      b.textContent = 'Check advisories';
    }
  });
}

boot().catch((e) => {
  document.body.prepend(h('div', { class: 'fatal' }, 'Failed to load: ' + e.message));
});
