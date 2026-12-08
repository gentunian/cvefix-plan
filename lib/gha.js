'use strict';
// Read a Wiz scan job from GitHub Actions: the job's commit (for the lockfile)
// and its `wiz-scan-report-<app>` artifact (for the findings).
//
// Accepted URLs:
//   https://github.com/<owner>/<repo>/actions/runs/<run>/job/<job>
//   https://github.com/<owner>/<repo>/actions/runs/<run>[/attempts/<n>]   (picks the "Wiz scan for <app>" job)
//
// Auth: GITHUB_TOKEN / GH_TOKEN, otherwise `gh auth token`.

const { execFileSync } = require('child_process');
const zlib = require('zlib');

const API = 'https://api.github.com';
// "Wiz scan for <app>", also when it runs inside a reusable workflow, where
// GitHub names it "<caller job> / Wiz Scan for <app>".
const JOB_NAME = /(?:^|\/)\s*Wiz scan for\s+(.+?)\s*$/i;

function parseJobUrl(input) {
  let u;
  try {
    u = new URL(String(input).trim());
  } catch {
    throw new Error('That is not a URL. Paste a GitHub Actions job link (…/actions/runs/<run>/job/<job>).');
  }
  if (!/^(www\.)?github\.com$/i.test(u.hostname)) throw new Error('Only github.com Actions URLs are supported.');
  const m = /^\/([^/]+)\/([^/]+)\/actions\/runs\/(\d+)(?:\/attempts\/\d+)?(?:\/job\/(\d+))?\/?$/.exec(u.pathname);
  if (!m) throw new Error('Expected a GitHub Actions run or job URL: https://github.com/<owner>/<repo>/actions/runs/<run>/job/<job>');
  return { owner: m[1], repo: m[2], runId: m[3], jobId: m[4] || null };
}

// Only a found token is cached: after `gh auth login` the next request picks it
// up without restarting cvefix-plan. A token GitHub rejects is dropped (see api()).
let cachedToken = null;
let lastProblem = null; // why no token was found, for the error message
function token() {
  if (cachedToken) return cachedToken;
  const env = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (env) return (cachedToken = env);
  try {
    cachedToken = execFileSync('gh', ['auth', 'token'], { encoding: 'utf8', timeout: 8000, stdio: ['ignore', 'pipe', 'ignore'], shell: process.platform === 'win32' }).trim() || null;
    lastProblem = cachedToken ? null : 'not-logged-in';
  } catch (e) {
    cachedToken = null;
    lastProblem = e.code === 'ENOENT' ? 'no-gh' : 'not-logged-in';
  }
  return cachedToken;
}
token.reset = () => {
  cachedToken = null;
};

const LOGIN_HELP = 'Then press Load and fix again; no restart needed.';
function notLoggedIn() {
  if (lastProblem === 'no-gh') {
    return new Error(`Not logged in to GitHub: the GitHub CLI (gh) isn't installed on the machine running cvefix-plan. Install it and run \`gh auth login\`, or start cvefix-plan with GITHUB_TOKEN set. ${LOGIN_HELP}`);
  }
  return new Error(`Not logged in to GitHub on the machine running cvefix-plan. Run \`gh auth login\` there (or set GITHUB_TOKEN). ${LOGIN_HELP}`);
}

// Downloading the report artifact always needs a token, so ask for it up front.
function requireToken() {
  if (!token()) throw notLoggedIn();
}

function authHeaders() {
  const t = token();
  return t ? { authorization: `Bearer ${t}` } : {};
}

async function api(path) {
  requireToken();
  const res = await fetch(API + path, {
    headers: { 'user-agent': 'cvefix-plan', accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', ...authHeaders() },
  });
  if (res.ok) return res.json();
  const body = await res.json().catch(() => ({}));
  const msg = body.message || '';
  if (res.status === 401) {
    token.reset();
    throw new Error(`GitHub rejected the token (expired or revoked). Run \`gh auth login\` again on the machine running cvefix-plan. ${LOGIN_HELP}`);
  }
  if (res.status === 403 && /SAML|SSO/i.test(msg)) {
    throw new Error(`This organization uses SSO and the token isn't authorized for it. Run \`gh auth refresh\` (or authorize the token for the org on github.com). ${LOGIN_HELP}`);
  }
  if (res.status === 404) {
    throw new Error(`GitHub says ${path.split('/').slice(2, 4).join('/')} or this job doesn't exist, or the logged-in account can't see it. Check the link and \`gh auth status\`.`);
  }
  throw new Error(`GitHub returned ${res.status} for ${path}${msg ? `: ${msg}` : ''}`);
}

function toJob(j, owner, repo, runId) {
  const m = JOB_NAME.exec(j.name || '');
  return {
    owner,
    repo,
    runId: String(j.run_id || runId),
    jobId: String(j.id),
    jobName: j.name,
    app: m ? m[1] : null,
    sha: j.head_sha,
    branch: j.head_branch,
    status: j.conclusion || j.status,
    url: j.html_url,
  };
}

/** The run's "Wiz scan for <app>" jobs, sorted by app. They all share the run's commit. */
async function wizJobs({ owner, repo, runId }) {
  const jobs = [];
  for (let page = 1; page <= 10; page++) {
    const r = await api(`/repos/${owner}/${repo}/actions/runs/${runId}/jobs?per_page=100&page=${page}`);
    jobs.push(...(r.jobs || []));
    if (jobs.length >= (r.total_count || 0) || !(r.jobs || []).length) break;
  }
  return jobs
    .filter((j) => JOB_NAME.test(j.name || ''))
    .map((j) => toJob(j, owner, repo, runId))
    .sort((a, b) => a.app.localeCompare(b.app));
}

async function resolveJob({ owner, repo, runId, jobId }) {
  if (!jobId) {
    const wiz = await wizJobs({ owner, repo, runId });
    if (!wiz.length) throw new Error('This run has no "Wiz scan for <app>" job. Paste the link of the Wiz job itself.');
    return wiz.find((j) => j.status === 'failure') || wiz[0];
  }
  const job = toJob(await api(`/repos/${owner}/${repo}/actions/jobs/${jobId}`), owner, repo, runId);
  if (!job.app) throw new Error(`Job "${job.jobName}" is not a "Wiz scan for <app>" job.`);
  return job;
}

/** Download the `wiz-scan-report-<app>` artifact of the run and return its files. */
async function downloadReport(job) {
  const name = `wiz-scan-report-${job.app}`;
  const { artifacts = [] } = await api(`/repos/${job.owner}/${job.repo}/actions/runs/${job.runId}/artifacts?name=${encodeURIComponent(name)}&per_page=100`);
  const art = artifacts.find((a) => a.name === name);
  if (!art) throw new Error(`Run ${job.runId} has no artifact named ${name}.`);
  if (art.expired) throw new Error(`The ${name} artifact of run ${job.runId} has expired. Use a newer run.`);

  // The API answers with a redirect to a signed blob URL; don't send the token there.
  const res = await fetch(`${API}/repos/${job.owner}/${job.repo}/actions/artifacts/${art.id}/zip`, {
    headers: { 'user-agent': 'cvefix-plan', accept: 'application/vnd.github+json', ...authHeaders() },
    redirect: 'manual',
  });
  let zipRes = res;
  if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
    zipRes = await fetch(res.headers.get('location'), { headers: { 'user-agent': 'cvefix-plan' } });
  }
  if (!zipRes.ok) throw new Error(`Couldn't download ${name} (HTTP ${zipRes.status}).`);
  return { artifact: name, files: unzip(Buffer.from(await zipRes.arrayBuffer())) };
}

/** Minimal ZIP reader (stored + deflate), enough for GitHub artifact archives. */
function unzip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('The artifact is not a valid zip file.');
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const files = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error('Corrupt zip central directory.');
    const method = buf.readUInt16LE(p + 10);
    const csize = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extraLen = buf.readUInt16LE(p + 30);
    const commentLen = buf.readUInt16LE(p + 32);
    const local = buf.readUInt32LE(p + 42);
    const name = buf.toString('utf8', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;
    if (name.endsWith('/')) continue;
    const lNameLen = buf.readUInt16LE(local + 26);
    const lExtraLen = buf.readUInt16LE(local + 28);
    const start = local + 30 + lNameLen + lExtraLen;
    const raw = buf.subarray(start, start + csize);
    let data;
    if (method === 0) data = raw;
    else if (method === 8) data = zlib.inflateRawSync(raw);
    else throw new Error(`Unsupported zip compression (method ${method}) for ${name}.`);
    files.push({ name, data });
  }
  return files;
}

module.exports = { parseJobUrl, resolveJob, wizJobs, downloadReport, unzip, token };
