import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

const PORT = Number(process.env.PANEL_PORT || 5001);
const PANEL_USER = process.env.PANEL_USER || 'sigma_admin';
const PANEL_PASS = process.env.PANEL_PASS || 'SigmaPanel#2026!Rsch';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SIGMA_DIR = process.env.SIGMA_DIR || '/home/owner-server-cctv/SIGMA';
const TOKEN_FILE = '/app/data/github_token';

function gitEnv() {
  return {
    ...process.env,
    GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: '/app/git-askpass.sh',
  };
}

function hasGithubToken() {
  if (process.env.GITHUB_TOKEN) return true;
  try {
    return fs.readFileSync(TOKEN_FILE, 'utf8').trim().length > 0;
  } catch {
    return false;
  }
}

const ALLOWED_CONTAINERS = new Set([
  'sigma-frontend',
  'sigma-backend',
  'sigma-postgres',
  'sigma-adminer',
  'esp32-mosquitto',
  'sigma-panel',
]);

const REPOS = {
  frontend: { dir: path.join(SIGMA_DIR, 'Frontend-SIGMA'), service: 'sigma-frontend' },
  backend: { dir: path.join(SIGMA_DIR, 'Backend-SIGMA'), service: 'sigma-backend' },
};

const COOKIE_NAME = 'sigma_panel_session';
const BRANCH_RE = /^[a-zA-Z0-9._/-]+$/;
const COMMIT_RE = /^[0-9a-fA-F]{7,40}$/;
const activeTermProcs = new Map();

function killProcessGroup(pid, signal) {
  if (!pid) return;
  try {
    process.kill(-pid, signal);
  } catch {
    try {
      process.kill(pid, signal);
    } catch {}
  }
}

async function killTermJob(jobId) {
  const job = activeTermProcs.get(jobId);
  if (!job || job.killed) return false;
  job.killed = true;

  if (job.target !== 'workspace') {
    const pidFile = `/tmp/.sigma_${jobId}.pid`;
    const killScript = [
      'kill_tree() (',
      '  p="$1"; sig="$2"',
      '  for d in /proc/[0-9]*; do',
      '    [ -r "$d/stat" ] || continue',
      '    read -r line < "$d/stat" 2>/dev/null || continue',
      '    pid="${d#/proc/}"',
      '    rest="${line##*) }"',
      '    set -- $rest',
      '    [ "$2" = "$p" ] && kill_tree "$pid" "$sig"',
      '  done',
      '  kill -"$sig" "$p" 2>/dev/null || true',
      ')',
      `if [ -f "${pidFile}" ]; then`,
      `  RPID=$(cat "${pidFile}" 2>/dev/null)`,
      '  if [ -n "$RPID" ]; then',
      '    kill_tree "$RPID" INT',
      '    sleep 0.25',
      '    kill_tree "$RPID" KILL',
      '  fi',
      `  rm -f "${pidFile}" 2>/dev/null || true`,
      'fi',
    ].join('\n');
    try {
      await execFileAsync('docker', ['exec', job.target, 'sh', '-c', killScript], {
        cwd: SIGMA_DIR,
        timeout: 4000,
      });
    } catch {}
  } else {
    killProcessGroup(job.child.pid, 'SIGINT');
  }

  setTimeout(() => {
    if (activeTermProcs.has(jobId)) {
      killProcessGroup(job.child.pid, 'SIGTERM');
    }
  }, 200);
  setTimeout(() => {
    const current = activeTermProcs.get(jobId);
    if (current) {
      killProcessGroup(current.child.pid, 'SIGKILL');
      activeTermProcs.delete(jobId);
      if (current.res && !current.res.writableEnded) {
        current.res.end('\n^C\n');
      }
    }
  }, 900);

  return true;
}

function sanitizeCwd(rawCwd) {
  const base = path.resolve('/home/owner-server-cctv');
  const resolved = path.resolve(rawCwd || SIGMA_DIR);
  if (resolved === base || resolved.startsWith(base + path.sep)) {
    if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
      return resolved;
    }
  }
  return SIGMA_DIR;
}

let currentJob = {
  running: false,
  id: null,
  target: null,
  branch: null,
  status: 'idle',
  startedAt: null,
  finishedAt: null,
  logs: '',
};

function appendJobLog(chunk) {
  currentJob.logs += chunk;
  if (currentJob.logs.length > 150_000) {
    currentJob.logs = currentJob.logs.slice(-120_000);
  }
}

function signToken(username) {
  const exp = Date.now() + 24 * 60 * 60 * 1000;
  const payload = Buffer.from(JSON.stringify({ u: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.', 2);
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig.length !== expected.length) return null;
  if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (Date.now() > data.exp) return null;
    return data.u;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function getAuthedUser(req) {
  const cookies = parseCookies(req);
  return verifyToken(cookies[COOKIE_NAME]);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (c) => {
      raw += c;
      if (raw.length > 1_000_000) {
        req.destroy();
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function parseEnvFile(content) {
  const map = {};
  for (const line of content.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq > 0) {
      map[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
  }
  return map;
}

async function runCmd(cmd, args, cwd, extraEnv = {}) {
  const { stdout, stderr } = await execFileAsync(cmd, args, {
    cwd,
    env: { ...process.env, ...extraEnv },
    maxBuffer: 10 * 1024 * 1024,
  });
  return { stdout, stderr };
}

function runStreamed(cmd, args, cwd, extraEnv = {}) {
  return new Promise((resolve, reject) => {
    appendJobLog(`\n$ ${cmd} ${args.join(' ')}\n`);
    const child = spawn(cmd, args, { cwd, env: { ...process.env, ...extraEnv } });
    child.stdout.on('data', (d) => appendJobLog(d.toString()));
    child.stderr.on('data', (d) => appendJobLog(d.toString()));
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve();
      else reject(new Error(`${cmd} exited with code ${code}`));
    });
  });
}

async function getRepoInfo(key) {
  const repo = REPOS[key];
  if (!fs.existsSync(path.join(repo.dir, '.git'))) {
    return { exists: false, branch: '-', commit: '-', message: 'Not a git repo', branches: ['main'] };
  }
  try {
    const { stdout: branch } = await runCmd('git', ['rev-parse', '--abbrev-ref', 'HEAD'], repo.dir);
    const { stdout: commit } = await runCmd('git', ['log', '-1', '--format=%h|%s|%ci'], repo.dir);
    const { stdout: refs } = await runCmd('git', ['branch', '-r', '--format=%(refname:short)'], repo.dir);
    const branches = Array.from(
      new Set(
        refs
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter((s) => s && !s.includes('->') && s !== 'origin' && !s.endsWith('/HEAD'))
          .map((s) => s.replace(/^origin\//, ''))
          .filter((s) => s && s !== 'HEAD' && s !== 'origin'),
      ),
    );
    const [hash, msg, date] = commit.trim().split('|');
    const currentBranch = branch.trim();
    let behindCount = 0;
    let remoteCommit = hash || '-';
    let remoteMessage = msg || '-';
    try {
      const { stdout: countOut } = await runCmd('git', ['rev-list', '--count', `HEAD..origin/${currentBranch}`], repo.dir);
      behindCount = Number(countOut.trim()) || 0;
      const { stdout: rCommit } = await runCmd('git', ['log', '-1', '--format=%h|%s', `origin/${currentBranch}`], repo.dir);
      const [rHash, rMsg] = rCommit.trim().split('|');
      if (rHash) remoteCommit = rHash;
      if (rMsg) remoteMessage = rMsg;
    } catch {}
    return {
      exists: true,
      branch: currentBranch,
      commit: hash || '-',
      message: msg || '-',
      date: date || '-',
      behindCount,
      remoteCommit,
      remoteMessage,
      branches: branches.length ? branches : ['main'],
    };
  } catch (err) {
    return { exists: true, branch: '-', commit: '-', message: err.message, branches: ['main'] };
  }
}

async function startDeployJob({ target, feBranch, beBranch, feCommit = '', beCommit = '' }) {
  if (currentJob.running) {
    throw new Error('Proses deploy lain sedang berjalan');
  }

  const servicesToBuild = [];
  const feLabel = feCommit ? `${feBranch}@${feCommit.slice(0, 7)}` : feBranch;
  const beLabel = beCommit ? `${beBranch}@${beCommit.slice(0, 7)}` : beBranch;
  currentJob = {
    running: true,
    id: crypto.randomUUID(),
    target,
    branch: target === 'all' ? `FE:${feLabel} | BE:${beLabel}` : target === 'frontend' ? feLabel : beLabel,
    status: 'running',
    startedAt: new Date().toISOString(),
    finishedAt: null,
    logs: `[${new Date().toLocaleString('id-ID')}] Memulai CI/CD Deploy (${target} — ${target === 'all' ? `FE:${feLabel} | BE:${beLabel}` : target === 'frontend' ? feLabel : beLabel})...\n`,
  };

  (async () => {
    try {
      if (target === 'frontend' || target === 'all') {
        if (!BRANCH_RE.test(feBranch) || feBranch.includes('..')) throw new Error('Nama branch frontend tidak valid');
        if (feCommit && !COMMIT_RE.test(feCommit)) throw new Error('Hash commit frontend tidak valid');
        await runStreamed('git', ['fetch', '--all', '--prune'], REPOS.frontend.dir, gitEnv());
        const feRef = feCommit || `origin/${feBranch}`;
        await runStreamed('git', ['checkout', '-B', feBranch, feRef], REPOS.frontend.dir);
        servicesToBuild.push('sigma-frontend');
      }
      if (target === 'backend' || target === 'all') {
        if (!BRANCH_RE.test(beBranch) || beBranch.includes('..')) throw new Error('Nama branch backend tidak valid');
        if (beCommit && !COMMIT_RE.test(beCommit)) throw new Error('Hash commit backend tidak valid');
        await runStreamed('git', ['fetch', '--all', '--prune'], REPOS.backend.dir, gitEnv());
        const beRef = beCommit || `origin/${beBranch}`;
        await runStreamed('git', ['checkout', '-B', beBranch, beRef], REPOS.backend.dir);
        servicesToBuild.push('sigma-backend');
      }

      await runStreamed('docker', ['compose', 'up', '-d', '--build', ...servicesToBuild], SIGMA_DIR);
      appendJobLog(`\n[SUCCESS] Deploy ${target} selesai pada ${new Date().toLocaleString('id-ID')}\n`);
      currentJob.status = 'success';
    } catch (err) {
      appendJobLog(`\n[ERROR] ${err.message}\n`);
      currentJob.status = 'failed';
    } finally {
      currentJob.running = false;
      currentJob.finishedAt = new Date().toISOString();
    }
  })();
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  if ((req.method === 'GET' || req.method === 'HEAD') && pathname === '/') {
    const html = fs.readFileSync(path.join(process.cwd(), 'public', 'index.html'));
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(req.method === 'HEAD' ? undefined : html);
    return;
  }

  if (req.method === 'GET' && pathname.startsWith('/images/')) {
    const safeName = path.basename(pathname);
    const imgPath = path.join(process.cwd(), 'public', 'images', safeName);
    if (fs.existsSync(imgPath) && fs.statSync(imgPath).isFile()) {
      res.writeHead(200, { 'Content-Type': 'image/png', 'Cache-Control': 'public, max-age=86400' });
      res.end(fs.readFileSync(imgPath));
      return;
    }
    res.writeHead(404);
    res.end('Not Found');
    return;
  }

  if (req.method === 'GET' && pathname === '/api/health') {
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    try {
      const body = await readJsonBody(req);
      const u = String(body.username || '');
      const p = String(body.password || '');
      if (u === PANEL_USER && p === PANEL_PASS) {
        const token = signToken(u);
        return sendJson(
          res,
          200,
          { ok: true, username: u },
          { 'Set-Cookie': `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400` },
        );
      }
      return sendJson(res, 401, { error: 'Username atau password salah' });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': `${COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` },
    );
  }

  const authedUser = getAuthedUser(req);
  if (!authedUser) {
    return sendJson(res, 401, { error: 'Unauthorized' });
  }

  if (req.method === 'GET' && pathname === '/api/me') {
    return sendJson(res, 200, { username: authedUser });
  }

  if (req.method === 'GET' && pathname === '/api/status') {
    try {
      const { stdout } = await runCmd(
        'docker',
        ['ps', '-a', '--format', '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Ports}}'],
        SIGMA_DIR,
      );
      const containers = stdout
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => {
          const [name, state, status, ports] = line.split('\t');
          return { name, state, status, ports: ports || '-' };
        })
        .filter((c) => ALLOWED_CONTAINERS.has(c.name));

      const [frontend, backend] = await Promise.all([getRepoInfo('frontend'), getRepoInfo('backend')]);
      return sendJson(res, 200, { containers, repos: { frontend, backend }, job: currentJob, githubTokenSet: hasGithubToken() });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/git/token') {
    try {
      const body = await readJsonBody(req);
      const token = String(body.token || '').trim();
      if (!token) return sendJson(res, 400, { error: 'Token tidak boleh kosong' });
      fs.mkdirSync('/app/data', { recursive: true });
      fs.writeFileSync(TOKEN_FILE, token + '\n', { mode: 0o600 });
      return sendJson(res, 200, { ok: true, githubTokenSet: true });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/git/fetch') {
    try {
      await Promise.all([
        runCmd('git', ['fetch', '--all', '--prune'], REPOS.frontend.dir, gitEnv()),
        runCmd('git', ['fetch', '--all', '--prune'], REPOS.backend.dir, gitEnv()),
      ]);
      const [frontend, backend] = await Promise.all([getRepoInfo('frontend'), getRepoInfo('backend')]);
      return sendJson(res, 200, { ok: true, repos: { frontend, backend } });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/git/commits') {
    const repoKey = url.searchParams.get('repo') || '';
    const branch = (url.searchParams.get('branch') || 'main').trim();
    const limit = String(Math.min(50, Math.max(5, Number(url.searchParams.get('limit') || 20))));
    if (!['frontend', 'backend'].includes(repoKey)) {
      return sendJson(res, 400, { error: 'Repo harus frontend atau backend' });
    }
    if (!BRANCH_RE.test(branch) || branch.includes('..')) {
      return sendJson(res, 400, { error: 'Nama branch tidak valid' });
    }
    try {
      const repoDir = REPOS[repoKey].dir;
      let stdout = '';
      try {
        ({ stdout } = await runCmd('git', ['log', `origin/${branch}`, '-n', limit, '--format=%h|%s|%an|%ar'], repoDir));
      } catch {
        ({ stdout } = await runCmd('git', ['log', branch, '-n', limit, '--format=%h|%s|%an|%ar'], repoDir));
      }
      const commits = stdout
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => {
          const [hash, message, author, relativeDate] = line.split('|');
          return { hash, message: message || '-', author: author || '-', relativeDate: relativeDate || '' };
        });
      return sendJson(res, 200, { repo: repoKey, branch, commits });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/deploy') {
    try {
      const body = await readJsonBody(req);
      const target = String(body.target || '');
      if (!['frontend', 'backend', 'all'].includes(target)) {
        return sendJson(res, 400, { error: 'Target harus frontend, backend, atau all' });
      }
      const feBranch = String(body.feBranch || 'main').trim();
      const beBranch = String(body.beBranch || 'main').trim();
      const feCommit = String(body.feCommit || '').trim();
      const beCommit = String(body.beCommit || '').trim();
      await startDeployJob({ target, feBranch, beBranch, feCommit, beCommit });
      return sendJson(res, 200, { ok: true, job: currentJob });
    } catch (err) {
      return sendJson(res, 409, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/deploy/status') {
    return sendJson(res, 200, { job: currentJob });
  }

  if (req.method === 'POST' && pathname === '/api/container/action') {
    try {
      const body = await readJsonBody(req);
      const name = String(body.name || '');
      const action = String(body.action || '');
      if (!ALLOWED_CONTAINERS.has(name)) {
        return sendJson(res, 403, { error: 'Container tidak diizinkan' });
      }
      if (!['start', 'stop', 'restart'].includes(action)) {
        return sendJson(res, 400, { error: 'Action tidak valid' });
      }
      if (name === 'sigma-panel' && action === 'stop') {
        return sendJson(res, 403, { error: 'Container sigma-panel tidak boleh dihentikan dari panel' });
      }
      if (name === 'sigma-panel' && action === 'restart') {
        sendJson(res, 200, { ok: true, selfRestart: true });
        setTimeout(() => {
          runCmd('docker', ['restart', 'sigma-panel'], SIGMA_DIR).catch(() => {});
        }, 300);
        return;
      }
      await runCmd('docker', [action, name], SIGMA_DIR);
      return sendJson(res, 200, { ok: true });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/container/logs') {
    const name = url.searchParams.get('name') || 'sigma-backend';
    const tail = String(Math.min(500, Math.max(20, Number(url.searchParams.get('tail') || 150))));
    if (!ALLOWED_CONTAINERS.has(name)) {
      return sendJson(res, 403, { error: 'Container tidak diizinkan' });
    }
    try {
      const { stdout, stderr } = await runCmd('docker', ['logs', '--tail', tail, name], SIGMA_DIR);
      return sendJson(res, 200, { name, logs: stdout + stderr });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/env') {
    try {
      const envPath = path.join(SIGMA_DIR, '.env');
      const content = fs.readFileSync(envPath, 'utf8');
      return sendJson(res, 200, { content });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/env') {
    try {
      const body = await readJsonBody(req);
      const content = String(body.content || '');
      if (!content.includes('DB_NAME=')) {
        return sendJson(res, 400, { error: 'Format .env tidak valid (DB_NAME wajib ada)' });
      }
      const envPath = path.join(SIGMA_DIR, '.env');
      fs.writeFileSync(envPath, content, 'utf8');
      if (body.restartBackend) {
        await runCmd('docker', ['compose', 'up', '-d', 'sigma-backend'], SIGMA_DIR);
      }
      return sendJson(res, 200, { ok: true });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/db/summary') {
    try {
      const envMap = parseEnvFile(fs.readFileSync(path.join(SIGMA_DIR, '.env'), 'utf8'));
      const dbUser = envMap.DB_USER || 'postgres';
      const dbName = envMap.DB_NAME || 'iot_server_room';
      const sql =
        "SELECT relname AS table_name, n_live_tup AS row_estimate FROM pg_stat_user_tables ORDER BY relname;";
      const { stdout } = await runCmd(
        'docker',
        ['exec', 'sigma-postgres', 'psql', '-U', dbUser, '-d', dbName, '-t', '-A', '-F', '|', '-c', sql],
        SIGMA_DIR,
      );
      const tables = stdout
        .split(/\r?\n/)
        .filter(Boolean)
        .map((line) => {
          const [table, rows] = line.split('|');
          return { table, rows: Number(rows || 0) };
        });
      return sendJson(res, 200, { dbName, dbUser, tables });
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'GET' && pathname === '/api/db/backup') {
    try {
      const envMap = parseEnvFile(fs.readFileSync(path.join(SIGMA_DIR, '.env'), 'utf8'));
      const dbUser = envMap.DB_USER || 'postgres';
      const dbName = envMap.DB_NAME || 'iot_server_room';
      const { stdout } = await runCmd(
        'docker',
        ['exec', 'sigma-postgres', 'pg_dump', '-U', dbUser, dbName],
        SIGMA_DIR,
      );
      const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
      res.writeHead(200, {
        'Content-Type': 'application/sql; charset=utf-8',
        'Content-Disposition': `attachment; filename="${dbName}-${stamp}.sql"`,
      });
      res.end(stdout);
    } catch (err) {
      return sendJson(res, 500, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/terminal/exec') {
    try {
      const body = await readJsonBody(req);
      const target = String(body.target || 'workspace');
      const command = String(body.command || '').trim();
      if (!command) return sendJson(res, 400, { error: 'Perintah tidak boleh kosong' });

      if (target !== 'workspace' && !ALLOWED_CONTAINERS.has(target)) {
        return sendJson(res, 403, { error: 'Target container tidak diizinkan' });
      }

      const jobId = crypto.randomUUID();
      let cmd;
      let args;
      let execCwd = SIGMA_DIR;

      if (target === 'workspace') {
        execCwd = sanitizeCwd(body.cwd);
        const wrapped = `${command}\n__ec=$?\nprintf "\\n__SIGMA_CWD__:%s:__SIGMA_EC__:%s\\n" "$(pwd)" "$__ec"`;
        cmd = 'sh';
        args = ['-c', wrapped];
      } else {
        const pidFile = `/tmp/.sigma_${jobId}.pid`;
        const wrapped = [
          `echo $$ > "${pidFile}" 2>/dev/null || true`,
          `trap 'rm -f "${pidFile}" 2>/dev/null || true' EXIT`,
          command,
          '__ec=$?',
          'printf "\\n__SIGMA_EC__:%s\\n" "$__ec"',
        ].join('\n');
        cmd = 'docker';
        args = ['exec', '-t', target, 'sh', '-c', wrapped];
      }

      const child = spawn(cmd, args, {
        cwd: execCwd,
        detached: true,
        env: { ...process.env, TERM: 'xterm-256color' },
      });
      activeTermProcs.set(jobId, { child, target, res, killed: false });

      res.socket?.setNoDelay(true);
      res.writeHead(200, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        'X-Accel-Buffering': 'no',
        'X-Term-Job-Id': jobId,
      });
      res.flushHeaders();

      const writeChunk = (chunk) => {
        if (!res.writableEnded) res.write(chunk);
      };
      child.stdout.on('data', writeChunk);
      child.stderr.on('data', writeChunk);

      child.on('error', (err) => {
        activeTermProcs.delete(jobId);
        writeChunk(`\n[ERROR] ${err.message}\n`);
        if (!res.writableEnded) res.end();
      });

      child.on('close', () => {
        activeTermProcs.delete(jobId);
        if (!res.writableEnded) res.end();
      });

      res.on('close', () => {
        if (!res.writableEnded && activeTermProcs.has(jobId)) {
          killTermJob(jobId);
        }
      });
      return;
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  if (req.method === 'POST' && pathname === '/api/terminal/kill') {
    try {
      const body = await readJsonBody(req);
      const jobId = String(body.jobId || '');
      const stopped = await killTermJob(jobId);
      return sendJson(res, 200, { ok: true, stopped });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  sendJson(res, 404, { error: 'Not Found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`SIGMA Control Panel listening on 0.0.0.0:${PORT}`);
});

// Auto-fetch GitHub setiap 60 detik agar update commit terbaru terdeteksi otomatis
async function autoFetchRepos() {
  if (currentJob.running || !hasGithubToken()) return;
  try {
    await Promise.all([
      runCmd('git', ['fetch', '--all', '--prune'], REPOS.frontend.dir, gitEnv()),
      runCmd('git', ['fetch', '--all', '--prune'], REPOS.backend.dir, gitEnv()),
    ]);
  } catch {}
}
setTimeout(autoFetchRepos, 5000);
setInterval(autoFetchRepos, 60_000);
