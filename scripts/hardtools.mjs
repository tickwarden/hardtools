#!/usr/bin/env node
/** HardTools project CLI: safe, source-preserving development and Codespaces workflows. */
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const HELP = `HardTools CLI

Usage: node scripts/hardtools.mjs <command> [options]

Commands:
  doctor                 Check runtime and project prerequisites
  build                  Compile TypeScript
  test [filter ...]      Build and run tests (optional filename filters)
  install                Install exact locked dependencies (npm ci)
  bundle                 Build TypeScript and the distributable bundle
  serve [-- ...]         Run the compiled HTTP server (requires an existing build)
  codespaces [--port=8787] [--enable-local-tools]
                         Build and run securely inside GitHub Codespaces
  help                   Show this help

Environment is passed through unchanged. Commands never patch source files.
`;

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { cwd: ROOT, stdio: 'inherit', ...options });
  if (result.error) throw result.error;
  return result.status ?? 1;
}
function requireNode() {
  const major = Number(process.versions.node.split('.')[0]);
  if (major < 20) throw new Error(`Node.js 20+ is required (found ${process.versions.node}).`);
}
function dependenciesReady() {
  return [
    'node_modules/.bin/tsc',
    'node_modules/@modelcontextprotocol/server/package.json',
    'node_modules/zod/package.json',
    'node_modules/esbuild/package.json',
  ].every(file => fs.existsSync(path.join(ROOT, file)));
}
function doctor() {
  requireNode();
  const checks = [
    ['package.json', fs.existsSync(path.join(ROOT, 'package.json'))],
    ['package-lock.json', fs.existsSync(path.join(ROOT, 'package-lock.json'))],
    ['src/index.ts', fs.existsSync(path.join(ROOT, 'src/index.ts'))],
    ['test/', fs.existsSync(path.join(ROOT, 'test'))],
    ['locked dependencies', dependenciesReady()],
  ];
  for (const [name, ok] of checks) process.stdout.write(`${ok ? 'OK' : 'MISSING'}  ${name}\n`);
  process.stdout.write(`Node.js ${process.versions.node}\nPlatform ${process.platform}/${process.arch}\n`);
  if (!checks.every(([, ok]) => ok)) process.stdout.write('Run: node scripts/hardtools.mjs install\n');
  return checks.every(([, ok]) => ok) ? 0 : 1;
}
async function codespaces(args) {
  requireNode();
  if (!process.env.CODESPACE_NAME || !process.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN)
    throw new Error('This command must run inside GitHub Codespaces.');
  const portArg = args.find(a => /^--port=\d+$/.test(a));
  const port = portArg ? Number(portArg.slice(7)) : 8787;
  if (port < 1024 || port > 65535) throw new Error('Port must be between 1024 and 65535.');
  const enableLocal = args.includes('--enable-local-tools');
  const home = path.join(os.homedir(), '.hardtools');
  const data = path.join(home, 'data');
  const tokenPath = path.join(home, 'http.token');
  const configPath = path.join(home, 'config.json');
  fs.mkdirSync(path.join(data, 'state'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(path.join(data, 'audit'), { recursive: true, mode: 0o700 });
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  fs.chmodSync(home, 0o700);
  for (const dir of [path.join(data, 'state'), path.join(data, 'audit')]) fs.chmodSync(dir, 0o700);
  let token;
  try {
    token = fs.readFileSync(tokenPath, 'utf8').trim();
    if (!/^[a-f0-9]{64}$/.test(token)) throw new Error(`Invalid bearer token file: ${tokenPath}`);
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
    token = randomBytes(32).toString('hex');
    let fd;
    try { fd = fs.openSync(tokenPath, 'wx', 0o600); }
    catch (createError) {
      if (createError?.code !== 'EEXIST') throw createError;
      token = fs.readFileSync(tokenPath, 'utf8').trim();
      if (!/^[a-f0-9]{64}$/.test(token)) throw new Error(`Invalid bearer token file: ${tokenPath}`);
    }
    if (fd !== undefined) { try { fs.writeFileSync(fd, `${token}\n`); } finally { fs.closeSync(fd); } }
  }
  fs.chmodSync(tokenPath, 0o600);
  if (!process.env.HARDTOOLS_CONFIG && !fs.existsSync(configPath)) {
    const fd = fs.openSync(configPath, 'wx', 0o600);
    try { fs.writeFileSync(fd, `${JSON.stringify({ audit: { dir: path.join(data, 'audit') } }, null, 2)}\n`); }
    finally { fs.closeSync(fd); }
  }

  if (!dependenciesReady()) {
    process.stdout.write('Installing locked dependencies…\n');
    const code = run('npm', ['ci', '--no-audit', '--no-fund']);
    if (code) return code;
  }
  let code = run('npm', ['run', 'bundle']);
  if (code) return code;

  const baseUrl = `https://${process.env.CODESPACE_NAME}-${port}.${process.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN}`;
  const env = {
    ...process.env,
    HARDTOOLS_HTTP_TOKEN: token,
    HARDTOOLS_ALLOWED_HOSTS: `${process.env.CODESPACE_NAME}-${port}.${process.env.GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN},127.0.0.1:${port},localhost:${port}`,
    HARDTOOLS_CONFIG: process.env.HARDTOOLS_CONFIG || configPath,
    HARDTOOLS_PROFILE: process.env.HARDTOOLS_PROFILE || 'balanced',
    HARDTOOLS_ROOTS: process.env.HARDTOOLS_ROOTS || path.resolve(ROOT, '..', 'hardtools-workspace'),
    HARDTOOLS_STATE_DIR: process.env.HARDTOOLS_STATE_DIR || path.join(data, 'state'),
    HARDTOOLS_HTTP_ALLOW_LOCAL_TOOLS: enableLocal ? '1' : '0',
    PUBLIC_BASE_URL: baseUrl,
  };
  fs.mkdirSync(env.HARDTOOLS_ROOTS, { recursive: true, mode: 0o700 });
  const gh = spawnSync('gh', ['codespace', 'ports', 'visibility', `${port}:public`, '-c', process.env.CODESPACE_NAME], { cwd: ROOT, stdio: 'inherit' });
  if (gh.error || gh.status !== 0) throw new Error('Could not make the Codespaces port public; check the gh CLI and permissions.');

  const child = spawn(process.execPath, ['bundle/index.js', '--http', '--port', String(port)], { cwd: ROOT, env, stdio: 'inherit' });
  let stopping = false;
  const stop = (signal = 'SIGTERM') => {
    if (stopping) return;
    stopping = true;
    child.kill(signal);
  };
  process.once('SIGINT', () => stop('SIGINT'));
  process.once('SIGTERM', () => stop('SIGTERM'));
  let childDone = false;
  const exited = new Promise(resolve => {
    child.once('error', () => { childDone = true; resolve({ code: 1, signal: null }); });
    child.once('exit', (code, signal) => { childDone = true; resolve({ code: code ?? 1, signal }); });
  });
  let ready = false;
  for (let i = 0; i < 30 && !ready; i++) {
    if (stopping || childDone) break;
    try {
      const response = await fetch(`http://127.0.0.1:${port}/healthz`, { signal: AbortSignal.timeout(1200) });
      ready = response.ok;
    } catch { /* server is still starting */ }
    if (!ready) await new Promise(resolve => setTimeout(resolve, 1000));
  }
  if (!ready) {
    stop();
    await exited;
    spawnSync('gh', ['codespace', 'ports', 'visibility', `${port}:private`, '-c', process.env.CODESPACE_NAME], { cwd: ROOT, stdio: 'ignore' });
    throw new Error('HardTools did not become healthy on the local port; port returned to private.');
  }
  process.stdout.write(`\nHardTools endpoint: ${baseUrl}/mcp\n`);
  process.stdout.write(`Bearer token stored at: ${tokenPath} (not printed)\n`);
  process.stdout.write(`Profile: ${env.HARDTOOLS_PROFILE}; local write/shell tools: ${enableLocal ? 'enabled by explicit opt-in' : 'disabled'}\n`);
  process.stdout.write('Press Ctrl+C to stop; the port will be made private.\n');
  const { code: status } = await exited;
  spawnSync('gh', ['codespace', 'ports', 'visibility', `${port}:private`, '-c', process.env.CODESPACE_NAME], { cwd: ROOT, stdio: 'ignore' });
  return status;
}

async function main() {
  const [command = 'help', ...args] = process.argv.slice(2);
  switch (command) {
    case 'help': case '--help': case '-h': process.stdout.write(HELP); return 0;
    case 'doctor': return doctor();
    case 'install': requireNode(); return run('npm', ['ci', '--no-audit', '--no-fund', ...args]);
    case 'build': requireNode(); if (!dependenciesReady()) throw new Error('Dependencies are missing or incomplete. Run `node scripts/hardtools.mjs install`.'); return run('npm', ['run', 'build', ...args]);
    case 'test': requireNode(); if (!dependenciesReady()) throw new Error('Dependencies are missing or incomplete. Run `node scripts/hardtools.mjs install`.'); return run('npm', ['test', '--', ...args]);
    case 'bundle': requireNode(); if (!dependenciesReady()) throw new Error('Dependencies are missing or incomplete. Run `node scripts/hardtools.mjs install`.'); return run('npm', ['run', 'bundle', ...args]);
    case 'serve': {
      requireNode();
      const separator = args.indexOf('--');
      const serverArgs = separator >= 0 ? args.slice(separator + 1) : args;
      const entry = path.join(ROOT, 'dist/index.js');
      if (!fs.existsSync(entry)) throw new Error('Build not found. Run `node scripts/hardtools.mjs build` first.');
      const child = spawn(process.execPath, [entry, ...serverArgs], { cwd: ROOT, env: process.env, stdio: 'inherit' });
      return await new Promise(resolve => child.once('exit', c => resolve(c ?? 1)));
    }
    case 'codespaces': return await codespaces(args);
    default: process.stderr.write(`Unknown command: ${command}\n\n${HELP}`); return 2;
  }
}
main().then(code => { process.exitCode = code; }).catch(error => { process.stderr.write(`hardtools: ${error?.message ?? error}\n`); process.exitCode = 1; });
