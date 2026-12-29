#!/usr/bin/env node
/**
 * Builds `omni-policy-wasm` using `wasm-bindgen --target web` (universal Workers/Node/browser
 * without `wasm.__wbindgen_start()`), runs `wasm-opt -Oz` atomically when available, strips
 * host build paths via `--remap-path-prefix`, verifies zero leaked host paths in the final
 * `.wasm`, generates the TypeScript `.wasm.d.ts` ambient declaration, and reports raw + gzipped sizes.
 */
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(PKG_DIR, '..', '..');
const TARGET_DIR = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, 'target');
const WASM_PATH = path.join(TARGET_DIR, 'wasm32-unknown-unknown', 'wasm-release', 'omni_policy_wasm.wasm');

function hasCommand(cmd) {
  try {
    execFileSync(cmd, ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function addRemapEntries(entries, rawPath, targetAlias) {
  if (!rawPath || typeof rawPath !== 'string') return;
  const resolved = path.resolve(rawPath);
  entries.set(resolved, targetAlias);
  if (existsSync(resolved)) {
    try {
      const real = realpathSync(resolved);
      entries.set(real, targetAlias);
    } catch {
      // Ignore unresolvable symlinks.
    }
  }
}

function getRustcSysroot() {
  try {
    return execFileSync('rustc', ['--print', 'sysroot'], { encoding: 'utf8' }).trim();
  } catch {
    return '';
  }
}

function addDynamicMountRoot(entries, candidate) {
  if (!candidate || typeof candidate !== 'string') return;
  for (const p of [path.resolve(candidate), existsSync(candidate) ? realpathSync(candidate) : '']) {
    if (!p) continue;
    const match = /^(\/mnt\/[^/]+)/.exec(p);
    if (match) {
      addRemapEntries(entries, match[1], '/vol');
    }
  }
}

function buildRemapRustFlags(existingFlags) {
  const entries = new Map();
  const homeDir = process.env.HOME || os.homedir();
  const cargoHome = process.env.CARGO_HOME || path.join(homeDir, '.cargo');
  const rustupHome = process.env.RUSTUP_HOME || path.join(homeDir, '.rustup');
  const sysroot = getRustcSysroot();

  for (const candidate of [homeDir, cargoHome, rustupHome, sysroot, TARGET_DIR, REPO_ROOT]) {
    try {
      addDynamicMountRoot(entries, candidate);
    } catch {
      // Ignore unresolvable paths.
    }
  }

  // Sort shortest-first so rustc's last-match-wins --remap-path-prefix semantics
  // always apply the most specific prefix cleanly.
  addRemapEntries(entries, homeDir, '/user');
  addRemapEntries(entries, cargoHome, '/cargo');
  addRemapEntries(entries, rustupHome, '/rustup');
  addRemapEntries(entries, sysroot, '/rustup');
  addRemapEntries(entries, TARGET_DIR, '/target');
  addRemapEntries(entries, REPO_ROOT, '/workspace');

  const remapArgs = Array.from(entries.entries())
    .sort((a, b) => a[0].length - b[0].length)
    .map(([from, to]) => `--remap-path-prefix=${from}=${to}`);

  const base = typeof existingFlags === 'string' ? existingFlags.trim() : '';
  return [base, ...remapArgs].filter(Boolean).join(' ');
}

function assertNoHostPathsInWasm(wasmBytes) {
  const homeDir = process.env.HOME || os.homedir();
  const cargoHome = process.env.CARGO_HOME || path.join(homeDir, '.cargo');
  const rustupHome = process.env.RUSTUP_HOME || path.join(homeDir, '.rustup');
  const username = os.userInfo().username;
  const forbiddenSubstrings = new Set([
    ['', 'home', ''].join('/'),
    ['', 'Users', ''].join('/'),
    ['', 'mnt', ''].join('/'),
    REPO_ROOT,
    TARGET_DIR,
    cargoHome,
    rustupHome,
    homeDir,
  ]);
  if (username && username.length >= 2) {
    forbiddenSubstrings.add(`/${username}/`);
    forbiddenSubstrings.add(`\\${username}\\`);
  }

  // Extract printable ASCII runs (>= 4 bytes) and check for host path leakage.
  const textRuns = Buffer.from(wasmBytes)
    .toString('latin1')
    .match(/[\x20-\x7e]{4,}/g) || [];
  const leaked = [];
  for (const run of textRuns) {
    for (const needle of forbiddenSubstrings) {
      if (needle && run.includes(needle)) {
        leaked.push(run.slice(0, 120));
        break;
      }
    }
    if (leaked.length >= 10) break;
  }
  if (leaked.length > 0) {
    throw new Error(
      `Host path leakage detected in compiled .wasm (${leaked.length}+ matches, e.g. ${leaked[0]})`,
    );
  }
}

const cargoArgs = [
  'build',
  '--manifest-path',
  path.join(REPO_ROOT, 'Cargo.toml'),
  '-p',
  'omni-policy-wasm',
  '--target',
  'wasm32-unknown-unknown',
  '--profile',
  'wasm-release',
];
if (existsSync(path.join(REPO_ROOT, 'Cargo.lock'))) {
  cargoArgs.push('--locked');
}

const rustFlags = buildRemapRustFlags(process.env.RUSTFLAGS);
const cargoEnv = {
  ...process.env,
  CARGO_TARGET_DIR: TARGET_DIR,
  RUSTFLAGS: rustFlags,
};
// Ensure Cargo does not silently ignore RUSTFLAGS when CARGO_ENCODED_RUSTFLAGS is inherited.
delete cargoEnv.CARGO_ENCODED_RUSTFLAGS;

execFileSync('cargo', cargoArgs, {
  cwd: REPO_ROOT,
  stdio: 'inherit',
  env: cargoEnv,
});

if (!existsSync(WASM_PATH)) {
  throw new Error(`Expected WASM build artifact missing at ${WASM_PATH}`);
}

// Remove any stale bundler directory so only a single canonical `pkg/web` wasm artifact ships.
rmSync(path.join(PKG_DIR, 'pkg', 'bundler'), { recursive: true, force: true });

const outDir = path.join(PKG_DIR, 'pkg', 'web');
mkdirSync(outDir, { recursive: true });
execFileSync(
  'wasm-bindgen',
  ['--target', 'web', '--out-dir', outDir, '--out-name', 'omni_policy_wasm', WASM_PATH],
  { cwd: PKG_DIR, stdio: 'inherit' },
);

const bgWasm = path.join(outDir, 'omni_policy_wasm_bg.wasm');
if (hasCommand('wasm-opt')) {
  const tmpWasm = path.join(outDir, `.omni_policy_wasm_bg.wasm.tmp.${process.pid}`);
  try {
    execFileSync(
      'wasm-opt',
      ['-Oz', '--enable-bulk-memory', '--enable-nontrapping-float-to-int', bgWasm, '-o', tmpWasm],
      { cwd: PKG_DIR, stdio: 'inherit' },
    );
    renameSync(tmpWasm, bgWasm);
  } finally {
    rmSync(tmpWasm, { force: true });
  }
}

writeFileSync(
  path.join(outDir, 'omni_policy_wasm_bg.wasm.d.ts'),
  'declare const wasmModule: WebAssembly.Module;\nexport default wasmModule;\n',
  'utf8',
);

const bytes = readFileSync(bgWasm);
assertNoHostPathsInWasm(bytes);
const gzBytes = gzipSync(bytes, { level: 9 });
console.log(
  `[wasm] target=web raw=${bytes.byteLength} bytes (${(bytes.byteLength / 1024).toFixed(1)} KiB) gzip=${gzBytes.byteLength} bytes (${(gzBytes.byteLength / 1024).toFixed(1)} KiB)`,
);
