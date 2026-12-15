#!/usr/bin/env node
/**
 * Builds `omni-policy-wasm` using `wasm-bindgen --target web` (universal Workers/Node/browser
 * without `wasm.__wbindgen_start()`), runs `wasm-opt -Oz` when available, generates the
 * TypeScript `.wasm.d.ts` ambient declaration, and reports raw + gzipped `.wasm` sizes.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { gzipSync } from 'node:zlib';

const PKG_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const REPO_ROOT = path.resolve(PKG_DIR, '..', '..');
const TARGET_DIR = process.env.CARGO_TARGET_DIR || path.join(REPO_ROOT, 'target');
const WASM_PATH = path.join(TARGET_DIR, 'wasm32-unknown-unknown', 'release', 'omni_policy_wasm.wasm');

function hasCommand(cmd) {
  try {
    execFileSync(cmd, ['--version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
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
  '--release',
];
if (existsSync(path.join(REPO_ROOT, 'Cargo.lock'))) {
  cargoArgs.push('--locked');
}

execFileSync('cargo', cargoArgs, {
  cwd: REPO_ROOT,
  stdio: 'inherit',
  env: { ...process.env, CARGO_TARGET_DIR: TARGET_DIR },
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
  execFileSync(
    'wasm-opt',
    ['-Oz', '--enable-bulk-memory', '--enable-nontrapping-float-to-int', bgWasm, '-o', bgWasm],
    { cwd: PKG_DIR, stdio: 'inherit' },
  );
}

writeFileSync(
  path.join(outDir, 'omni_policy_wasm_bg.wasm.d.ts'),
  'declare const wasmModule: WebAssembly.Module;\nexport default wasmModule;\n',
  'utf8',
);

const bytes = readFileSync(bgWasm);
const gzBytes = gzipSync(bytes, { level: 9 });
console.log(
  `[wasm] target=web raw=${bytes.byteLength} bytes (${(bytes.byteLength / 1024).toFixed(1)} KiB) gzip=${gzBytes.byteLength} bytes (${(gzBytes.byteLength / 1024).toFixed(1)} KiB)`,
);
