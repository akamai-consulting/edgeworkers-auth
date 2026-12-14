// Builds dist/edge-auth.tgz from src/ (main.js, config.js, core/, protocols/,
// bundle.json) plus the EdgeKV helper: src/edgekv.js + src/edgekv_tokens.js
// if present, otherwise a stub.
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = join(root, 'src');
const { version } = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
const dist = join(root, 'dist');
const stage = join(dist, 'bundle');
rmSync(dist, { recursive: true, force: true });
mkdirSync(stage, { recursive: true });

const EDGEKV_FILES = new Set(['edgekv.js', 'edgekv_tokens.js']);
// The token template is documentation only and must never be bundled.
const NOT_BUNDLED = new Set(['edgekv_tokens.example.js']);
const files = ['bundle.json'];
function copyTree(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(src, full);
    if (entry.isDirectory()) copyTree(full);
    else if (entry.name.endsWith('.js') && !(dir === src && (EDGEKV_FILES.has(entry.name) || NOT_BUNDLED.has(entry.name)))) {
      mkdirSync(dirname(join(stage, rel)), { recursive: true });
      cpSync(full, join(stage, rel));
      files.push(rel);
    }
  }
}
copyTree(src);

const hasHelper = existsSync(join(src, 'edgekv.js'));
const hasTokens = existsSync(join(src, 'edgekv_tokens.js'));
if (hasHelper !== hasTokens) {
  console.error('src/edgekv.js and src/edgekv_tokens.js must be provided together (see README: EdgeKV).');
  process.exit(1);
}
if (hasHelper) {
  // The helper looks tokens up as "namespace-<name>", but `akamai edgekv create token
  // --save_path` can write plain "<name>" keys. The mismatch only shows up on the edge
  // ("MISSING ACCESS TOKEN"), so catch it here.
  if (readFileSync(join(src, 'edgekv.js'), 'utf8').includes('"namespace-" + namespace')) {
    const tokenKeys = [...readFileSync(join(src, 'edgekv_tokens.js'), 'utf8').matchAll(/^\s*"([^"]+)"\s*:\s*\{/gm)].map((m) => m[1]);
    const wrong = tokenKeys.filter((k) => !k.startsWith('namespace-'));
    if (tokenKeys.length === 0 || wrong.length > 0) {
      console.error(`src/edgekv_tokens.js keys must be "namespace-<name>" for this edgekv.js (found: ${tokenKeys.map((k) => JSON.stringify(k)).join(', ') || 'none'}).`);
      process.exit(1);
    }
  }
  for (const f of EDGEKV_FILES) cpSync(join(src, f), join(stage, f));
  files.push(...EDGEKV_FILES);
} else {
  cpSync(join(root, 'scripts', 'edgekv-stub.js'), join(stage, 'edgekv.js'));
  files.push('edgekv.js');
  console.warn('note: EdgeKV helper not found in src/; bundling a stub (EdgeKV tenant references will fail closed).');
}

const manifest = JSON.parse(readFileSync(join(root, 'bundle.json'), 'utf8'));
manifest['edgeworker-version'] = version;
writeFileSync(join(stage, 'bundle.json'), `${JSON.stringify(manifest, null, 2)}\n`);

const tgz = join(dist, 'edge-auth.tgz');
execFileSync('tar', ['-czf', tgz, '-C', stage, ...files], { env: { ...process.env, COPYFILE_DISABLE: '1' } });
console.log(`built ${tgz} (${files.length} files${hasHelper ? ', EdgeKV enabled' : ''})`);
