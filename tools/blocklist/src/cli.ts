/**
 * `tools/blocklist` CLI (SPEC §12.3, S29, D-082).
 *
 *   build    verify the source list, normalize it (Rust, unsaid-core), hash, sort, add sentinels,
 *            build the depth-17 tree; write out/leaves.bin, out/tree.bin and root.json
 *   check    rebuild in a temporary directory and fail unless root.json is identical
 *   vectors  regenerate the Noir test vectors in circuits/blocklist_hash/src/lib.nr
 *
 * Prints counts and hashes only, never an entry.
 */
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildBlocklist, leavesToBytes, parseHexLines, sha256Hex, treeToBytes } from './build.js';
import { BlocklistError, fieldHex } from './field.js';
import { BlocklistHasher } from './hash.js';
import { DEFAULT_DEPTH } from './tree.js';
import { noirVectorBlock, withVectors } from './vectors.js';

const PKG = fileURLToPath(new URL('..', import.meta.url));
const REPO = join(PKG, '..', '..');
const DATA = join(PKG, 'data');
const ROOT_JSON = join(PKG, 'root.json');
const LIB_NR = join(REPO, 'circuits', 'blocklist_hash', 'src', 'lib.nr');

interface SourceInfo {
  file: string;
  sha256: string;
  lines: number;
  url: string;
  license: string;
}

interface NormalizeStats {
  lines: number;
  accepted: number;
  empty: number;
  too_long: number;
  rejected: number;
}

function readSource(): { info: SourceInfo; path: string } {
  const info = JSON.parse(readFileSync(join(DATA, 'source.json'), 'utf8')) as SourceInfo;
  const path = join(DATA, info.file);
  const actual = sha256Hex(readFileSync(path));
  if (actual !== info.sha256) {
    throw new BlocklistError(`source list SHA-256 is ${actual}, source.json pins ${info.sha256}`);
  }
  return { info, path };
}

function normalize(input: string, output: string): NormalizeStats {
  const res = spawnSync(
    'cargo',
    ['run', '--quiet', '--locked', '-p', 'unsaid-blocklist-normalize', '--', input, output],
    { cwd: REPO, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] },
  );
  if (res.status !== 0) throw new BlocklistError(`normalize step failed (exit ${res.status ?? 'signal'})`);
  return JSON.parse(res.stdout.trim()) as NormalizeStats;
}

/** Runs the whole pipeline into `outDir`; returns the root.json text. */
async function build(outDir: string): Promise<string> {
  const { info, path } = readSource();
  mkdirSync(outDir, { recursive: true });
  const hexFile = join(outDir, 'normalized.hex');
  const stats = normalize(path, hexFile);
  if (stats.lines !== info.lines) {
    throw new BlocklistError(`source list has ${stats.lines} lines, source.json says ${info.lines}`);
  }
  const entries = parseHexLines(readFileSync(hexFile, 'utf8'));
  const hasher = await BlocklistHasher.create();
  try {
    const started = performance.now();
    const result = buildBlocklist(entries, hasher, DEFAULT_DEPTH);
    const seconds = ((performance.now() - started) / 1000).toFixed(1);
    const leavesBin = leavesToBytes(result.leaves);
    writeFileSync(join(outDir, 'leaves.bin'), leavesBin);
    const treeBin = treeToBytes(result.levels, result.leaves.length, result.depth);
    writeFileSync(join(outDir, 'tree.bin'), treeBin);
    const rootJson = {
      format: 'unsaid-blocklist-v1',
      hash: 'pack-v1 + Poseidon2 (BN254, Barretenberg sponge); node = Poseidon2([left, right]) (D-082)',
      depth: result.depth,
      root: fieldHex(result.root),
      leafCount: result.leaves.length,
      padding: 'slots leafCount .. 2^depth - 1 hold p - 1',
      leavesFile: 'out/leaves.bin (32-byte big-endian leaves, ascending, sentinels included, no padding)',
      leavesSha256: sha256Hex(leavesBin),
      treeFile:
        'out/tree.bin (levels 0 .. depth-1, leaves first; per level the first ceil(leafCount / 2^level) nodes, 32-byte big-endian; the rest is padding, D-083)',
      treeSha256: sha256Hex(treeBin),
      uniqueHashes: result.uniqueHashes,
      source: { file: `data/${info.file}`, sha256: info.sha256, url: info.url, license: info.license },
      normalize: stats,
    };
    console.error(
      `blocklist: ${stats.lines} lines, ${stats.accepted} normalized, ${result.uniqueHashes} distinct hashes, ` +
        `${result.leaves.length} leaves, depth ${result.depth}, built in ${seconds} s`,
    );
    return JSON.stringify(rootJson, null, 2) + '\n';
  } finally {
    hasher.destroy();
  }
}

async function main(cmd: string | undefined): Promise<number> {
  switch (cmd) {
    case 'build': {
      const text = await build(join(PKG, 'out'));
      writeFileSync(ROOT_JSON, text);
      console.log(text.trimEnd());
      return 0;
    }
    case 'check': {
      const dir = mkdtempSync(join(tmpdir(), 'unsaid-blocklist-'));
      try {
        const text = await build(dir);
        const committed = readFileSync(ROOT_JSON, 'utf8');
        if (text !== committed) {
          console.error('blocklist check: FAILED, rebuilt root.json differs from the committed one');
          console.error(text);
          return 1;
        }
        console.log(`blocklist check: OK, root ${JSON.parse(text).root as string}`);
        return 0;
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
    case 'vectors': {
      const hasher = await BlocklistHasher.create();
      try {
        writeFileSync(LIB_NR, withVectors(readFileSync(LIB_NR, 'utf8'), noirVectorBlock(hasher)));
      } finally {
        hasher.destroy();
      }
      console.log('wrote vectors to circuits/blocklist_hash/src/lib.nr (run nargo fmt)');
      return 0;
    }
    default:
      console.error('usage: tsx src/cli.ts build | check | vectors');
      return 2;
  }
}

main(process.argv[2]).then(
  (code) => process.exit(code),
  (err: unknown) => {
    console.error(err instanceof BlocklistError ? err.message : err);
    process.exit(1);
  },
);
