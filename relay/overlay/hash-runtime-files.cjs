'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

/**
 * Computes the aggregate SHA-256 used by overlay/runtime-files.txt.
 * For each strictly sorted relative path:
 *   UTF-8(relPath) || 0x00 || u32_le(byteLength) || fileBytes
 */
function computeAggregateRuntimeManifest(rootDir, relPaths) {
  const unique = Array.from(
    new Set(
      relPaths
        .map((p) => String(p).trim().replace(/\\/g, '/').replace(/^\.\//, ''))
        .filter((p) => p.length > 0 && !p.startsWith('#'))
    )
  );
  const sorted = unique.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const hash = crypto.createHash('sha256');
  const lenBuf = Buffer.alloc(4);
  const rootReal = fs.realpathSync(path.resolve(rootDir));

  for (const rel of sorted) {
    const abs = path.resolve(rootReal, rel);
    if (!abs.startsWith(rootReal + path.sep)) {
      throw new Error(`Path escapes rootDir: ${rel}`);
    }
    const bytes = fs.readFileSync(abs);
    hash.update(Buffer.from(rel, 'utf8'));
    hash.update(Buffer.from([0x00]));
    lenBuf.writeUInt32LE(bytes.length >>> 0, 0);
    hash.update(lenBuf);
    hash.update(bytes);
  }

  const aggregateHash = hash.digest('hex');
  return {
    aggregateHash,
    paths: sorted,
    text: `${aggregateHash}\n${sorted.join('\n')}\n`,
  };
}

function loadExplicitFileList(listFilePath) {
  const raw = fs.readFileSync(listFilePath, 'utf8');
  return raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));
}

function collectFilesRecursive(rootDir, subDir = '') {
  const out = [];
  const dir = subDir ? path.join(rootDir, subDir) : rootDir;
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const rel = subDir ? `${subDir}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      out.push(...collectFilesRecursive(rootDir, rel));
    } else if (entry.isFile()) {
      out.push(rel);
    }
  }
  return out;
}

if (require.main === module) {
  const args = process.argv.slice(2);
  let rootDir = null;
  let listFile = null;
  let allowRecursive = false;
  const explicitFiles = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--root' && args[i + 1]) {
      rootDir = args[++i];
    } else if (a === '--list' && args[i + 1]) {
      listFile = args[++i];
    } else if (a === '--file' && args[i + 1]) {
      explicitFiles.push(args[++i]);
    } else if (a === '--recursive') {
      allowRecursive = true;
    } else if (!rootDir) {
      rootDir = a;
    }
  }

  if (!rootDir) {
    console.error(
      'Usage: node overlay/hash-runtime-files.cjs --root <dir> --list <file-list.txt> [--file <relPath> ...] [--recursive]'
    );
    process.exit(1);
  }

  let relPaths = [...explicitFiles];
  if (listFile) {
    relPaths.push(...loadExplicitFileList(listFile));
  } else if (relPaths.length === 0) {
    if (!allowRecursive) {
      console.error(
        'Refusing to recursively hash an entire directory without --list <file-list.txt> (or explicit --recursive).'
      );
      process.exit(1);
    }
    relPaths = collectFilesRecursive(rootDir);
  }

  if (relPaths.length === 0) {
    console.error(`No files specified for ${rootDir}`);
    process.exit(1);
  }

  const manifest = computeAggregateRuntimeManifest(rootDir, relPaths);
  process.stdout.write(manifest.text);
}

module.exports = {
  computeAggregateRuntimeManifest,
  loadExplicitFileList,
  collectFilesRecursive,
};
