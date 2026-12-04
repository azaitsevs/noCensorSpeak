'use strict';

const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { computeAggregateRuntimeManifest, loadExplicitFileList } =
  require('../relay/overlay/hash-runtime-files.cjs');

const manifest = path.join(__dirname, '../overlay/runtime-files.txt');
const [expectedHash, ...files] = loadExplicitFileList(manifest);

function verify(root) {
  const { aggregateHash } = computeAggregateRuntimeManifest(root, files);
  if (aggregateHash !== expectedHash) {
    throw new Error('Node dependencies differ from overlay/runtime-files.txt');
  }
}

async function restore(staging) {
  const packages = new Map();
  for (const file of files) {
    const components = file.split('/');
    const packageName = components.splice(0, file.startsWith('@') ? 2 : 1).join('/');
    if (!packages.has(packageName)) packages.set(packageName, []);
    packages.get(packageName).push(`package/${components.join('/')}`);
  }

  const pinnedPackages = loadExplicitFileList(path.join(__dirname, 'runtime-packages.txt'));
  const destination = path.join(staging, 'node_modules');
  const tarball = path.join(staging, 'package.tgz');
  for (const line of pinnedPackages) {
    const [name, version, integrity] = line.split(' ');
    const archiveFiles = packages.get(name);
    if (!archiveFiles || !integrity?.startsWith('sha512-')) {
      throw new Error(`Unexpected package entry: ${line}`);
    }

    const tarName = `${name.split('/').pop()}-${version}.tgz`;
    const response = await fetch(`https://registry.npmjs.org/${name}/-/${tarName}`, {
      signal: AbortSignal.timeout(60000),
    });
    if (!response.ok) throw new Error(`Cannot download ${name}@${version}: ${response.status}`);
    const archive = Buffer.from(await response.arrayBuffer());
    const actualIntegrity = `sha512-${createHash('sha512').update(archive).digest('base64')}`;
    if (actualIntegrity !== integrity) {
      throw new Error(`Checksum mismatch for ${name}@${version}`);
    }

    const packageRoot = path.join(destination, name);
    fs.mkdirSync(packageRoot, { recursive: true });
    fs.writeFileSync(tarball, archive);
    execFileSync('tar.exe', ['-xzf', tarball, '-C', packageRoot, '--strip-components', '1', '--', ...archiveFiles], {
      stdio: 'inherit',
    });
    packages.delete(name);
  }
  if (packages.size) throw new Error(`Unpinned package(s): ${[...packages.keys()].join(', ')}`);
  verify(destination);
}

async function main() {
  const [action, root] = process.argv.slice(2);
  if (action === 'check' && root) return verify(root);
  if (action === 'restore' && root) return restore(root);
  throw new Error('Usage: node prepare-runtime.cjs check|restore <directory>');
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
