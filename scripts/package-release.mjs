import { createHash } from 'node:crypto';
import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { assertReleaseTag, readReleaseVersion } from './release-version.mjs';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const outputDirectory = resolve(root, 'release');
const version = await readReleaseVersion();
assertReleaseTag(version);

const builtManifest = JSON.parse(await readFile(resolve(root, 'dist/manifest.json'), 'utf8'));
if (builtManifest.version !== version) {
  throw new Error(`dist/manifest.json=${builtManifest.version}; run npm run build before packaging v${version}`);
}

const extensionName = `PassDav-v${version}.zip`;
const sourceName = `PassDav-v${version}-source.zip`;
const checksumName = 'SHA256SUMS.txt';
const extensionPath = resolve(outputDirectory, extensionName);
const sourcePath = resolve(outputDirectory, sourceName);
const checksumPath = resolve(outputDirectory, checksumName);

await mkdir(outputDirectory, { recursive: true });
await Promise.all([
  rm(extensionPath, { force: true }),
  rm(sourcePath, { force: true }),
  rm(checksumPath, { force: true }),
]);

run('zip', ['-X', '-q', '-r', extensionPath, '.'], resolve(root, 'dist'));
const sourceFiles = runCapture(
  'git',
  ['ls-files', '--cached', '--others', '--exclude-standard'],
  root,
).split('\n').filter(Boolean);
if (sourceFiles.length === 0) throw new Error('No source files found to package');
run('zip', ['-X', '-q', sourcePath, ...sourceFiles], root);

const checksumLines = [];
for (const [name, path] of [[extensionName, extensionPath], [sourceName, sourcePath]]) {
  const digest = createHash('sha256').update(await readFile(path)).digest('hex');
  checksumLines.push(`${digest}  ${name}`);
}
await writeFile(checksumPath, `${checksumLines.join('\n')}\n`, 'utf8');

console.log(`Packaged PassDav v${version} in ${outputDirectory}`);
for (const name of [extensionName, sourceName, checksumName]) console.log(`- ${name}`);

function run(command, args, cwd) {
  const result = spawnSync(command, args, { cwd, encoding: 'utf8' });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} failed: ${result.stderr || result.stdout || `exit ${result.status}`}`);
  }
}

function runCapture(command, args, cwd) {
  const result = spawnSync(command, args, { cwd, encoding: 'utf8' });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error(`${command} failed: ${result.stderr || result.stdout || `exit ${result.status}`}`);
  }
  return result.stdout;
}
