import { readFile } from 'node:fs/promises';

const SEMVER = /^\d+\.\d+\.\d+(?:\.[0-9]+)?$/;

export async function readReleaseVersion() {
  const [packageText, manifestText] = await Promise.all([
    readFile(new URL('../package.json', import.meta.url), 'utf8'),
    readFile(new URL('../manifest.config.js', import.meta.url), 'utf8'),
  ]);

  const packageVersion = JSON.parse(packageText).version;
  const manifestVersion = manifestText.match(/\bversion:\s*['"]([^'"]+)['"]/)?.[1];

  if (!SEMVER.test(packageVersion)) {
    throw new Error(`package.json has an invalid Chrome extension version: ${packageVersion}`);
  }
  if (packageVersion !== manifestVersion) {
    throw new Error(
      `Version mismatch: package.json=${packageVersion}, manifest.config.js=${manifestVersion ?? 'missing'}`,
    );
  }

  return packageVersion;
}

export function assertReleaseTag(
  version,
  tag = process.env.GITHUB_REF_NAME,
  refType = process.env.GITHUB_REF_TYPE,
) {
  // GitHub exposes GITHUB_REF_NAME for both branches and tags. Ordinary CI on
  // master should verify file versions without treating "master" as a release
  // tag; only tagged builds require the v<version> match.
  if (refType && refType !== 'tag') return;
  if (tag && tag !== `v${version}`) {
    throw new Error(`Release tag ${tag} must match version v${version}`);
  }
}
