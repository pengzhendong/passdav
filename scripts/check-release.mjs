import { assertReleaseTag, readReleaseVersion } from './release-version.mjs';

const version = await readReleaseVersion();
assertReleaseTag(version);
console.log(`Release metadata OK: v${version}`);
