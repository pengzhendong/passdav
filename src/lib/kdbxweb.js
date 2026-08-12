// kdbxweb 2.x is published as CommonJS. Node and browser bundlers do not
// always expose inferred CommonJS named exports in the same shape, so select
// the actual API object explicitly instead of relying on those heuristics.
import kdbxwebDefault, * as kdbxwebNamespace from 'kdbxweb';

const candidates = [
  kdbxwebNamespace,
  kdbxwebNamespace.default,
  kdbxwebDefault,
  kdbxwebDefault?.default,
];

const kdbxweb = candidates.find((candidate) => (
  candidate?.Kdbx
  && candidate?.Credentials
  && candidate?.ProtectedValue
  && candidate?.CryptoEngine
));

if (!kdbxweb) {
  throw new Error('Unable to load the kdbxweb API');
}

export default kdbxweb;
