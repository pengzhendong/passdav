const CHARACTER_GROUPS = Object.freeze({
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!@#$%^&*_-+=/',
});

export const DEFAULT_SYMBOLS = CHARACTER_GROUPS.symbols;
const AMBIGUOUS_CHARACTERS = 'Il1O0o|`\'"';

function uniqueCharacters(value) {
  return [...new Set(Array.from(String(value || '')))].join('');
}

function enabledCharacterGroups({
  lowercase = true,
  uppercase = true,
  digits = true,
  symbols = true,
  symbolsCharacters = DEFAULT_SYMBOLS,
  excludeAmbiguous = false,
  excludeCharacters = '',
} = {}) {
  const excluded = new Set(Array.from(
    `${excludeCharacters || ''}${excludeAmbiguous ? AMBIGUOUS_CHARACTERS : ''}`,
  ));
  const source = { ...CHARACTER_GROUPS, symbols: symbolsCharacters };
  return Object.entries({ lowercase, uppercase, digits, symbols })
    .filter(([, enabled]) => enabled)
    .map(([name]) => Array.from(uniqueCharacters(source[name]))
      .filter((character) => !excluded.has(character)).join(''));
}

/** Estimate entropy for passwords produced by this generator's uniform random source. */
export function estimatePasswordStrength({
  length = 24,
  lowercase = true,
  uppercase = true,
  digits = true,
  symbols = true,
  symbolsCharacters = DEFAULT_SYMBOLS,
  excludeAmbiguous = false,
  excludeCharacters = '',
  unique = false,
} = {}) {
  const groups = enabledCharacterGroups({
    lowercase, uppercase, digits, symbols, symbolsCharacters, excludeAmbiguous, excludeCharacters,
  });
  const poolSize = uniqueCharacters(groups.join('')).length;
  const safeLength = Number.isFinite(Number(length)) ? Math.max(0, Number(length)) : 0;
  let entropyBits = poolSize > 1 ? safeLength * Math.log2(poolSize) : 0;
  if (unique && safeLength <= poolSize) {
    entropyBits = 0;
    for (let remaining = poolSize; remaining > poolSize - safeLength; remaining -= 1) {
      entropyBits += Math.log2(remaining);
    }
  }
  const score = Math.min(100, Math.round((entropyBits / 128) * 100));

  if (entropyBits < 36) return { entropyBits, score, level: 'weak', label: 'Weak' };
  if (entropyBits < 60) return { entropyBits, score, level: 'fair', label: 'Fair' };
  if (entropyBits < 80) return { entropyBits, score, level: 'good', label: 'Good' };
  return { entropyBits, score, level: 'strong', label: 'Strong' };
}

function defaultRandomFill(bytes) {
  return crypto.getRandomValues(bytes);
}

/** Return an unbiased integer in [0, maximum) using Web Crypto bytes. */
function randomIndex(maximum, randomFill) {
  if (!Number.isInteger(maximum) || maximum < 1 || maximum > 256) {
    throw new Error('Password character set is invalid');
  }
  const acceptedRange = 256 - (256 % maximum);
  const byte = new Uint8Array(1);
  do randomFill(byte); while (byte[0] >= acceptedRange);
  return byte[0] % maximum;
}

function pick(characters, randomFill) {
  const values = Array.from(characters);
  return values[randomIndex(values.length, randomFill)];
}

function shuffle(values, randomFill) {
  for (let index = values.length - 1; index > 0; index -= 1) {
    const swapIndex = randomIndex(index + 1, randomFill);
    [values[index], values[swapIndex]] = [values[swapIndex], values[index]];
  }
  return values;
}

/** Generate a password while guaranteeing at least one character from each enabled group. */
export function generatePassword({
  length = 24,
  lowercase = true,
  uppercase = true,
  digits = true,
  symbols = true,
  symbolsCharacters = DEFAULT_SYMBOLS,
  excludeAmbiguous = false,
  excludeCharacters = '',
  unique = false,
  randomFill = defaultRandomFill,
} = {}) {
  if (!Number.isInteger(length) || length < 8 || length > 128) {
    throw new Error('Password length must be between 8 and 128');
  }
  const groups = enabledCharacterGroups({
    lowercase, uppercase, digits, symbols, symbolsCharacters, excludeAmbiguous, excludeCharacters,
  });
  if (!groups.length) throw new Error('Select at least one password character group');
  if (groups.some((group) => !group.length)) {
    throw new Error('The exclusions removed every character from an enabled group');
  }
  if (length < groups.length) throw new Error('Password is too short for the selected character groups');

  const pool = uniqueCharacters(groups.join(''));
  const poolLength = Array.from(pool).length;
  if (unique && length > poolLength) {
    throw new Error(`No-repeat mode supports at most ${poolLength} characters with these rules`);
  }
  const result = [];
  for (const group of groups) {
    const available = unique
      ? [...group].filter((character) => !result.includes(character)).join('')
      : group;
    if (!available) throw new Error('No-repeat mode conflicts with the enabled character groups');
    result.push(pick(available, randomFill));
  }
  while (result.length < length) {
    const available = unique
      ? [...pool].filter((character) => !result.includes(character)).join('')
      : pool;
    result.push(pick(available, randomFill));
  }
  return shuffle(result, randomFill).join('');
}
