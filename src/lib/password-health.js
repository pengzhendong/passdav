const COMMON_PASSWORDS = new Set([
  '123456', '12345678', '123456789', '1234567890', 'password', 'password1',
  'qwerty', 'qwerty123', 'admin', 'admin123', 'letmein', 'welcome', 'iloveyou',
  'abc123', '111111', '000000', 'passw0rd', 'dragon', 'monkey',
]);

function characterPoolSize(password) {
  let size = 0;
  if (/[a-z]/.test(password)) size += 26;
  if (/[A-Z]/.test(password)) size += 26;
  if (/\d/.test(password)) size += 10;
  if (/[^A-Za-z\d]/.test(password)) size += 33;
  return size;
}

function hasSimpleSequence(password) {
  const normalized = password.toLowerCase();
  const sequences = ['0123456789', 'abcdefghijklmnopqrstuvwxyz', 'qwertyuiop', 'asdfghjkl'];
  return sequences.some((sequence) => {
    for (let index = 0; index <= sequence.length - 4; index += 1) {
      const part = sequence.slice(index, index + 4);
      if (normalized.includes(part) || normalized.includes([...part].reverse().join(''))) return true;
    }
    return false;
  });
}

/** Offline-only heuristic for human-selected passwords. Never sends or stores the password. */
export function assessPassword(password) {
  const value = String(password || '');
  if (!value) return { score: 0, entropyBits: 0, level: 'missing', reasons: ['Missing password'] };

  const poolSize = characterPoolSize(value);
  let entropyBits = poolSize > 1 ? value.length * Math.log2(poolSize) : 0;
  const reasons = [];
  const normalized = value.toLowerCase();

  if (value.length < 12) reasons.push('Fewer than 12 characters');
  if (COMMON_PASSWORDS.has(normalized)) {
    entropyBits = Math.min(entropyBits, 10);
    reasons.push('Common password');
  }
  if (/^(.)\1+$/.test(value)) {
    entropyBits = Math.min(entropyBits, 8);
    reasons.push('Repeated character');
  }
  if (hasSimpleSequence(value)) {
    entropyBits *= 0.55;
    reasons.push('Predictable sequence');
  }
  if (/^[A-Za-z]+\d{1,4}$/.test(value)) {
    entropyBits *= 0.7;
    reasons.push('Common word-and-number pattern');
  }

  const score = Math.max(0, Math.min(100, Math.round((entropyBits / 100) * 100)));
  const level = score < 40 || value.length < 8
    ? 'weak'
    : score < 65 || value.length < 12
      ? 'fair'
      : score < 85
        ? 'good'
        : 'strong';
  return { score, entropyBits, level, reasons };
}
