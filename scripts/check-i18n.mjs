import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { hasTranslation } from '../src/lib/i18n.js';

const sourceFiles = listFiles('*.js');
const htmlFiles = listFiles('*.html');
const keys = new Map();

for (const file of sourceFiles) {
  const source = readFileSync(file, 'utf8');
  for (const match of source.matchAll(/\btr\(\s*(['"])(.*?)\1/g)) addKey(match[2], file);
}

for (const file of htmlFiles) {
  const html = readFileSync(file, 'utf8')
    .replace(/<(script|style)\b[\s\S]*?<\/\1>/gi, '');
  for (const match of html.matchAll(/>([^<>]+)</g)) addHtmlKey(match[1], file);
  for (const match of html.matchAll(/(?:title|aria-label|placeholder)="([^"]+)"/g)) {
    addHtmlKey(match[1], file);
  }
}

const missing = [...keys]
  .filter(([key]) => !hasTranslation(key, 'zh-CN'))
  .map(([key, files]) => `${key} (${[...files].join(', ')})`)
  .sort();

if (missing.length) {
  console.error(`Missing Chinese translations (${missing.length}):\n${missing.join('\n')}`);
  process.exitCode = 1;
} else {
  console.log(`i18n coverage OK: ${keys.size} UI strings have Chinese translations`);
}

function listFiles(pattern) {
  const output = execFileSync('rg', ['--files', 'src', '-g', pattern], { encoding: 'utf8' }).trim();
  return output ? output.split('\n') : [];
}

function addHtmlKey(raw, file) {
  const key = decodeHtml(raw).trim().replace(/\s+/g, ' ');
  if (!key || !/[A-Za-z]/.test(key) || isTechnicalText(key)) return;
  addKey(key, file);
}

function addKey(key, file) {
  if (!key) return;
  if (!keys.has(key)) keys.set(key, new Set());
  keys.get(key).add(file);
}

function decodeHtml(value) {
  return value
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

function isTechnicalText(value) {
  return value === 'PassDav'
    || value === 'TOTP'
    || value === 'URL'
    || value === 'WebDAV'
    || value === 'KDBX'
    || value === 'English'
    || value === 'EN'
    || value === 'otpauth://'
    || /^https?:\/\//i.test(value)
    || /^passwords?\//i.test(value)
    || /^vault\.kdbx$/i.test(value)
    || /^[a-zA-Z]-[a-zA-Z]$/.test(value)
    || /^\/\*/.test(value);
}
