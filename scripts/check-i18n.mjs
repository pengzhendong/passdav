import { readdirSync, readFileSync } from 'node:fs';
import { extname, join } from 'node:path';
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
  const extension = pattern.slice(1);
  const files = [];
  visit('src');
  return files;

  function visit(directory) {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = join(directory, entry.name);
      if (entry.isDirectory()) visit(path);
      else if (entry.isFile() && extname(entry.name) === extension) files.push(path);
    }
  }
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
