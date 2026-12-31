import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

// Recompute the *_SHA256_* pin of one versions.env dependency.
//   sha256-pin.mjs <depName> [file]
//
// Renovate runs this as a postUpgradeTask after it bumps the version line, so
// the pin follows the version in the same commit. The pin is the hash of the
// asset we download, the same thing the manual recipe in versions.env does.
// It does not read the release's own checksums file, which kube-linter does
// not publish at all.
//
// A pinned dependency is one paragraph of versions.env: a `# https://` asset
// URL comment, the `# renovate:` comment, the version line and the pin line.

const ASSIGNMENT = /^([A-Z0-9_]+)=(\S*)$/;
const PIN = /^([A-Z0-9_]+_SHA256_[A-Z0-9_]+)=([0-9a-f]{64})$/;
const URL_COMMENT = /^# (https:\/\/\S+)$/;

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function only(lines, pattern, what, depName) {
  const matches = lines.filter(({ text }) => pattern.test(text));
  if (matches.length !== 1) {
    throw new Error(`${depName}: expected one ${what} in its versions.env block, found ${matches.length}`);
  }
  return matches[0];
}

// The block of one dependency, as the asset URL with its variables expanded
// and the pin line to rewrite.
export function findPin(text, depName) {
  const lines = text.split('\n').map((line, index) => ({ text: line, index }));
  const blocks = [[]];
  for (const line of lines) {
    if (line.text.trim() === '') blocks.push([]);
    else blocks.at(-1).push(line);
  }

  const marker = new RegExp(`^# renovate: .*\\bdepName=${escapeRegExp(depName)}(?:\\s|$)`);
  const owning = blocks.filter(block => block.some(({ text }) => marker.test(text)));
  if (owning.length !== 1) {
    throw new Error(`${depName}: expected one versions.env block with a renovate comment for it, found ${owning.length}`);
  }
  const [block] = owning;

  const pin = only(block, PIN, 'SHA256 pin line', depName);
  const template = URL_COMMENT.exec(only(block, URL_COMMENT, '# https:// asset URL comment', depName).text)[1];

  const values = new Map();
  for (const { text: line } of lines) {
    const match = ASSIGNMENT.exec(line);
    if (match) values.set(match[1], match[2]);
  }
  const url = template.replace(/\$\{([A-Z0-9_]+)\}/g, (_, name) => {
    if (!values.has(name)) throw new Error(`${depName}: the asset URL uses \${${name}}, which versions.env does not set`);
    return values.get(name);
  });

  const [, name, sha256] = PIN.exec(pin.text);
  return { name, sha256, url, index: pin.index };
}

export function replacePin(text, pin, sha256) {
  if (!/^[0-9a-f]{64}$/.test(sha256)) throw new Error(`not a sha256: ${sha256}`);
  const lines = text.split('\n');
  lines[pin.index] = `${pin.name}=${sha256}`;
  return lines.join('\n');
}

async function download(url) {
  const response = await fetch(url, { redirect: 'follow' });
  if (!response.ok) throw new Error(`GET ${url}: ${response.status} ${response.statusText}`);
  return Buffer.from(await response.arrayBuffer());
}

async function main([depName, file = 'versions.env']) {
  if (!depName) throw new Error('usage: sha256-pin.mjs <depName> [file]');
  const text = readFileSync(file, 'utf8');
  const pin = findPin(text, depName);
  const sha256 = createHash('sha256').update(await download(pin.url)).digest('hex');
  writeFileSync(file, replacePin(text, pin, sha256));
  console.log(`${pin.name}: ${pin.sha256} -> ${sha256} (${pin.url})`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main(process.argv.slice(2)).catch(error => {
    console.error(error.message);
    process.exit(1);
  });
}
