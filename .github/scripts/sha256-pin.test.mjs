import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { findPin, replacePin } from './sha256-pin.mjs';

const OLD = 'a'.repeat(64);
const NEW = 'b'.repeat(64);

const env = `# renovate: datasource=github-releases depName=helm/helm
HELM_VERSION=v4.3.3

# https://example.com/v\${TOOL_VERSION}/tool_\${TOOL_VERSION}.tar.gz
# A comment between the URL and the renovate line.
# renovate: datasource=github-releases depName=acme/tool extractVersion=^v(?<version>.+)$
TOOL_VERSION=1.2.3
TOOL_SHA256_LINUX_AMD64=${OLD}

# https://example.com/\${MISSING}/other.tar.gz
# renovate: datasource=github-releases depName=acme/other
OTHER_VERSION=2.0.0
OTHER_SHA256_LINUX_AMD64=${OLD}
`;

test('expands the asset URL of the named dependency', () => {
  const pin = findPin(env, 'acme/tool');
  assert.equal(pin.url, 'https://example.com/v1.2.3/tool_1.2.3.tar.gz');
  assert.equal(pin.name, 'TOOL_SHA256_LINUX_AMD64');
  assert.equal(pin.sha256, OLD);
});

test('rewrites only the pin line', () => {
  const pin = findPin(env, 'acme/tool');
  const updated = replacePin(env, pin, NEW);
  assert.equal(updated, env.replace(`TOOL_SHA256_LINUX_AMD64=${OLD}`, `TOOL_SHA256_LINUX_AMD64=${NEW}`));
  assert.match(updated, new RegExp(`OTHER_SHA256_LINUX_AMD64=${OLD}`));
});

test('a depName must match whole, not as a prefix', () => {
  assert.throws(() => findPin(env, 'acme/to'), /found 0/);
});

test('a dependency without a pin is an error', () => {
  assert.throws(() => findPin(env, 'helm/helm'), /one SHA256 pin line/);
});

test('an unset URL variable is an error', () => {
  assert.throws(() => findPin(env, 'acme/other'), /\$\{MISSING\}/);
});

test('refuses a value that is not a sha256', () => {
  assert.throws(() => replacePin(env, findPin(env, 'acme/tool'), 'nope'), /not a sha256/);
});

test('every pinned dependency in versions.env resolves', () => {
  const text = readFileSync(new URL('../../versions.env', import.meta.url), 'utf8');
  const config = JSON.parse(readFileSync(new URL('../../renovate.json', import.meta.url), 'utf8'));
  const pinned = config.packageRules.filter(rule => rule.postUpgradeTasks).flatMap(rule => rule.matchDepNames);
  const inFile = text.split('\n').filter(line => /_SHA256_/.test(line) && !line.startsWith('#')).length;
  assert.equal(pinned.length, inFile, 'every *_SHA256_* pin needs the postUpgradeTask, and only those');
  for (const depName of pinned) {
    assert.match(findPin(text, depName).url, /^https:\/\/github\.com\/[^$]+\.tar\.gz$/, depName);
  }
});
