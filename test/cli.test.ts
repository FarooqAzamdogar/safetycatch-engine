// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// Runs the CLI from source (Node strips the TypeScript types).

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, test } from 'node:test';
import { arm } from './helpers.ts';

const CLI = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const run = (args: string[], input?: string) => spawnSync(process.execPath, [CLI, ...args], { input, encoding: 'utf8', timeout: 30_000 });

describe('actionguard CLI', () => {
  test('exit 0 for a safe URL', () => {
    const r = run(['url', 'https://example.com/']);
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /NO WARNING SIGNS/);
  });
  test('exit 2 and JSON output for a look-alike', () => {
    const r = run(['url', 'https://paypa1.com/', '--json']);
    assert.equal(r.status, 2);
    const v = JSON.parse(r.stdout) as { level: string; findings: Array<{ ruleId: string }> };
    assert.equal(v.level, 'high');
    assert.ok(v.findings.some((f) => f.ruleId === 'url.lookalike-domain'));
  });
  test('exit 1 for a medium verdict', () => {
    assert.equal(run(['auth', 'https://microsoft.com/devicelogin']).status, 1);
  });
  test('reads standard input', () => {
    const r = run(['cmd'], arm('msh¦ta https://example.test/x'));
    assert.equal(r.status, 2);
    assert.match(r.stdout, /mshta/);
  });
  test('secrets prints redacted text', () => {
    const r = run(['secrets', 'card 4111 1111 1111 1111']);
    assert.match(r.stdout, /\[REDACTED:card-number\]/);
  });
  test('localised output', () => {
    const r = run(['qr', 'tg://login?token=x', '--locale', 'es']);
    assert.equal(r.status, 2);
    assert.match(r.stdout, /RIESGO CRÍTICO/);
  });
  test('download needs --url', () => {
    assert.equal(run(['download', 'a.exe']).status, 64);
    assert.equal(run(['download', 'a.pdf.exe', '--url', 'https://example.com/a']).status, 2);
  });
  test('message with sender and channel', () => {
    const r = run(['message', 'PayPal: Your account is limited', '--sender', 'help@paypa1.example', '--channel', 'email', '--json']);
    assert.equal(r.status, 2);
  });
  test('usage errors exit 64', () => {
    assert.equal(run([]).status, 64);
    assert.equal(run(['nope', 'x']).status, 64);
    assert.equal(run(['url', '--bogus']).status, 64);
    assert.equal(run(['message', 'x', '--channel', 'pigeon']).status, 64);
  });
  test('help and version', () => {
    assert.equal(run(['--help']).status, 0);
    assert.match(run(['--version']).stdout, /^\d+\.\d+\.\d+/);
  });
});
