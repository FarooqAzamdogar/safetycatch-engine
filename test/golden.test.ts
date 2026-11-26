// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Golden outputs (see test/golden/golden.ts): every analyzer's level, score and
// rule ids on about 2,000 inputs must match test/golden/verdicts.json exactly.
// After a deliberate behaviour change run `pnpm run golden:update` and review the diff.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { computeRecords, diffRecords, goldenInputs, readGolden } from './golden/golden.ts';

describe('golden outputs', () => {
  test('every verdict matches test/golden/verdicts.json', () => {
    const inputs = goldenInputs();
    const labels = new Map(inputs.map((i) => [i.id, i.label]));
    const diffs = diffRecords(readGolden(), computeRecords(inputs), labels);
    const shown = diffs.slice(0, 40).join('\n  ');
    assert.equal(diffs.length, 0, `${diffs.length} golden difference(s); run \`pnpm run golden:update\` only if they are deliberate:\n  ${shown}`);
  });
});
