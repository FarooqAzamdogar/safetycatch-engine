// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
//
// `pnpm run golden:update`: record the current verdicts as the new golden
// outputs. Run it only for deliberate behaviour changes, then review the diff
// of test/golden/verdicts.json before committing.

import { ENGINE_VERSION } from '../../src/version.ts';
import { computeRecords, goldenInputs, GOLDEN_FILE, writeGolden } from './golden.ts';

const t0 = performance.now();
const inputs = goldenInputs();
const records = computeRecords(inputs);
writeGolden(records, ENGINE_VERSION);
console.log(`${records.length} verdicts for ${inputs.length} inputs written to ${GOLDEN_FILE} in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
