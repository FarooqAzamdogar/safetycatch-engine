// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// `pnpm run knip`: unused files, exports and dependencies (config: knip.json).
// Knip's fast parser cannot reserve its memory on some Windows machines, so the
// raw-transfer mode is switched off with KNIP_DISABLE_RAW_TRANSFER=1 on every OS.

import { spawnSync } from 'node:child_process';

const r = spawnSync('pnpm', ['dlx', 'knip@6.48.0', ...process.argv.slice(2)], {
  stdio: 'inherit',
  shell: process.platform === 'win32', // pnpm is a .cmd shim on Windows
  env: { ...process.env, KNIP_DISABLE_RAW_TRANSFER: '1' },
});
process.exit(r.status ?? 1);
