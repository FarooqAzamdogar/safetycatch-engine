// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0
// Remove build output so stale files never end up in dist/.

import { rmSync } from 'node:fs';

rmSync(new URL('../dist', import.meta.url), { recursive: true, force: true });
