// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import * as ag from '../src/index.ts';
import type { AnalyzerName, Verdict } from '../src/types.ts';

export type CaseInput = string | { input: string; ctx?: Record<string, unknown> };

/** Run the analyzer for a rule or corpus sample. */
export function runAnalyzer(analyzer: AnalyzerName, c: CaseInput): Verdict {
  const input = typeof c === 'string' ? c : c.input;
  const ctx = typeof c === 'string' ? undefined : (c.ctx as never);
  switch (analyzer) {
    case 'url':
      return ag.analyzeUrl(input, ctx);
    case 'command':
      return ag.analyzeCommand(input);
    case 'page':
      return ag.analyzePageText(input, ctx);
    case 'auth':
      return ag.analyzeAuthFlow(input, ctx);
    case 'qr':
      return ag.analyzeQrPayload(input);
    case 'secrets':
      return ag.scanSecrets(input);
    case 'download':
      return ag.analyzeDownload(input, ctx ?? { url: 'https://example.com/download' });
    case 'message':
      return ag.analyzeMessage(input, ctx);
  }
}
