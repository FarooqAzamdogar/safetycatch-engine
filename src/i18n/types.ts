// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

/**
 * A message catalog: keys are `advice.*`, `level.*`, `<ruleId>.title` and
 * `<ruleId>.detail`. Values may contain `{param}` placeholders, which must be
 * the same as in the English source string.
 */
export type Catalog = Readonly<Record<string, string>>;
