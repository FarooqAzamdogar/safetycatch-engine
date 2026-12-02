// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Shared helpers for the public benchmark: the manifest, the encoded local
// cache (bench/.data/, git-ignored) and a minimal ZIP reader.

import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { gunzipSync, inflateRawSync } from 'node:zlib';

export interface DataFile {
  name: string;
  url: string;
  sha256: string | null;
  bytes: number | null;
  date?: string;
}

export interface Dataset {
  name: string;
  domain: 'url' | 'message' | 'command';
  title: string;
  role: string;
  split: string;
  licence: string;
  licenceUrl: string;
  attribution: string;
  page: string;
  notes: string;
  files: DataFile[];
}

export interface Standalone {
  name: string;
  title: string;
  script: string;
  /** Upstream revision (commit) the data is read at. */
  revision: string;
  licence: string;
  licenceUrl: string;
  attribution: string;
  page: string;
  notes: string;
  /** SHA-256 of files extracted from the upstream data, by name. */
  derived?: Record<string, string | null>;
}

export interface Manifest {
  datasets: Dataset[];
  /** Datasets with their own script (`script`), pinned to an upstream revision. */
  standalone: Standalone[];
}

export const MANIFEST_FILE = fileURLToPath(new URL('./datasets.json', import.meta.url));
export const DATA_DIR = fileURLToPath(new URL('./.data/', import.meta.url));

export function readManifest(): Manifest {
  return JSON.parse(readFileSync(MANIFEST_FILE, 'utf8')) as Manifest;
}

export const sha256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

/** Cache path of a file: always gzip + Base64, so no raw attack string ever lands on disk. */
export const cachePath = (f: DataFile): string => `${DATA_DIR}${f.name}.gz.b64`;


/** The raw bytes of a cached file, decoded in memory and checked against the manifest hash. */
export function readDecoded(f: DataFile): Buffer {
  const p = cachePath(f);
  if (!existsSync(p)) throw new Error(`${f.name} is not downloaded: run \`node bench/fetch.ts\``);
  const raw = gunzipSync(Buffer.from(readFileSync(p, 'utf8'), 'base64'));
  if (f.sha256 && sha256(raw) !== f.sha256) throw new Error(`${f.name}: SHA-256 differs from bench/datasets.json`);
  return raw;
}

/** Files of a ZIP archive (stored or deflated entries), read from the central directory. */
export function unzip(zip: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  let eocd = -1;
  for (let i = zip.length - 22; i >= Math.max(0, zip.length - 65_557); i--) {
    if (zip.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a ZIP file');
  const count = zip.readUInt16LE(eocd + 10);
  let p = zip.readUInt32LE(eocd + 16);
  for (let k = 0; k < count; k++) {
    if (zip.readUInt32LE(p) !== 0x02014b50) throw new Error('bad ZIP central directory');
    const method = zip.readUInt16LE(p + 10);
    const size = zip.readUInt32LE(p + 20);
    const nameLen = zip.readUInt16LE(p + 28);
    const extraLen = zip.readUInt16LE(p + 30);
    const commentLen = zip.readUInt16LE(p + 32);
    const local = zip.readUInt32LE(p + 42);
    const name = zip.subarray(p + 46, p + 46 + nameLen).toString('utf8');
    const lNameLen = zip.readUInt16LE(local + 26);
    const lExtraLen = zip.readUInt16LE(local + 28);
    const start = local + 30 + lNameLen + lExtraLen;
    const data = zip.subarray(start, start + size);
    if (!name.endsWith('/')) {
      if (method === 0) out.set(name, Buffer.from(data));
      else if (method === 8) out.set(name, inflateRawSync(data));
      else throw new Error(`unsupported ZIP method ${method} for ${name}`);
    }
    p += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}
