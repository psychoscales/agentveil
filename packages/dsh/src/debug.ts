/**
 * Developer debug log (JSON lines). Off by default; enable with plugin config `debug: true`
 * or `AGENTVEIL_DEBUG=1`. Never receives original values: callers pass metadata and
 * already-redacted content only.
 */
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { AGENTVEIL_HOME } from '@psychoscales/agentveil'

export type DebugLog = ((event: string, data?: Record<string, unknown>) => void) & {
  readonly enabled: boolean
  readonly path?: string
}

export interface WireTrace {
  readonly enabled: boolean
  readonly dir?: string
  write(filename: string, data: unknown): void
}

const MAX_BYTES = 20 * 1024 * 1024
const PREVIEW_CHARS = 600

const noop: DebugLog = Object.assign(() => {}, { enabled: false })
const noopTrace: WireTrace = { enabled: false, write() {} }

/**
 * Full-fidelity untruncated wire trace (JSON files per request/response/guard decision).
 * Off by default; enable via `AGENTVEIL_TRACE_DIR=<dir>`. Only receives already-redacted
 * outbound payloads and pre-restore model responses / tool calls.
 */
export function createWireTrace(dir = process.env.AGENTVEIL_TRACE_DIR): WireTrace {
  const trimmed = dir?.trim()
  if (!trimmed) return noopTrace
  let dirReady = false
  return {
    enabled: true,
    dir: trimmed,
    write(filename: string, data: unknown) {
      try {
        if (!dirReady) {
          mkdirSync(trimmed, { recursive: true, mode: 0o700 })
          dirReady = true
        }
        const safeName = basename(filename) || `trace-${Date.now()}.json`
        writeFileSync(join(trimmed, safeName), JSON.stringify(data, replacer, 2) + '\n', { mode: 0o600 })
      } catch {
        // Wire tracing must never break a request.
      }
    },
  }
}

export function debugEnabled(flag: boolean | undefined): boolean {
  const env = process.env.AGENTVEIL_DEBUG
  if (env === '1' || env === 'true') return true
  if (env === '0' || env === 'false') return false
  return flag === true
}

export function createDebugLog(
  enabled: boolean,
  path = process.env.AGENTVEIL_DEBUG_LOG?.trim() || join(AGENTVEIL_HOME, 'logs', 'dsh-debug.jsonl'),
): DebugLog {
  if (!enabled) return noop
  let written = 0
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    written = statSync(path).size
  } catch {
    written = 0
  }
  const write = (event: string, data?: Record<string, unknown>) => {
    try {
      const line = JSON.stringify({ t: new Date().toISOString(), pid: process.pid, event, ...data }, replacer) + '\n'
      if (written + line.length > MAX_BYTES) {
        try {
          renameSync(path, `${path}.1`)
        } catch {
          // Nothing to rotate yet.
        }
        written = 0
      }
      appendFileSync(path, line, { mode: 0o600 })
      written += line.length
    } catch {
      // Debug logging must never break a request.
    }
  }
  return Object.assign(write, { enabled: true, path })
}

function replacer(_key: string, value: unknown): unknown {
  if (value instanceof Error) return { name: value.name, message: value.message, stack: value.stack?.split('\n').slice(0, 6).join('\n') }
  if (typeof value === 'bigint') return value.toString()
  return value
}

/** Short preview of already-redacted content: head and tail of the JSON, plus total size. */
export function preview(value: unknown): { chars: number; head: string; tail?: string } {
  let text: string
  try {
    text = typeof value === 'string' ? value : JSON.stringify(value) ?? ''
  } catch {
    text = String(value)
  }
  if (text.length <= PREVIEW_CHARS * 2) return { chars: text.length, head: text }
  return { chars: text.length, head: text.slice(0, PREVIEW_CHARS), tail: text.slice(-PREVIEW_CHARS) }
}

export function memorySnapshot(): Record<string, number> {
  const m = process.memoryUsage()
  const mb = (n: number) => Math.round((n / 1024 / 1024) * 10) / 10
  return { rssMB: mb(m.rss), heapUsedMB: mb(m.heapUsed), heapTotalMB: mb(m.heapTotal), externalMB: mb(m.external), arrayBuffersMB: mb(m.arrayBuffers) }
}

export function errorInfo(e: unknown): Record<string, unknown> {
  return e instanceof Error ? { error: e.message, stack: e.stack?.split('\n').slice(0, 6).join('\n') } : { error: String(e) }
}
