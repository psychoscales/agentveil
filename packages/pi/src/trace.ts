/**
 * Full-fidelity untruncated wire trace for pi extension debugging & red-team audits.
 * Off by default; enable via `AGENTVEIL_TRACE_DIR=<dir>`.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'

export interface WireTrace {
  readonly enabled: boolean
  readonly dir?: string
  write(filename: string, data: unknown): void
}

const noopTrace: WireTrace = { enabled: false, write() {} }

function replacer(_key: string, value: unknown): unknown {
  if (value instanceof Error) return { name: value.name, message: value.message }
  if (typeof value === 'bigint') return value.toString()
  return value
}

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
