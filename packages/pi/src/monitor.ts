import { createHash, randomBytes } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { AGENTVEIL_HOME, mergeOverlays, type SessionOverlay } from '@psychoscales/agentveil'

export interface PiHeartbeat {
  pid: number
  ppid: number
  parentPid?: number
  cwd: string
  model: string
  redacted: boolean
  requests: number
  updatedAt: number
}

export interface SubagentInspection {
  children: PiHeartbeat[]
  activeToolCalls: number
  unprotectedCount: number
  warning?: string
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== 'ESRCH'
  }
}

function writePrivateJson(filePath: string, data: unknown): void {
  mkdirSync(dirname(filePath), { recursive: true, mode: 0o700 })
  const tmp = `${filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
  writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 })
  chmodSync(tmp, 0o600)
  renameSync(tmp, filePath)
}

function parseOptionalPid(raw: string | undefined): number | undefined {
  if (!raw) return undefined
  const n = Number(raw)
  return Number.isInteger(n) && n > 0 ? n : undefined
}

export function runtimeWorkspaceDir(cwd: string, vaultDir?: string): string {
  const baseDir = vaultDir ? join(dirname(vaultDir), 'runtime') : join(AGENTVEIL_HOME, 'runtime')
  const wsHash = createHash('sha256').update(resolve(cwd)).digest('hex').slice(0, 16)
  return join(baseDir, wsHash)
}

export class RuntimeMonitor {
  readonly dir: string
  readonly heartbeatPath: string
  readonly overlayPath: string
  private readonly pid: number
  private readonly inheritedOverlayFile: string | undefined
  private readonly inheritedParentPid: number | undefined
  private lastParentStat?: { mtimeMs: number; size: number }
  private cachedParentOverlay?: SessionOverlay
  private exportedOwnOverlay = false

  constructor(cwd: string, vaultDir?: string, pid = process.pid) {
    this.pid = pid
    this.dir = runtimeWorkspaceDir(cwd, vaultDir)
    this.heartbeatPath = join(this.dir, `agent-${this.pid}.json`)
    this.overlayPath = join(this.dir, `overlay-${this.pid}.json`)
    const envOverlay = process.env.AGENTVEIL_OVERLAY_FILE
    this.inheritedOverlayFile = envOverlay && envOverlay !== this.overlayPath ? envOverlay : undefined
    const envParent = parseOptionalPid(process.env.AGENTVEIL_PARENT_PID)
    this.inheritedParentPid = envParent !== this.pid ? envParent : undefined
  }

  writeHeartbeat(info: { cwd: string; model: string; redacted: boolean; requests: number }): void {
    process.env.AGENTVEIL_PARENT_PID = String(this.pid)
    const heartbeat: PiHeartbeat = {
      pid: this.pid,
      ppid: process.ppid,
      parentPid: this.inheritedParentPid,
      cwd: info.cwd,
      model: info.model,
      redacted: info.redacted,
      requests: info.requests,
      updatedAt: Date.now(),
    }
    writePrivateJson(this.heartbeatPath, heartbeat)
  }

  readParentOverlay(): SessionOverlay | undefined {
    const file = this.inheritedOverlayFile
    if (!file) return undefined
    try {
      const st = statSync(file)
      if (this.lastParentStat && this.lastParentStat.mtimeMs === st.mtimeMs && this.lastParentStat.size === st.size) {
        return this.cachedParentOverlay
      }
      this.cachedParentOverlay = JSON.parse(readFileSync(file, 'utf8')) as SessionOverlay
      this.lastParentStat = { mtimeMs: st.mtimeMs, size: st.size }
      return this.cachedParentOverlay
    } catch {
      return undefined
    }
  }

  writeOverlay(localOverlay?: SessionOverlay): void {
    const merged = mergeOverlays(this.readParentOverlay(), localOverlay)
    if (!merged) {
      if (existsSync(this.overlayPath)) {
        try {
          unlinkSync(this.overlayPath)
        } catch {
          // ignore
        }
      }
      if (this.exportedOwnOverlay) {
        if (this.inheritedOverlayFile) process.env.AGENTVEIL_OVERLAY_FILE = this.inheritedOverlayFile
        else delete process.env.AGENTVEIL_OVERLAY_FILE
        this.exportedOwnOverlay = false
      }
      return
    }
    writePrivateJson(this.overlayPath, merged)
    process.env.AGENTVEIL_PARENT_PID = String(this.pid)
    process.env.AGENTVEIL_OVERLAY_FILE = this.overlayPath
    this.exportedOwnOverlay = true
  }

  inspectSubagents(activeToolCalls: number): SubagentInspection {
    return inspectSubagents(this.dir, this.pid, activeToolCalls)
  }

  cleanup(): void {
    for (const file of [this.heartbeatPath, this.overlayPath]) {
      try {
        unlinkSync(file)
      } catch {
        // ignore ENOENT
      }
    }
    if (this.exportedOwnOverlay) {
      if (this.inheritedOverlayFile) process.env.AGENTVEIL_OVERLAY_FILE = this.inheritedOverlayFile
      else delete process.env.AGENTVEIL_OVERLAY_FILE
      this.exportedOwnOverlay = false
    }
  }
}

export function inspectSubagents(
  runtimeWsDir: string,
  parentPid = process.pid,
  activeToolCalls = 0,
): SubagentInspection {
  const children: PiHeartbeat[] = []
  if (existsSync(runtimeWsDir)) {
    for (const file of readdirSync(runtimeWsDir)) {
      if (!file.startsWith('agent-') || !file.endsWith('.json')) continue
      const full = join(runtimeWsDir, file)
      try {
        const hb = JSON.parse(readFileSync(full, 'utf8')) as PiHeartbeat
        if (!isPidAlive(hb.pid)) {
          try {
            unlinkSync(full)
          } catch {
            // ignore
          }
          continue
        }
        if (hb.pid !== parentPid && (hb.parentPid === parentPid || hb.ppid === parentPid)) {
          children.push(hb)
        }
      } catch {
        // ignore malformed or racing heartbeat file
      }
    }
  }
  const liveProtected = children.filter((c) => c.redacted).length
  const unprotectedCount = Math.max(0, activeToolCalls - liveProtected)
  const warning =
    unprotectedCount > 0
      ? `${unprotectedCount} active subagent call(s) have no protected agentveil heartbeat (child may lack the extension, e.g. loaded only via -e)`
      : undefined
  return { children, activeToolCalls, unprotectedCount, warning }
}
