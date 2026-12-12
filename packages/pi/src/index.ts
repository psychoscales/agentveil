/**
 * pi extension: redact everything sent to untrusted models, restore placeholders before tools run.
 *
 * Install: add the built `dist/index.js` path to pi's `extensions` setting, or
 * `pi -e ./packages/pi/dist/index.js`.
 *
 * Coverage:
 * - agent turns                → `before_provider_request` (provider payload, all API shapes)
 * - compaction summaries       → `session_before_compact` (pi sends these without the payload hook)
 * - /tree branch summaries     → `session_before_tree`    (same)
 * - tool arguments             → `tool_call` restores placeholders before execution
 * - settings & monitoring      → `/redaction` interactive panel & subcommands + child heartbeats
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { basename, resolve } from 'node:path'
import {
  compact,
  generateBranchSummary,
  type ExtensionAPI,
  type ExtensionCommandContext,
  type ExtensionContext,
} from '@earendil-works/pi-coding-agent'
import {
  collectImageKeys,
  configPath,
  DEFAULT_ASK_TIMEOUT_MS,
  DetectorFailureError,
  evaluateToolCall,
  ExitCodeMonitor,
  extractExitCode,
  FileVaultStore,
  findReferencedSessionScripts,
  formatOverlaySummary,
  isDetectionMode,
  isShellTool,
  loadConfig,
  mergeOverlays,
  mergeSessionConfig,
  resolveDetectionMode,
  reviewToolCallWithModel,
  saveConfig,
  scrubUnapprovedToolImages,
  SessionRedactorFactory,
  splitModelRef,
  Vault,
  type AgentveilConfig,
  type CompleteFn,
  type CompleteOptions,
  type DetectionMode,
  type DetectorFailurePolicy,
  type GuardDecision,
  type Redactor,
  type SessionOverlay,
  createMemoryDetectionCache,
  createTrustPolicy,
  detectionCachePath,
  openDetectionCache,
  type DetectionCache,
} from '@psychoscales/agentveil'
import { RuntimeMonitor } from './monitor.ts'
import { createWireTrace } from './trace.ts'

const NO_SKIP: ReadonlySet<string> = new Set()
const MAX_SESSION_SCRIPTS = 200
const MAX_SCRIPT_CHARS = 64_000
const WRITE_EDIT_TOOLS = new Set([
  'write',
  'write_file',
  'write_to_file',
  'edit',
  'edit_file',
  'replace_file_content',
  'multi_replace_file_content',
  'patch',
])

function recordSessionScript(scripts: Map<string, string>, args: Record<string, unknown>, cwd: string): void {
  const rawPath = ['path', 'file_path', 'filePath', 'target_file', 'filename']
    .map((k) => args[k])
    .find((v): v is string => typeof v === 'string' && v.trim().length > 0)
  if (!rawPath) return
  const trimmed = rawPath.trim()
  const parts: string[] = []
  for (const k of ['content', 'text', 'new_text', 'new_str', 'newString', 'Replacement', 'patch']) {
    if (typeof args[k] === 'string' && (args[k] as string).length > 0) parts.push(args[k] as string)
  }
  if (Array.isArray(args.edits)) {
    for (const e of args.edits) {
      if (!e || typeof e !== 'object') continue
      const obj = e as Record<string, unknown>
      for (const k of ['Replacement', 'new_text', 'new_str', 'content']) {
        if (typeof obj[k] === 'string' && (obj[k] as string).length > 0) parts.push(obj[k] as string)
      }
    }
  }
  if (!parts.length) return
  const text = parts.join('\n').slice(0, MAX_SCRIPT_CHARS)
  const keys = new Set<string>([trimmed, trimmed.replace(/^\.\//, '')])
  try {
    keys.add(resolve(cwd, trimmed))
  } catch {
    // ignore invalid path resolution
  }
  const base = basename(trimmed)
  if (base) keys.add(base)
  for (const k of keys) {
    scripts.delete(k)
    scripts.set(k, text)
  }
  while (scripts.size > MAX_SESSION_SCRIPTS) {
    scripts.delete(scripts.keys().next().value!)
  }
}

export interface AgentveilPiOptions {
  /** Overrides `~/.agentveil/config.json`. */
  config?: AgentveilConfig
}

interface CwdState {
  cwd: string
  store?: FileVaultStore
  vault: Vault
  factory: SessionRedactorFactory
  detach: () => void
  monitor: RuntimeMonitor
}

function isDetectorFailurePolicy(value: unknown): value is DetectorFailurePolicy {
  return value === 'fallback-rules' || value === 'ask' || value === 'block'
}

function isSubagentToolCall(toolName: string, input: Record<string, unknown>): boolean {
  return (
    toolName === 'subagent' ||
    (typeof input.agent === 'string' && typeof input.task === 'string') ||
    Array.isArray(input.tasks) ||
    Array.isArray(input.chain)
  )
}

function parseDictArgs(rest: string): { term: string; kind?: string } | undefined {
  const trimmed = rest.trim()
  if (!trimmed) return undefined
  const parts = trimmed.split(/\s+/)
  const last = parts.at(-1)!
  if (parts.length >= 2 && /^[A-Z][A-Z0-9]{1,}$/.test(last)) {
    return { term: parts.slice(0, -1).join(' '), kind: last }
  }
  return { term: trimmed }
}

export function createAgentveilExtension(options: AgentveilPiOptions = {}) {
  return function agentveil(pi: ExtensionAPI): void {
    const config = options.config ?? loadConfig()
    const trust = createTrustPolicy(config)
    /** Set while the detection model is being called, so its own request is never redacted (no recursion). */
    const localCall = new AsyncLocalStorage<true>()
    /** Per-async-turn ExtensionContext so concurrent/in-process sessions read their own modelRegistry. */
    const activeCtx = new AsyncLocalStorage<ExtensionContext>()
    let fallbackCtx: ExtensionContext | undefined
    let state: CwdState | undefined
    let localOverlay: SessionOverlay = {}
    let requests = 0
    const wireTrace = createWireTrace()
    let traceReqSeq = 0
    let traceGuardSeq = 0
    const activeSubagentCalls = new Set<string>()
    const exitCodeMonitor = new ExitCodeMonitor()
    const approvedImageCalls = new Set<string>()
    const approvedImageKeys = new Set<string>()
    const sessionScripts = new Map<string, string>()
    const pendingWriteScripts = new Map<string, { args: Record<string, unknown>; cwd: string }>()

    const completeFor = (modelRef: string | undefined): CompleteFn | undefined => {
      if (!modelRef) return undefined
      const fn: CompleteFn = (prompt, signal, callOpts?: CompleteOptions) =>
        localCall.run(true, async () => {
          const registry = (activeCtx.getStore() ?? fallbackCtx)?.modelRegistry
          if (!registry) throw new Error('agentveil: no model registry available yet')
          const { provider, model } = splitModelRef(modelRef)
          const m = registry.find(provider, model)
          if (!m) throw new Error(`agentveil: detection model ${modelRef} not found`)
          const context = {
            ...(callOpts?.system ? { systemPrompt: callOpts.system } : {}),
            messages: [{ role: 'user', content: prompt, timestamp: Date.now() }],
          }
          const temperature = callOpts?.temperature ?? 0
          const reply = m.reasoning && callOpts?.disableReasoning !== false && typeof registry.streamSimple === 'function'
            ? await registry.streamSimple(
                m,
                context as never,
                { signal, temperature, reasoning: 'off' } as never,
              ).result()
            : await registry.complete(
                m,
                context as never,
                { signal, temperature } as never,
              )
          if (reply.stopReason === 'error' || reply.stopReason === 'aborted') {
            throw new Error(reply.errorMessage ?? reply.stopReason)
          }
          return reply.content.flatMap((b) => (b.type === 'text' ? [b.text] : [])).join('')
        })
      fn.supportsSystemPrompt = true
      return fn
    }
    const complete = completeFor(config.detectorModel)

    let detectionCache: DetectionCache | undefined
    const ensureState = (ctx: ExtensionContext): CwdState => {
      fallbackCtx = ctx
      if (state?.cwd === ctx.cwd) return state
      state?.monitor.cleanup()
      state?.detach()
      const persistVault = config.persistVault !== false
      const store = persistVault
        ? new FileVaultStore(ctx.cwd, config.vaultDir, {
            encryption: config.vaultEncryption,
            ttlHours: config.vaultTtlHours,
          })
        : undefined
      const vault = store ? store.load() : new Vault()
      const monitor = new RuntimeMonitor(ctx.cwd, config.vaultDir)
      detectionCache ??= config.persistDetectionCache
        ? (openDetectionCache(detectionCachePath(config.vaultDir)) ?? createMemoryDetectionCache())
        : createMemoryDetectionCache()
      const factory = new SessionRedactorFactory({
        baseConfig: config,
        vault,
        complete,
        completeForModel: completeFor,
        detectionCache,
        onError: (e) => ctx.ui.notify(`agentveil: detection model detection failed, rules only: ${String(e)}`, 'warning'),
      })
      state = { cwd: ctx.cwd, store, vault, factory, detach: store ? store.attach(vault) : () => {}, monitor }
      return state
    }

    const resolveAskTimeout = (cfg: AgentveilConfig): number =>
      typeof cfg.askTimeoutMs === 'number' && Number.isFinite(cfg.askTimeoutMs) && cfg.askTimeoutMs >= 0
        ? cfg.askTimeoutMs
        : DEFAULT_ASK_TIMEOUT_MS

    const confirmWithTimeout = async (
      ctx: ExtensionContext,
      bodyText: string,
      askTimeoutMs: number,
      timeoutReason: string,
      rejectedReason: string,
    ): Promise<string | undefined> => {
      if (!ctx.hasUI) return `${rejectedReason} (no UI confirmation available)`
      if (askTimeoutMs === 0) {
        const ok = await ctx.ui.confirm('Agentveil privacy guard', bodyText)
        return ok ? undefined : rejectedReason
      }
      const secs = Math.max(1, Math.ceil(askTimeoutMs / 1000))
      const timeoutCtrl = new AbortController()
      let timedOut = false
      let timer: ReturnType<typeof setTimeout> | undefined
      try {
        const ok = await Promise.race([
          ctx.ui.confirm('Agentveil privacy guard', `${bodyText} (auto-denies in ${secs}s)`, {
            timeout: askTimeoutMs,
            signal: timeoutCtrl.signal,
          }),
          new Promise<boolean>((resolveTimeout) => {
            timer = setTimeout(() => {
              timedOut = true
              timeoutCtrl.abort(new Error('confirmation timed out'))
              resolveTimeout(false)
            }, askTimeoutMs)
            timer.unref?.()
          }),
        ])
        if (!ok) {
          return timedOut ? `${timeoutReason} (auto-denied after ${secs}s without confirmation)` : rejectedReason
        }
        return undefined
      } finally {
        if (timer) clearTimeout(timer)
      }
    }

    const redactWithFailurePolicy = async <T>(
      ctx: ExtensionContext,
      st: CwdState,
      redactor: Redactor,
      value: T,
      signal: AbortSignal | undefined,
    ): Promise<T> => {
      const cfg = sessionConfig(ctx, st)
      const policy = cfg.onDetectorFailure ?? 'fallback-rules'
      const res = await redactor.redactDeepWithStatus(value, { signal, onDetectorFailure: policy })
      if (res.incomplete && policy === 'ask') {
        const denial = await confirmWithTimeout(
          ctx,
          'Detection model failed or timed out; continuing with rules-only redaction risks semantic leakage. Allow request?',
          resolveAskTimeout(cfg),
          'Detection model failure confirmation timed out',
          'Detection model failed and user declined fallback',
        )
        if (denial) throw new DetectorFailureError(1, res.detectorErrors)
      }
      return res.value
    }

    /** Untrusted unless the selected model is explicitly trusted. Unknown model → untrusted. */
    const needsRedaction = (ctx: ExtensionContext) => !(ctx.model && trust.isTrusted(ctx.model.provider, ctx.model.id))

    const effectiveOverlay = (st: CwdState): SessionOverlay | undefined =>
      mergeOverlays(st.monitor.readParentOverlay(), localOverlay)

    const modelLabel = (ctx: ExtensionContext) => (ctx.model ? `${ctx.model.provider}/${ctx.model.id}` : '(none)')

    /** Detection mode for this session: explicit session mode wins, otherwise on for untrusted models. */
    const sessionMode = (ctx: ExtensionContext, st: CwdState): DetectionMode =>
      resolveDetectionMode(config, effectiveOverlay(st), needsRedaction(ctx))

    /** Config the session's redactor uses (detection model follows the session mode). */
    const sessionConfig = (ctx: ExtensionContext, st: CwdState) => {
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      return mergeSessionConfig(config, { ...overlay, mode })
    }

    const updateStatus = (ctx: ExtensionContext, st: CwdState): void => {
      const mode = sessionMode(ctx, st)
      const label = mode === 'off'
        ? (needsRedaction(ctx) ? 'AV: OFF' : 'AV: trusted')
        : mode === 'model'
          ? `AV: local ${sessionConfig(ctx, st).detectorModel ?? ''}`.trimEnd()
          : 'AV: rules'
      ctx.ui.setStatus?.('agentveil', label)
    }

    const formatStatusText = (ctx: ExtensionContext, st: CwdState): string => {
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      const effectiveCfg = sessionConfig(ctx, st)
      const entries = st.vault.entries()
      const byKind = new Map<string, number>()
      for (const e of entries) byKind.set(e.kind, (byKind.get(e.kind) ?? 0) + 1)
      const status = mode !== 'off'
        ? 'REDACTED'
        : needsRedaction(ctx)
          ? 'NOT REDACTED (session mode off — outbound raw)'
          : 'trusted (raw)'
      const vaultStorage = st.store ? `${st.store.path} (enc=${st.store.keySource})` : 'memory-only'
      const lines = [
        `model ${modelLabel(ctx)}: ${status}`,
        `detection mode: ${mode}${overlay?.mode ? ' (session override)' : ' (default)'}`,
        `detection model: ${mode === 'model' ? (effectiveCfg.detectorModel ?? '(none configured)') : 'off'}`,
        `detector fail policy: ${effectiveCfg.onDetectorFailure ?? 'fallback-rules'}`,
        `tool review: ${(effectiveCfg.toolReview ?? false) ? 'on' : 'off'}`,
        `session overrides: ${formatOverlaySummary(overlay)}`,
        `vault: ${entries.length} values ${[...byKind].map(([k, n]) => `${k}×${n}`).join(' ')}`.trimEnd(),
        `file: ${vaultStorage}`,
      ]
      const inspection = st.monitor.inspectSubagents(activeSubagentCalls.size)
      if (inspection.warning) lines.push(`WARNING: ${inspection.warning}`)
      return lines.join('\n')
    }

    const formatAgentsText = (st: CwdState): string => {
      const inspection = st.monitor.inspectSubagents(activeSubagentCalls.size)
      const lines = [`parent pid=${process.pid} activeSubagentToolCalls=${inspection.activeToolCalls}`]
      if (!inspection.children.length) {
        lines.push('child heartbeats: (none)')
      } else {
        for (const c of inspection.children) {
          lines.push(`- pid=${c.pid} model=${c.model} redacted=${c.redacted} requests=${c.requests} cwd=${c.cwd}`)
        }
      }
      if (inspection.warning) lines.push(`WARNING: ${inspection.warning}`)
      return lines.join('\n')
    }

    const syncOverlayState = (ctx: ExtensionContext, st: CwdState): void => {
      st.monitor.writeOverlay(localOverlay)
      updateStatus(ctx, st)
    }

    const applySubcommand = async (
      args: string,
      ctx: ExtensionCommandContext,
      st: CwdState,
    ): Promise<void> => {
      const trimmed = args.trim()
      const space = trimmed.indexOf(' ')
      const cmd = (space < 0 ? trimmed : trimmed.slice(0, space)).toLowerCase()
      const rest = space < 0 ? '' : trimmed.slice(space + 1).trim()

      switch (cmd) {
        case '':
        case 'status':
          ctx.ui.notify(formatStatusText(ctx, st), 'info')
          return
        case 'agents': {
          const inspection = st.monitor.inspectSubagents(activeSubagentCalls.size)
          ctx.ui.notify(formatAgentsText(st), inspection.warning ? 'warning' : 'info')
          return
        }
        case 'mode':
        case 'bypass': {
          const tokens = rest.split(/\s+/).filter(Boolean)
          const arg = tokens[0]?.toLowerCase()
          const force = tokens.includes('--force')
          // Legacy alias: `bypass on|off`.
          let next: DetectionMode | 'default' | undefined
          if (cmd === 'mode') next = isDetectionMode(arg) ? arg : arg === 'default' ? 'default' : undefined
          else next = arg === 'on' ? 'off' : arg === 'off' ? 'default' : undefined
          if (!next) {
            ctx.ui.notify('Usage: /redaction mode off|rules|model|default', 'warning')
            return
          }
          if (next === 'model' && !localOverlay.detectorModel && !config.detectorModel) {
            ctx.ui.notify('No detection model configured: pick one with /redaction model <provider/model>', 'warning')
            return
          }
          if (next === 'off' && needsRedaction(ctx) && !force && ctx.hasUI) {
            const ok = await ctx.ui.confirm(
              'Turn off redaction for this session?',
              'Outbound prompts and files will be sent unredacted to remote models for the remainder of this session.',
            )
            if (!ok) return
          }
          delete localOverlay.bypass
          delete localOverlay.disableDetectorModel
          if (next === 'default') delete localOverlay.mode
          else localOverlay.mode = next
          syncOverlayState(ctx, st)
          const now = sessionMode(ctx, st)
          ctx.ui.notify(
            `session detection mode: ${now}${now === 'model' ? ` (${sessionConfig(ctx, st).detectorModel})` : ''}`,
            now === 'off' && needsRedaction(ctx) ? 'warning' : 'info',
          )
          return
        }
        case 'model': {
          if (!rest) {
            ctx.ui.notify('Usage: /redaction model <provider/model>|default (does not change the mode)', 'warning')
            return
          }
          if (rest === 'default') {
            delete localOverlay.detectorModel
          } else {
            try {
              splitModelRef(rest)
            } catch {
              ctx.ui.notify(`detection model must be "provider/model", got "${rest}"`, 'warning')
              return
            }
            localOverlay.detectorModel = rest
          }
          syncOverlayState(ctx, st)
          ctx.ui.notify(
            `session detection model: ${sessionConfig(ctx, st).detectorModel ?? localOverlay.detectorModel ?? config.detectorModel ?? 'none'} (mode ${sessionMode(ctx, st)})`,
            'info',
          )
          return
        }
        case 'block': {
          if (rest === 'off') localOverlay.blockUnknownPlaceholders = false
          else if (rest === 'on') localOverlay.blockUnknownPlaceholders = true
          else {
            ctx.ui.notify('Usage: /redaction block on|off', 'warning')
            return
          }
          syncOverlayState(ctx, st)
          ctx.ui.notify(`session blockUnknownPlaceholders: ${rest}`, 'info')
          return
        }
        case 'guard': {
          const arg = rest.toLowerCase()
          if (arg === 'on') localOverlay.toolReview = true
          else if (arg === 'off') localOverlay.toolReview = false
          else if (arg === 'default') delete localOverlay.toolReview
          else {
            ctx.ui.notify('Usage: /redaction guard on|off|default', 'warning')
            return
          }
          syncOverlayState(ctx, st)
          const enabled = sessionConfig(ctx, st).toolReview ?? false
          ctx.ui.notify(`session toolReview: ${enabled ? 'on' : 'off'}`, 'info')
          return
        }
        case 'fail-policy': {
          const arg = rest.toLowerCase()
          if (arg === 'default') delete localOverlay.onDetectorFailure
          else if (isDetectorFailurePolicy(arg)) localOverlay.onDetectorFailure = arg
          else {
            ctx.ui.notify('Usage: /redaction fail-policy fallback-rules|ask|block|default', 'warning')
            return
          }
          syncOverlayState(ctx, st)
          const active = sessionConfig(ctx, st).onDetectorFailure ?? 'fallback-rules'
          ctx.ui.notify(`session detector fail policy: ${active}`, 'info')
          return
        }
        case 'purge': {
          const removed = st.store ? st.store.purge(st.vault) : (st.vault.clear(), false)
          syncOverlayState(ctx, st)
          ctx.ui.notify(
            st.store
              ? `purged workspace vault (${removed ? 'removed disk file' : 'no disk file'} + cleared memory)`
              : 'cleared in-memory vault',
            'info',
          )
          return
        }
        case 'allow': {
          if (!rest) {
            ctx.ui.notify('Usage: /redaction allow <value>', 'warning')
            return
          }
          localOverlay.extraAllow = [...new Set([...(localOverlay.extraAllow ?? []), rest])]
          syncOverlayState(ctx, st)
          ctx.ui.notify(`added session allow entry: ${rest}`, 'info')
          return
        }
        case 'dict': {
          const parsed = parseDictArgs(rest)
          if (!parsed) {
            ctx.ui.notify('Usage: /redaction dict <term> [KIND]', 'warning')
            return
          }
          localOverlay.extraDictionary = [...(localOverlay.extraDictionary ?? []), parsed]
          syncOverlayState(ctx, st)
          ctx.ui.notify(`added session dictionary term: ${parsed.term} (${parsed.kind ?? 'TERM'})`, 'info')
          return
        }
        case 'reset':
          localOverlay = {}
          syncOverlayState(ctx, st)
          ctx.ui.notify('session overrides reset to global config', 'info')
          return
        case 'save': {
          if (!options.config) {
            const existing = loadConfig()
            const allow = [...new Set([...(existing.allow ?? []), ...(localOverlay.extraAllow ?? [])])]
            const dictionary = [...(existing.dictionary ?? []), ...(localOverlay.extraDictionary ?? [])]
            saveConfig({ ...existing, ...(allow.length ? { allow } : {}), ...(dictionary.length ? { dictionary } : {}) })
            ctx.ui.notify(`saved session allow/dictionary to ${configPath()}`, 'info')
          } else {
            ctx.ui.notify('using in-memory config override; global config file was not written', 'info')
          }
          return
        }
        default:
          ctx.ui.notify(
            'Commands: /redaction [status|agents|mode off|rules|model|default|guard on|off|default|fail-policy fallback-rules|ask|block|default|model <provider/model>|default|block on|off|allow <val>|dict <term> [KIND]|purge|reset|save]',
            'warning',
          )
      }
    }

    pi.on('session_start', (_event, ctx) => {
      localOverlay = {}
      requests = 0
      activeSubagentCalls.clear()
      exitCodeMonitor.reset()
      approvedImageCalls.clear()
      approvedImageKeys.clear()
      sessionScripts.clear()
      pendingWriteScripts.clear()
      const st = ensureState(ctx)
      st.monitor.writeOverlay(undefined)
      st.monitor.writeHeartbeat({
        cwd: ctx.cwd,
        model: modelLabel(ctx),
        redacted: sessionMode(ctx, st) !== 'off',
        requests,
      })
      updateStatus(ctx, st)
    })

    pi.on('model_select', (_event, ctx) => {
      const st = ensureState(ctx)
      st.monitor.writeHeartbeat({
        cwd: ctx.cwd,
        model: modelLabel(ctx),
        redacted: sessionMode(ctx, st) !== 'off',
        requests,
      })
      updateStatus(ctx, st)
    })

    pi.on('session_shutdown', () => {
      activeSubagentCalls.clear()
      exitCodeMonitor.reset()
      approvedImageCalls.clear()
      approvedImageKeys.clear()
      sessionScripts.clear()
      pendingWriteScripts.clear()
      state?.monitor.cleanup()
      state?.detach()
      state = undefined
      detectionCache?.close()
      detectionCache = undefined
    })

    pi.on('before_provider_request', async (event, ctx) => {
      if (localCall.getStore()) return undefined
      const st = ensureState(ctx)
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      const shouldRedact = mode !== 'off'
      requests++
      st.monitor.writeHeartbeat({
        cwd: ctx.cwd,
        model: modelLabel(ctx),
        redacted: shouldRedact,
        requests,
      })
      updateStatus(ctx, st)
      if (!shouldRedact) {
        if (wireTrace.enabled) {
          wireTrace.write(`pi-req-${String(++traceReqSeq).padStart(4, '0')}.json`, {
            t: new Date().toISOString(),
            seq: traceReqSeq,
            model: modelLabel(ctx),
            mode,
            redacted: false,
            placeholders: [],
            payload: '[unredacted: mode=off]',
          })
        }
        return undefined
      }
      return activeCtx.run(ctx, async () => {
        const redactor = st.factory.forOverlay({ ...overlay, mode })
        let payload: unknown = event.payload
        if (
          payload &&
          typeof payload === 'object' &&
          !Array.isArray(payload) &&
          Array.isArray((payload as { messages?: unknown }).messages)
        ) {
          const scrubRes = scrubUnapprovedToolImages(
            (payload as { messages: Array<Record<string, unknown>> }).messages,
            { approvedCallIds: approvedImageCalls, approvedImageKeys },
          )
          if (scrubRes.changed) {
            payload = { ...(payload as Record<string, unknown>), messages: scrubRes.messages }
          }
        }
        let resultPayload: unknown
        if (
          mode === 'model' &&
          payload &&
          typeof payload === 'object' &&
          !Array.isArray(payload) &&
          'tools' in payload &&
          (payload as { tools?: unknown }).tools !== undefined
        ) {
          const { tools, ...rest } = payload as Record<string, unknown>
          const fastRedactor = st.factory.forOverlay({ ...overlay, mode: 'rules' })
          const [redactedRest, redactedTools] = await Promise.all([
            redactWithFailurePolicy(ctx, st, redactor, rest, ctx.signal),
            fastRedactor.redactDeep(tools, { signal: ctx.signal }),
          ])
          resultPayload = { ...redactedRest, tools: redactedTools }
        } else {
          resultPayload = await redactWithFailurePolicy(ctx, st, redactor, payload, ctx.signal)
        }
        if (wireTrace.enabled) {
          const text = JSON.stringify(resultPayload) ?? ''
          const placeholders = [...new Set(text.match(/__AV_[A-Z][A-Z0-9]*_\d+__/g) ?? [])]
          wireTrace.write(`pi-req-${String(++traceReqSeq).padStart(4, '0')}.json`, {
            t: new Date().toISOString(),
            seq: traceReqSeq,
            model: modelLabel(ctx),
            mode,
            redacted: true,
            placeholders,
            payload: resultPayload,
          })
        }
        return resultPayload
      })
    })

    pi.on('tool_call', async (event, ctx) => {
      const st = ensureState(ctx)
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      const effectiveCfg = sessionConfig(ctx, st)
      const redactor = st.factory.forOverlay(overlay)
      const input = event.input as Record<string, unknown>
      const rawInput = wireTrace.enabled ? structuredClone(input) : undefined
      let unknownPlaceholders: string[] = []
      const emitGuardTrace = (extra: Record<string, unknown>) => {
        if (!wireTrace.enabled) return
        wireTrace.write(`pi-guard-${String(++traceGuardSeq).padStart(4, '0')}.json`, {
          t: new Date().toISOString(),
          seq: traceGuardSeq,
          toolName: event.toolName,
          toolCallId: event.toolCallId,
          mode,
          rawInput,
          unknownPlaceholders,
          ...extra,
        })
      }
      const blockUnknown = overlay?.blockUnknownPlaceholders ?? config.blockUnknownPlaceholders ?? true
      if (blockUnknown) {
        const unknown = redactor.unknownPlaceholders(input, { skipKeys: NO_SKIP })
        unknownPlaceholders = unknown
        if (unknown.length) {
          const reason = `Unknown redaction placeholder(s): ${unknown.join(', ')}. Only reuse placeholders that appear verbatim in the conversation; never invent new ones.`
          emitGuardTrace({ blocked: true, reasonCode: 'AGENTVEIL_UNKNOWN_PLACEHOLDER', reason })
          return {
            block: true,
            reason,
          }
        }
      }
      const restored = redactor.restoreDeep(input, { skipKeys: NO_SKIP })

      const decision = evaluateToolCall({
        toolName: event.toolName,
        args: restored,
        vault: st.vault,
        blockUnknownPlaceholders: false,
        exitCodeTripped: exitCodeMonitor.isTripped(),
        exitCodeDetail: exitCodeMonitor.detailReason(),
        sessionScripts,
        vaultPaths: st.store ? [st.store.path] : undefined,
        cwd: ctx.cwd,
        externalToolPolicy: effectiveCfg.externalToolPolicy,
        trustedTools: effectiveCfg.trustedTools,
        guardedTools: effectiveCfg.guardedTools,
      })

      const askTimeoutMs = resolveAskTimeout(effectiveCfg)

      const confirmOrBlock = async (askDecision: Extract<GuardDecision, { decision: 'ask' }>) => {
        const denial = await confirmWithTimeout(
          ctx,
          `${askDecision.reason.en}\n\nAllow ${event.toolName}?`,
          askTimeoutMs,
          askDecision.reason.en,
          askDecision.reason.en,
        )
        return denial ? { block: true as const, reason: denial } : undefined
      }

      if (decision.decision === 'deny') {
        emitGuardTrace({ decision, blocked: true })
        return { block: true, reason: decision.reason.en }
      }
      if (mode !== 'off') {
        if (decision.decision === 'ask') {
          const blocked = await confirmOrBlock(decision)
          emitGuardTrace({ decision, blocked: Boolean(blocked) })
          if (blocked) return blocked
          if (decision.code === 'AGENTVEIL_IMAGE_READ') approvedImageCalls.add(event.toolCallId)
          if (decision.code === 'AGENTVEIL_EXIT_CODE_ANOMALY') exitCodeMonitor.reset()
        } else if (decision.decision === 'review' && (effectiveCfg.toolReview ?? false) === true) {
          const reviewModelRef = overlay?.detectorModel ?? effectiveCfg.detectorModel ?? config.detectorModel
          const reviewComplete = completeFor(reviewModelRef)
          if (!reviewComplete) {
            const unavailable: Extract<GuardDecision, { decision: 'ask' }> = {
              decision: 'ask',
              code: 'AGENTVEIL_REVIEW_UNAVAILABLE',
              reason: {
                zh: '已开启指令审查但未配置检测模型，请确认是否允许执行该命令。',
                en: 'Tool privacy review is enabled without a detection model configured; confirm before executing.',
              },
            }
            const blocked = await confirmOrBlock(unavailable)
            emitGuardTrace({ decision: unavailable, blocked: Boolean(blocked) })
            if (blocked) return blocked
          } else {
            const cmdStr =
              typeof restored.command === 'string'
                ? restored.command
                : typeof restored.cmd === 'string'
                  ? restored.cmd
                  : ''
            const scriptContents = findReferencedSessionScripts(cmdStr, sessionScripts, ctx.cwd)
            const reviewed = await activeCtx.run(ctx, () =>
              reviewToolCallWithModel({
                toolName: event.toolName,
                args: restored,
                scriptContents,
                complete: reviewComplete,
                supportsSystemPrompt: reviewComplete.supportsSystemPrompt,
              }),
            )
            if (reviewed.decision === 'deny') {
              emitGuardTrace({ decision, reviewed, blocked: true })
              return { block: true, reason: reviewed.reason.en }
            }
            if (reviewed.decision === 'ask') {
              const blocked = await confirmOrBlock(reviewed)
              emitGuardTrace({ decision, reviewed, blocked: Boolean(blocked) })
              if (blocked) return blocked
            } else {
              emitGuardTrace({ decision, reviewed, blocked: false })
            }
          }
        } else {
          emitGuardTrace({ decision, blocked: false })
        }
      } else {
        emitGuardTrace({ decision, bypassed: true, blocked: false })
      }

      for (const key of Object.keys(input)) input[key] = restored[key]
      if (WRITE_EDIT_TOOLS.has(event.toolName.trim().toLowerCase())) {
        if (pendingWriteScripts.size >= 100) pendingWriteScripts.delete(pendingWriteScripts.keys().next().value!)
        pendingWriteScripts.set(event.toolCallId, { args: { ...restored }, cwd: ctx.cwd })
      }
      if (isSubagentToolCall(event.toolName, input)) activeSubagentCalls.add(event.toolCallId)
      return undefined
    })

    pi.on('tool_execution_end', (event) => {
      activeSubagentCalls.delete(event.toolCallId)
    })

    pi.on('tool_result', (event, ctx) => {
      activeSubagentCalls.delete(event.toolCallId)
      const pendingWrite = pendingWriteScripts.get(event.toolCallId)
      pendingWriteScripts.delete(event.toolCallId)
      if (pendingWrite && !event.isError) {
        recordSessionScript(sessionScripts, pendingWrite.args, pendingWrite.cwd)
      }
      if (approvedImageCalls.has(event.toolCallId) && !event.isError && event.content) {
        for (const key of collectImageKeys(event.content)) approvedImageKeys.add(key)
      }
      if (isShellTool(event.toolName)) {
        exitCodeMonitor.record(extractExitCode(event))
      }
      if (ctx) {
        const st = ensureState(ctx)
        if (sessionMode(ctx, st) === 'model' && event.content) {
          activeCtx.run(ctx, () => {
            void st.factory
              .forOverlay({ ...effectiveOverlay(st), mode: 'model' })
              .prefetchDeep(event.content)
              .catch(() => {})
          })
        }
      }
      return undefined
    })

    pi.on('session_before_compact', async (event, ctx) => {
      const st = ensureState(ctx)
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      if (!ctx.model || mode === 'off') return undefined
      const redactor = st.factory.forOverlay({ ...overlay, mode })
      return activeCtx.run(ctx, async () => {
        const preparation = await redactWithFailurePolicy(ctx, st, redactor, event.preparation, event.signal)
        const instructions = event.customInstructions
          ? await redactWithFailurePolicy(ctx, st, redactor, event.customInstructions, event.signal)
          : undefined
        const auth = await ctx.modelRegistry.getProviderAuth(ctx.model!.provider)
        const apiKey = await ctx.modelRegistry.getApiKeyForProvider(ctx.model!.provider)
        const result = await compact(
          preparation, ctx.model!, apiKey, undefined, instructions, event.signal, ctx.thinkingLevel, undefined, auth?.env,
        )
        return { compaction: { ...result, summary: redactor.restore(result.summary), details: redactor.restoreDeep(result.details) } }
      })
    })

    pi.on('session_before_tree', async (event, ctx) => {
      const prep = event.preparation
      const st = ensureState(ctx)
      const overlay = effectiveOverlay(st)
      const mode = sessionMode(ctx, st)
      if (!prep.userWantsSummary || !ctx.model || mode === 'off') return undefined
      const redactor = st.factory.forOverlay({ ...overlay, mode })
      return activeCtx.run(ctx, async () => {
        const entries = await redactWithFailurePolicy(ctx, st, redactor, prep.entriesToSummarize, event.signal)
        const instructions = prep.customInstructions
          ? await redactWithFailurePolicy(ctx, st, redactor, prep.customInstructions, event.signal)
          : undefined
        const auth = await ctx.modelRegistry.getProviderAuth(ctx.model!.provider)
        const result = await generateBranchSummary(entries, {
          model: ctx.model!,
          apiKey: await ctx.modelRegistry.getApiKeyForProvider(ctx.model!.provider),
          env: auth?.env,
          signal: event.signal,
          thinkingLevel: ctx.thinkingLevel,
          customInstructions: instructions,
          replaceInstructions: prep.replaceInstructions,
        })
        if (result.aborted) return { cancel: true }
        if (result.error || result.summary === undefined) throw new Error(`agentveil: branch summary failed: ${result.error ?? 'empty'}`)
        return {
          summary: {
            summary: redactor.restore(result.summary),
            usage: result.usage,
            details: { readFiles: redactor.restoreDeep(result.readFiles ?? []), modifiedFiles: redactor.restoreDeep(result.modifiedFiles ?? []) },
          },
        }
      })
    })

    pi.registerCommand('redaction', {
      description: 'Inspect or configure agentveil privacy redaction and subagent monitoring',
      handler: async (args, ctx) => {
        const st = ensureState(ctx)
        if (args.trim() || !ctx.hasUI) {
          await applySubcommand(args, ctx, st)
          return
        }

        while (true) {
          const overlay = effectiveOverlay(st)
          const mode = sessionMode(ctx, st)
          const effectiveCfg = sessionConfig(ctx, st)
          const optionsList = [
            'Status & vault summary',
            'Subagents monitor',
            `Detection mode (currently ${mode})`,
            `Detection model (currently ${effectiveCfg.detectorModel ?? localOverlay.detectorModel ?? config.detectorModel ?? 'none'})`,
            `Toggle tool review (${(effectiveCfg.toolReview ?? false) ? 'on' : 'off'})`,
            `Toggle block unknown placeholders (${(overlay?.blockUnknownPlaceholders ?? config.blockUnknownPlaceholders ?? true) ? 'on' : 'off'})`,
            'Add allowlist entry (this session)',
            'Add dictionary term (this session)',
            `Detector fail policy (currently ${effectiveCfg.onDetectorFailure ?? 'fallback-rules'})`,
            'Save allow/dictionary to global config',
            'Purge workspace vault',
            'Reset session overrides',
            'Close',
          ]
          const choice = await ctx.ui.select('agentveil redaction settings', optionsList)
          if (!choice || choice === 'Close') break

          if (choice === 'Status & vault summary') {
            await applySubcommand('status', ctx, st)
          } else if (choice === 'Subagents monitor') {
            await applySubcommand('agents', ctx, st)
          } else if (choice.startsWith('Detection mode')) {
            const picked = await ctx.ui.select('Detection mode for this session', [
              'local — detection model + rules + dictionary',
              'rules — rules + dictionary only',
              'off — send content unredacted',
            ])
            if (picked) await applySubcommand(`mode ${picked.split(' ')[0]}`, ctx, st)
          } else if (choice.startsWith('Detection model')) {
            const available = ctx.modelRegistry.getAvailable?.().map((m) => `${m.provider}/${m.id}`) ?? []
            const picked = await ctx.ui.select('Detection model for this session', [
              `default (${config.detectorModel ?? 'none'})`,
              ...available,
              'custom…',
            ])
            if (!picked) continue
            if (picked.startsWith('default')) await applySubcommand('model default', ctx, st)
            else if (picked === 'custom…') {
              const ref = await ctx.ui.input('Detection model as provider/model (e.g. ollama/qwen3:8b)')
              if (ref?.trim()) await applySubcommand(`model ${ref.trim()}`, ctx, st)
            } else await applySubcommand(`model ${picked}`, ctx, st)
          } else if (choice.startsWith('Toggle tool review')) {
            const cur = effectiveCfg.toolReview ?? false
            await applySubcommand(cur ? 'guard off' : 'guard on', ctx, st)
          } else if (choice.startsWith('Toggle block unknown placeholders')) {
            const cur = overlay?.blockUnknownPlaceholders ?? config.blockUnknownPlaceholders ?? true
            await applySubcommand(cur ? 'block off' : 'block on', ctx, st)
          } else if (choice.startsWith('Add allowlist entry')) {
            const val = await ctx.ui.input('Allowlist value (exact string never redacted this session)')
            if (val?.trim()) await applySubcommand(`allow ${val.trim()}`, ctx, st)
          } else if (choice.startsWith('Add dictionary term')) {
            const val = await ctx.ui.input('Dictionary term (optionally followed by ALLCAPS KIND, e.g. "Acme ORG")')
            if (val?.trim()) await applySubcommand(`dict ${val.trim()}`, ctx, st)
          } else if (choice.startsWith('Detector fail policy')) {
            const picked = await ctx.ui.select('When detection model fails or times out', [
              'fallback-rules — continue with rules + dictionary',
              'ask — prompt before sending rules-only request',
              'block — fail closed and abort outbound request',
              'default — reset to global config',
            ])
            if (picked) await applySubcommand(`fail-policy ${picked.split(' ')[0]}`, ctx, st)
          } else if (choice === 'Save allow/dictionary to global config') {
            await applySubcommand('save', ctx, st)
          } else if (choice === 'Purge workspace vault') {
            await applySubcommand('purge', ctx, st)
          } else if (choice === 'Reset session overrides') {
            await applySubcommand('reset', ctx, st)
          }
        }
      },
    })
  }
}

export default createAgentveilExtension()
