/**
 * DeepSeek Harness (dsh) plugin: privacy-proxy provider routes, automatic upstream
 * wrapping, live schemastery Config + HMR, `/agentveil` command, and subagent monitoring.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { dirname, join, basename, resolve } from 'node:path'
import { createDebugLog, createWireTrace, debugEnabled, errorInfo, memorySnapshot, preview } from './debug.ts'
import z from '@deepseek-ai/schemastery'
import type { GenerateOptions, LlmRuntime, StreamChunk } from '@deepseek-ai/dsh-llm'
import {
  AGENTVEIL_HOME,
  BLOCKED_IMAGE_PLACEHOLDER,
  collectImageKeys,
  collectStrings,
  configPath,
  createTrustPolicy,
  DEFAULT_ASK_TIMEOUT_MS,
  DetectorFailureError,
  evaluateToolCall,
  ExitCodeMonitor,
  extractExitCode,
  FileVaultStore,
  findReferencedSessionScripts,
  formatOverlaySummary,
  imageBlockKey,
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
  type CustomRuleConfig,
  type DetectionMode,
  type DetectorFailurePolicy,
  type DictionaryTerm,
  type ExternalToolPolicy,
  type GuardDecision,
  type Redactor,
  type SessionOverlay,
  type StreamRestorer,
  type VaultEncryptionMode,
  createMemoryDetectionCache,
  detectionCachePath,
  openDetectionCache,
  type DetectionCache,
} from '@psychoscales/agentveil'

export interface Config extends AgentveilConfig {
  /** Comma/newline separated dictionary terms (`term` or `term:KIND`). */
  dictionaryText?: string
  /** Comma/newline separated exact values never redacted. */
  allowText?: string
  /** Comma/newline separated rule names or kinds to disable. */
  disabledRulesText?: string
  /** Read shared settings from this file instead of `~/.agentveil/config.json`. */
  configPath?: string
  /** Vault scope. Defaults to the dsh process working directory. */
  workspace?: string
  /** Developer debug log at ~/.agentveil/logs/dsh-debug.jsonl (also `AGENTVEIL_DEBUG=1`). Off in releases. */
  debug?: boolean
}

export interface VolatileLike<T> {
  get(): T
}

export type RuntimeConfigInput = {
  [K in keyof Config]?: Config[K] | VolatileLike<Config[K]>
}

const DictionaryEntrySchema = z.union([
  z.string(),
  z.object({
    term: z.string(),
    kind: z.string(),
    caseInsensitive: z.boolean(),
    aliases: z.array(z.string()).default([]),
  }),
])

const CustomRuleSchema = z.object({
  name: z.string().default(''),
  pattern: z.string(),
  kind: z.string().default('CUSTOM'),
  caseInsensitive: z.boolean().default(false),
  group: z.number().default(0),
  priority: z.number().default(10),
})

export const Config = z.object({
  detectorModel: z.string().default('').volatile(),
  dictionaryText: z.string().default('').volatile(),
  allowText: z.string().default('').volatile(),
  disabledRulesText: z.string().default('').volatile(),
  configPath: z.string().default('').volatile(),
  workspace: z.string().default('').volatile(),
  vaultDir: z.string().default('').volatile(),
  trusted: z.array(z.string()).default([]).volatile(),
  allow: z.array(z.string()).default([]).volatile(),
  disabledRules: z.array(z.string()).default([]).volatile(),
  detectorInstructions: z.string().default('').volatile(),
  dictionary: z.array(DictionaryEntrySchema).default([]).volatile(),
  customRules: z.array(CustomRuleSchema).default([]).volatile(),
  blockUnknownPlaceholders: z.boolean().default(true).volatile(),
  toolReview: z.boolean().default(false).volatile(),
  askTimeoutMs: z.number().min(0).default(DEFAULT_ASK_TIMEOUT_MS).volatile(),
  onDetectorFailure: z
    .union([z.const('fallback-rules'), z.const('ask'), z.const('block')])
    .default('fallback-rules')
    .volatile(),
  externalToolPolicy: z
    .union([z.const('ask-on-sensitive'), z.const('ask-always'), z.const('allow')])
    .default('ask-on-sensitive')
    .volatile(),
  trustedTools: z.array(z.string()).default([]).volatile(),
  guardedTools: z.array(z.string()).default([]).volatile(),
  persistVault: z.boolean().default(true),
  vaultEncryption: z
    .union([z.const('auto'), z.const('keychain'), z.const('keyfile'), z.const('none')])
    .default('auto'),
  vaultTtlHours: z.number().min(0).default(0),
  persistDetectionCache: z.boolean().default(false),
  debug: z.boolean().default(false),
})

export interface DshAgentModelHandle {
  current?(): { provider: string; model: string } | undefined
  provider?: string
  id?: string
  model?: string
}

export interface DshAgentLike {
  id: string
  status?: string
  model?: DshAgentModelHandle
  options?: { provider?: string; model?: string }
}

export interface DshSubagentRunInfo {
  runId?: string
  provider: string
  parentSessionId: string
  id: string
  local?: boolean
}

export interface DshSubagentRunEndInfo extends DshSubagentRunInfo {
  stopReason?: string
}

export interface DshDescendantEntry {
  id?: string
  childId?: string
  parentId: string
  depth: number
  path?: string
  provider?: string
  mode?: string
  activity?: string
  kind?: string
}

export interface DshCommandInvocation {
  agent: DshAgentLike
  rawInput: string
}

export type DshCommandResult =
  | { readonly kind: 'success'; readonly text?: string }
  | { readonly kind: 'error'; readonly text: string }

export interface DshApprovalService {
  request(req: {
    readonly agent: unknown
    readonly toolName: string
    readonly callId?: string
    readonly reason?: string
    readonly displayReason?: { readonly en: string; readonly [locale: string]: string }
    readonly signal?: AbortSignal
  }): Promise<'allowed-once' | 'rejected' | 'cancelled' | 'unavailable'>
}

interface PluginContext {
  llm: LlmRuntime
  approval?: DshApprovalService
  get?(name: string): unknown
  agents?: {
    list(): DshAgentLike[]
    get(id: string): DshAgentLike | undefined
  }
  subagents?: {
    rootOf(agent: unknown): { id: string }
    namesOf?(agent: unknown): { self: string; parent?: string }
    listDescendants(rootSessionId: string, signal?: AbortSignal): Promise<DshDescendantEntry[]>
  }
  commands?: {
    register(definition: {
      name: string
      description: string
      input?: { readonly hint: string; readonly attachments?: boolean }
      handler: (invocation: DshCommandInvocation) => DshCommandResult | Promise<DshCommandResult>
    }): () => void
  }
  on?(event: string, listener: (...args: any[]) => any, options?: { global?: boolean; prepend?: boolean }): (() => unknown) | void
  webServer?: {
    register(route: {
      kind: 'exact'
      path: string
      handler: (req: IncomingMessageLike, res: ServerResponseLike) => void | Promise<void>
    }): () => void
  }
  inject?(deps: string[], callback: (ctx: PluginContext) => void): unknown
  effect?(fn: () => (() => void) | void): void
  logger?: (name: string) => { warn(...args: unknown[]): void; info(...args: unknown[]): void }
}

export const name = 'agentveil'
export const inject = ['llm']

/** Host route used by the composer control to read and change per-session settings. */
export const SESSION_API_PATH = '/agentveil/session'

/** Wire-safe metadata keys carried on `approval/request.displayReason` for the live Reject countdown. */
export const APPROVAL_TIMEOUT_MS_KEY = 'x-agentveil-timeout-ms'
export const APPROVAL_DEADLINE_MS_KEY = 'x-agentveil-deadline-ms'
export const APPROVAL_BASE_EN_KEY = 'x-agentveil-base-en'
export const APPROVAL_BASE_ZH_KEY = 'x-agentveil-base-zh'

export interface IncomingMessageLike extends AsyncIterable<unknown> {
  method?: string
  url?: string
}

export interface ServerResponseLike {
  writeHead(status: number, headers?: Record<string, string>): unknown
  end(body?: string): unknown
}

async function readJsonBody(req: IncomingMessageLike, maxBytes = 16 * 1024): Promise<unknown> {
  const chunks: Buffer[] = []
  let size = 0
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string)
    size += buf.length
    if (size > maxBytes) throw new Error('request body too large')
    chunks.push(buf)
  }
  const text = Buffer.concat(chunks).toString('utf8')
  return text ? JSON.parse(text) : {}
}

export interface AgentMonitorRow {
  id: string
  parentId?: string
  path?: string
  depth?: number
  status?: string
  provider?: string
  model?: string
  local?: boolean
  protectedRequests: number
  bypassedRequests: number
  lastRequestAt?: number
}

function readVal<T>(value: T | VolatileLike<T> | undefined): T | undefined {
  if (value !== null && typeof value === 'object' && 'get' in value && typeof value.get === 'function') {
    return value.get()
  }
  return value as T | undefined
}

function nonEmpty(s: string | undefined): string | undefined {
  const trimmed = s?.trim()
  return trimmed ? trimmed : undefined
}

export function parseListText(text?: string): string[] {
  if (!text) return []
  return text
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

export function parseDictionaryText(text?: string): Array<string | DictionaryTerm> {
  return parseListText(text).map((entry) => {
    const idx = entry.lastIndexOf(':')
    if (idx > 0) {
      const term = entry.slice(0, idx).trim()
      const kind = entry.slice(idx + 1).trim()
      if (term && /^[A-Z][A-Z0-9]{1,}$/.test(kind)) {
        return { term, kind }
      }
    }
    return entry
  })
}

function readPlainConfig(raw: RuntimeConfigInput): Config {
  return {
    configPath: nonEmpty(readVal(raw.configPath)),
    workspace: nonEmpty(readVal(raw.workspace)),
    vaultDir: nonEmpty(readVal(raw.vaultDir)),
    trusted: readVal(raw.trusted),
    detectorModel: nonEmpty(readVal(raw.detectorModel)),
    detectorInstructions: nonEmpty(readVal(raw.detectorInstructions)),
    dictionary: readVal(raw.dictionary),
    dictionaryText: readVal(raw.dictionaryText),
    customRules: readVal(raw.customRules),
    allow: readVal(raw.allow),
    allowText: readVal(raw.allowText),
    disabledRules: readVal(raw.disabledRules),
    disabledRulesText: readVal(raw.disabledRulesText),
    blockUnknownPlaceholders: readVal(raw.blockUnknownPlaceholders),
    toolReview: readVal(raw.toolReview),
    askTimeoutMs: readVal(raw.askTimeoutMs),
    onDetectorFailure: readVal(raw.onDetectorFailure),
    externalToolPolicy: readVal(raw.externalToolPolicy),
    trustedTools: readVal(raw.trustedTools),
    guardedTools: readVal(raw.guardedTools),
    persistVault: readVal(raw.persistVault),
    vaultEncryption: readVal(raw.vaultEncryption),
    vaultTtlHours: readVal(raw.vaultTtlHours),
    persistDetectionCache: readVal(raw.persistDetectionCache),
    debug: readVal(raw.debug),
  }
}

function isDetectorFailurePolicy(v: unknown): v is DetectorFailurePolicy {
  return v === 'fallback-rules' || v === 'ask' || v === 'block'
}

function normalizeCustomRules(rules: CustomRuleConfig[] | undefined): CustomRuleConfig[] | undefined {
  if (!rules?.length) return undefined
  return rules
    .filter((r) => Boolean(r && typeof r.pattern === 'string' && r.pattern.length > 0))
    .map((r) => ({
      ...(r.name ? { name: r.name } : {}),
      pattern: r.pattern,
      ...(r.kind ? { kind: r.kind } : {}),
      ...(r.caseInsensitive ? { caseInsensitive: true } : {}),
      ...(typeof r.group === 'number' && r.group > 0 ? { group: r.group } : {}),
      ...(typeof r.priority === 'number' ? { priority: r.priority } : {}),
    }))
}

function dedupeStrings(items: Array<string | undefined>): string[] | undefined {
  const out = [...new Set(items.map((s) => s?.trim()).filter((s): s is string => Boolean(s)))]
  return out.length ? out : undefined
}

function extractAgentModel(agent: DshAgentLike): { provider?: string; model?: string } {
  if (agent.model && typeof agent.model.current === 'function') {
    const cur = agent.model.current()
    if (cur) return { provider: cur.provider, model: cur.model }
  }
  if (agent.model && typeof agent.model.provider === 'string') {
    return { provider: agent.model.provider, model: agent.model.id ?? agent.model.model }
  }
  if (agent.options?.provider || agent.options?.model) {
    return { provider: agent.options.provider, model: agent.options.model }
  }
  return {}
}

/** Process-local view of dsh agents, their subagent hierarchy, and privacy traffic. */
export class AgentMonitor {
  private readonly rows = new Map<string, AgentMonitorRow>()

  observeAgent(agent: DshAgentLike): void {
    const row = this.rows.get(agent.id) ?? { id: agent.id, protectedRequests: 0, bypassedRequests: 0 }
    if (agent.status !== undefined) row.status = agent.status
    const { provider, model } = extractAgentModel(agent)
    if (provider !== undefined) row.provider = provider
    if (model !== undefined) row.model = model
    this.rows.set(agent.id, row)
  }

  observeSubagentStart(info: DshSubagentRunInfo): void {
    const row = this.rows.get(info.id) ?? { id: info.id, protectedRequests: 0, bypassedRequests: 0 }
    row.parentId = info.parentSessionId
    row.provider = row.provider ?? info.provider
    if (info.local !== undefined) row.local = info.local
    row.status = 'running'
    this.rows.set(info.id, row)
  }

  observeSubagentEnd(info: DshSubagentRunEndInfo): void {
    const row = this.rows.get(info.id) ?? { id: info.id, protectedRequests: 0, bypassedRequests: 0 }
    row.parentId = row.parentId ?? info.parentSessionId
    if (info.stopReason) row.status = info.stopReason
    this.rows.set(info.id, row)
  }

  observeDescendants(entries: DshDescendantEntry[]): void {
    for (const entry of entries) {
      if (entry.kind === 'diagnostic') continue
      const id = entry.id ?? entry.childId
      if (!id) continue
      const row = this.rows.get(id) ?? { id, protectedRequests: 0, bypassedRequests: 0 }
      row.parentId = entry.parentId
      if (entry.path !== undefined) row.path = entry.path
      row.depth = entry.depth
      row.provider = entry.provider ?? row.provider
      row.status = entry.activity ?? entry.mode ?? row.status
      this.rows.set(id, row)
    }
  }

  observeRequest(sessionId: string | undefined, provider: string, model: string, redacted = true): void {
    if (!sessionId) return
    const row = this.rows.get(sessionId) ?? { id: sessionId, protectedRequests: 0, bypassedRequests: 0 }
    row.provider = provider
    row.model = model
    if (redacted) row.protectedRequests++
    else row.bypassedRequests++
    row.lastRequestAt = Date.now()
    this.rows.set(sessionId, row)
  }

  /** Ordered ancestry from root down to `sessionId` (cycle-safe). */
  parentChain(sessionId: string): string[] {
    const chain: string[] = []
    const seen = new Set<string>()
    let cur: string | undefined = sessionId
    while (cur && !seen.has(cur)) {
      seen.add(cur)
      chain.push(cur)
      cur = this.rows.get(cur)?.parentId
    }
    chain.reverse()
    return chain
  }

  snapshot(): AgentMonitorRow[] {
    return [...this.rows.values()].map((row) => ({ ...row }))
  }

  get(id: string): AgentMonitorRow | undefined {
    const row = this.rows.get(id)
    return row ? { ...row } : undefined
  }

  formatTable(): string {
    const rows = this.snapshot()
    if (!rows.length) return 'No active agents recorded.'
    return rows
      .map((r) => {
        const role = r.path ? `${r.path} (depth=${r.depth ?? '?'})` : r.parentId ? `child of ${r.parentId}` : 'root'
        const counts = `protected=${r.protectedRequests}` + (r.bypassedRequests ? ` unredacted=${r.bypassedRequests}` : '')
        return `- ${r.id} [${role}] status=${r.status ?? '?'} route=${r.provider ?? '?'}/${r.model ?? '?'} ${counts}`
      })
      .join('\n')
  }

  remove(id: string): void {
    this.rows.delete(id)
  }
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

function withOptionalServices<K extends keyof PluginContext>(
  ctx: PluginContext,
  deps: K[],
  setup: (resolved: PluginContext) => void,
): void {
  if (typeof ctx.inject === 'function') {
    ctx.inject(deps as string[], (childCtx) => setup(childCtx))
    return
  }
  if (deps.every((k) => ctx[k] !== undefined)) {
    setup(ctx)
  }
}

/** Content fields that go through full detection (including the detection model when enabled). */
const LLM_CONTENT_FIELDS = ['messages', 'system'] as const
/** Tool schema fields redacted by fast rules/dictionary/vault without invoking the detection model. */
const FAST_CONTENT_FIELDS = ['tools', 'toolHistory'] as const
const CONTENT_FIELDS = [...LLM_CONTENT_FIELDS, ...FAST_CONTENT_FIELDS] as const
const MAX_RESTORED_HASHES = 5_000

export function apply(ctx: PluginContext, raw: RuntimeConfigInput = {}): () => void {
  const log = ctx.logger?.('agentveil')
  const initialPlain = readPlainConfig(raw)
  const dbg = createDebugLog(debugEnabled(initialPlain.debug))
  const wireTrace = createWireTrace()

  const resolveEffectiveConfig = (): Config => {
    const plain = readPlainConfig(raw)
    const fileCfg = loadConfig(plain.configPath)
    const dictionary = [
      ...(fileCfg.dictionary ?? []),
      ...(plain.dictionary ?? []),
      ...parseDictionaryText(plain.dictionaryText),
    ]
    const customRules = normalizeCustomRules([...(fileCfg.customRules ?? []), ...(plain.customRules ?? [])])
    const allow = dedupeStrings([...(fileCfg.allow ?? []), ...(plain.allow ?? []), ...parseListText(plain.allowText)])
    const disabledRules = dedupeStrings([
      ...(fileCfg.disabledRules ?? []),
      ...(plain.disabledRules ?? []),
      ...parseListText(plain.disabledRulesText),
    ])
    const trusted = dedupeStrings([...(fileCfg.trusted ?? []), ...(plain.trusted ?? [])])
    const trustedTools = dedupeStrings([...(fileCfg.trustedTools ?? []), ...(plain.trustedTools ?? [])])
    const guardedTools = dedupeStrings([...(fileCfg.guardedTools ?? []), ...(plain.guardedTools ?? [])])
    const onDetectorFailure: DetectorFailurePolicy =
      plain.onDetectorFailure && plain.onDetectorFailure !== 'fallback-rules'
        ? plain.onDetectorFailure
        : (fileCfg.onDetectorFailure ?? plain.onDetectorFailure ?? 'fallback-rules')
    const externalToolPolicy: ExternalToolPolicy =
      plain.externalToolPolicy && plain.externalToolPolicy !== 'ask-on-sensitive'
        ? plain.externalToolPolicy
        : (fileCfg.externalToolPolicy ?? plain.externalToolPolicy ?? 'ask-on-sensitive')
    const persistVault = plain.persistVault === false ? false : (fileCfg.persistVault ?? plain.persistVault ?? true)
    const vaultEncryption: VaultEncryptionMode =
      plain.vaultEncryption && plain.vaultEncryption !== 'auto'
        ? plain.vaultEncryption
        : (fileCfg.vaultEncryption ?? plain.vaultEncryption ?? 'auto')
    const vaultTtlHours =
      plain.vaultTtlHours !== undefined && plain.vaultTtlHours > 0
        ? plain.vaultTtlHours
        : (fileCfg.vaultTtlHours ?? plain.vaultTtlHours ?? 0)
    return {
      ...fileCfg,
      ...plain,
      detectorModel: plain.detectorModel ?? fileCfg.detectorModel,
      detectorInstructions: plain.detectorInstructions ?? fileCfg.detectorInstructions,
      trusted,
      dictionary: dictionary.length ? dictionary : undefined,
      customRules,
      allow,
      disabledRules,
      trustedTools,
      guardedTools,
      toolReview: plain.toolReview === true ? true : (fileCfg.toolReview ?? plain.toolReview),
      askTimeoutMs:
        plain.askTimeoutMs !== undefined && plain.askTimeoutMs !== DEFAULT_ASK_TIMEOUT_MS
          ? plain.askTimeoutMs
          : (fileCfg.askTimeoutMs ?? plain.askTimeoutMs ?? DEFAULT_ASK_TIMEOUT_MS),
      onDetectorFailure,
      externalToolPolicy,
      persistVault,
      vaultEncryption,
      vaultTtlHours,
      persistDetectionCache:
        plain.persistDetectionCache === true ? true : (fileCfg.persistDetectionCache ?? plain.persistDetectionCache ?? false),
    }
  }

  let effective = resolveEffectiveConfig()
  const store =
    effective.persistVault !== false
      ? new FileVaultStore(effective.workspace ?? process.cwd(), effective.vaultDir, {
          encryption: effective.vaultEncryption,
          ttlHours: effective.vaultTtlHours,
        })
      : undefined
  const vault = store ? store.load() : new Vault()
  const detach = store ? store.attach(vault) : () => {}
  const offVaultDebug = dbg.enabled
    ? vault.onRegister((entry) => dbg('vault/register', { placeholder: entry.placeholder, kind: entry.kind, originalLength: entry.original.length }))
    : () => {}
  let trust = createTrustPolicy(effective)

  const effortCache = new Map<string, string | null>()
  const resolveLowestEffort = async (provider: string, model: string, signal?: AbortSignal): Promise<string | undefined> => {
    const cacheKey = `${provider}/${model}`
    if (effortCache.has(cacheKey)) return effortCache.get(cacheKey) ?? undefined
    const resolveInfo = (ctx.llm as {
      resolveModelInfo?: (p: string, m: string, s?: AbortSignal) => Promise<{ reasoning?: { efforts?: ReadonlyArray<{ id: string }> } }>
    }).resolveModelInfo
    if (typeof resolveInfo !== 'function') {
      effortCache.set(cacheKey, null)
      return undefined
    }
    try {
      const info = await resolveInfo.call(ctx.llm, provider, model, signal)
      const efforts = info?.reasoning?.efforts ?? []
      const picked = efforts.find((e) => e.id === 'off')?.id ?? efforts[0]?.id ?? null
      effortCache.set(cacheKey, picked)
      return picked ?? undefined
    } catch {
      return undefined
    }
  }

  const buildComplete = (modelRef: string | undefined): CompleteFn | undefined => {
    if (!modelRef) return undefined
    const { provider, model } = splitModelRef(modelRef)
    const completeFn: CompleteFn = async (prompt, signal, callOpts?: CompleteOptions) => {
      const started = Date.now()
      const reasoningEffort = callOpts?.disableReasoning === false
        ? undefined
        : await resolveLowestEffort(provider, model, signal)
      dbg('detector/call', {
        model: modelRef,
        reasoningEffort: reasoningEffort ?? null,
        systemChars: callOpts?.system?.length ?? 0,
        promptChars: prompt.length,
      })
      let text = ''
      let reasoningChars = 0
      const request = {
        provider,
        model,
        signal,
        purpose: 'agentveil-redaction',
        temperature: callOpts?.temperature ?? 0,
        ...(callOpts?.system ? { system: callOpts.system } : {}),
        ...(reasoningEffort ? { reasoningEffort } : {}),
        messages: [{ role: 'user', content: [{ type: 'text', text: prompt }] }],
      } as unknown as GenerateOptions
      try {
        for await (const chunk of ctx.llm.stream(request)) {
          if (chunk.type === 'text-delta') text += chunk.text
          else if (chunk.type === 'reasoning-delta') reasoningChars += chunk.text.length
          if (chunk.type === 'finish' && (chunk.reason.kind === 'error' || chunk.reason.kind === 'aborted')) {
            throw new Error(`detection model ${modelRef}: ${chunk.reason.failure.message ?? chunk.reason.kind}`)
          }
        }
      } catch (e) {
        dbg('detector/error', { model: modelRef, ms: Date.now() - started, reasoningChars, ...errorInfo(e) })
        throw e
      }
      // The response lists original values, so only its size is logged.
      dbg('detector/done', { model: modelRef, ms: Date.now() - started, responseChars: text.length, reasoningChars })
      return text
    }
    completeFn.supportsSystemPrompt = true
    return completeFn
  }

  const detectionCache = effective.persistDetectionCache
    ? (openDetectionCache(detectionCachePath(initialPlain.vaultDir), {
        onError: (e) => dbg('detection-cache/error', errorInfo(e)),
      }) ?? createMemoryDetectionCache())
    : createMemoryDetectionCache()
  const makeFactory = () => new SessionRedactorFactory({
    baseConfig: effective,
    vault,
    detectionCache,
    complete: buildComplete(effective.detectorModel),
    completeForModel: (ref) => buildComplete(ref),
    onError: (e) => {
      dbg('detector/fallback-rules', errorInfo(e))
      log?.warn('detection model detection failed, rules only', e)
    },
  })
  let factory = makeFactory()

  const rebuildRuntime = (): void => {
    dbg('config/volatile-update')
    effective = resolveEffectiveConfig()
    trust = createTrustPolicy(effective)
    factory = makeFactory()
  }

  /** Marks requests agentveil itself forwards, so the `llm/stream` interceptor never re-processes them. */
  const forwardedCall = new AsyncLocalStorage<true>()

  const monitor = new AgentMonitor()
  const overlays = new Map<string, SessionOverlay>()
  const disposers: Array<() => void> = []

  const addDisposer = (targetCtx: PluginContext, fn: (() => void) | void): void => {
    if (typeof fn !== 'function') return
    if (typeof targetCtx.effect === 'function') {
      targetCtx.effect(() => fn)
    } else {
      disposers.push(fn)
    }
  }

  /**
   * Last manual session choice (mode + detection model), persisted in the vault dir (or ~/.agentveil).
   * New top-level sessions start from it, like dsh's own model/permission pickers;
   * subagents keep inheriting from their parent instead.
   */
  const sessionDefaultsFile = join(
    initialPlain.vaultDir ? resolve(initialPlain.vaultDir) : AGENTVEIL_HOME,
    'dsh-session-defaults.json',
  )
  interface DshSessionDefaults {
    mode?: DetectionMode
    detectorModel?: string
    toolReview?: boolean
  }
  const loadSessionDefaults = (): DshSessionDefaults => {
    try {
      const data = JSON.parse(readFileSync(sessionDefaultsFile, 'utf8')) as {
        mode?: unknown
        detectorModel?: unknown
        toolReview?: unknown
      }
      return {
        ...(isDetectionMode(data.mode) ? { mode: data.mode } : {}),
        ...(typeof data.detectorModel === 'string' && data.detectorModel ? { detectorModel: data.detectorModel } : {}),
        ...(typeof data.toolReview === 'boolean' ? { toolReview: data.toolReview } : {}),
      }
    } catch {
      return {}
    }
  }
  let sessionDefaults = loadSessionDefaults()
  const saveSessionDefaults = (next: DshSessionDefaults): void => {
    sessionDefaults = next
    try {
      mkdirSync(dirname(sessionDefaultsFile), { recursive: true })
      const tmp = `${sessionDefaultsFile}.${process.pid}.tmp`
      writeFileSync(tmp, JSON.stringify(next, null, 2), { mode: 0o600 })
      renameSync(tmp, sessionDefaultsFile)
    } catch (e) {
      log?.warn('could not persist session defaults', e)
    }
  }
  const seedOverlay = (): SessionOverlay => {
    const seed: SessionOverlay = {}
    if (sessionDefaults.mode) seed.mode = sessionDefaults.mode
    if (sessionDefaults.detectorModel) seed.detectorModel = sessionDefaults.detectorModel
    if (sessionDefaults.toolReview !== undefined) seed.toolReview = sessionDefaults.toolReview
    return seed
  }
  /** Seed a session's overlay from the remembered choice the first time it is seen. */
  const ensureSeeded = (sessionId: string): void => {
    if (!overlays.has(sessionId)) overlays.set(sessionId, seedOverlay())
  }

  /** A model is always selected: fall back to the configured default, then the first available model. */
  const ensureModel = (sessionId: string, models: Array<{ ref: string }>): void => {
    const root = monitor.parentChain(sessionId)[0]!
    ensureSeeded(root)
    if (resolveOverlay(sessionId)?.detectorModel || effective.detectorModel || !models.length) return
    overlays.set(root, { ...overlays.get(root), detectorModel: models[0]!.ref })
  }

  /**
   * Effective overlay for a request. Subagents inherit along the monitor ancestry chain.
   * Requests without a session id (e.g. title generation) get only the remembered defaults,
   * never a session's allow-list.
   */
  const resolveOverlay = (sessionId: string | undefined): SessionOverlay | undefined => {
    if (!sessionId) return seedOverlay()
    let resolved: SessionOverlay | undefined
    const chain = monitor.parentChain(sessionId)
    // Only the root is seeded: a subagent's own (empty) overlay must not mask its parent's choice.
    ensureSeeded(chain[0]!)
    for (const id of chain) {
      resolved = mergeOverlays(resolved, overlays.get(id))
    }
    return resolved
  }

  /**
   * Assistant responses were produced from already-redacted context and restored locally,
   * so we remember their restored leaf strings to skip re-sending them to the detection model.
   */
  const restoredHashes = new Set<string>()
  const hashText = (s: string): string => createHash('sha1').update(s).digest('base64')
  const rememberRestored = (block: unknown): void => {
    for (const s of collectStrings(block)) {
      if (s.length < 2) continue
      const h = hashText(s)
      restoredHashes.delete(h)
      restoredHashes.add(h)
      while (restoredHashes.size > MAX_RESTORED_HASHES) {
        restoredHashes.delete(restoredHashes.values().next().value!)
      }
    }
  }
  const isRestoredText = (s: string): boolean => restoredHashes.has(hashText(s))

  /**
   * Requests agentveil re-issued through `ctx.llm.stream()`. Matched by object/messages identity
   * first (zero serialization), with lazy content-hash fallback if the host clones options.
   */
  interface PendingForward {
    request: GenerateOptions
    messages: unknown
    getFp: () => string
  }
  const forwardedPending: PendingForward[] = []
  const pickFields = <K extends readonly (keyof GenerateOptions)[]>(
    options: GenerateOptions,
    fields: K,
  ): Record<string, unknown> => {
    const out: Record<string, unknown> = {}
    for (const field of fields) if (options[field] !== undefined) out[field] = options[field]
    return out
  }
  const contentOf = (options: GenerateOptions): Record<string, unknown> => pickFields(options, CONTENT_FIELDS)
  const fingerprint = (content: Record<string, unknown>): string => createHash('sha1').update(JSON.stringify(content)).digest('hex')
  const takeForwarded = (options: GenerateOptions): boolean => {
    if (!forwardedPending.length) return false
    const byRef = forwardedPending.findIndex(
      (e) => e.request === options || (options.messages !== undefined && e.messages === options.messages),
    )
    if (byRef >= 0) {
      forwardedPending.splice(byRef, 1)
      return true
    }
    const fp = fingerprint(contentOf(options))
    const byFp = forwardedPending.findIndex((e) => e.getFp() === fp)
    if (byFp >= 0) {
      forwardedPending.splice(byFp, 1)
      return true
    }
    return false
  }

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

  interface GuardSessionState {
    exitCodeMonitor: ExitCodeMonitor
    sessionScripts: Map<string, string>
    askedImageCalls: Set<string>
    approvedImageCalls: Set<string>
    approvedImageKeys: Set<string>
    pendingExitResetCalls: Set<string>
  }

  const sessionGuards = new Map<string, GuardSessionState>()
  const getGuardState = (sessionId: string | undefined): GuardSessionState => {
    const key = sessionId ?? '__global__'
    let st = sessionGuards.get(key)
    if (!st) {
      st = {
        exitCodeMonitor: new ExitCodeMonitor(),
        sessionScripts: new Map(),
        askedImageCalls: new Set(),
        approvedImageCalls: new Set(),
        approvedImageKeys: new Set(),
        pendingExitResetCalls: new Set(),
      }
      sessionGuards.set(key, st)
    }
    return st
  }

  const collectGuardApprovals = (sessionId: string | undefined) => {
    const approvedCallIds = new Set<string>()
    const approvedImageKeys = new Set<string>()
    const ids = sessionId ? [...monitor.parentChain(sessionId), '__global__'] : ['__global__']
    for (const id of ids) {
      const st = sessionGuards.get(id)
      if (!st) continue
      for (const c of st.approvedImageCalls) approvedCallIds.add(c)
      for (const k of st.approvedImageKeys) approvedImageKeys.add(k)
    }
    return { approvedCallIds, approvedImageKeys }
  }

  const collectSessionScripts = (sessionId: string | undefined): Map<string, string> => {
    const combined = new Map<string, string>()
    const ids = sessionId ? monitor.parentChain(sessionId) : ['__global__']
    for (const id of ids) {
      const st = sessionGuards.get(id)
      if (!st) continue
      for (const [k, v] of st.sessionScripts) combined.set(k, v)
    }
    return combined
  }

  const recordSessionScript = (
    st: GuardSessionState,
    args: Record<string, unknown>,
    workspace: string,
  ): void => {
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
      keys.add(resolve(workspace, trimmed))
    } catch {
      // ignore invalid path resolution
    }
    const base = basename(trimmed)
    if (base) keys.add(base)
    for (const k of keys) {
      st.sessionScripts.delete(k)
      st.sessionScripts.set(k, text)
    }
    while (st.sessionScripts.size > MAX_SESSION_SCRIPTS) {
      st.sessionScripts.delete(st.sessionScripts.keys().next().value!)
    }
  }

  const isRecord = (v: unknown): v is Record<string, unknown> => Boolean(v && typeof v === 'object' && !Array.isArray(v))
  const extractTracePlaceholders = (value: unknown): string[] => {
    try {
      const text = JSON.stringify(value)
      return text ? [...new Set(text.match(/__AV_[A-Z][A-Z0-9]*_\d+__/g) ?? [])] : []
    } catch {
      return []
    }
  }
  const createStreamAccumulator = () => {
    let text = ''
    let reasoning = ''
    const calls = new Map<number, { id?: string; name: string; arguments: string }>()
    const blocks: unknown[] = []
    return {
      push(chunk: StreamChunk) {
        if (chunk.type === 'text-delta') text += chunk.text
        else if (chunk.type === 'reasoning-delta') reasoning += chunk.text
        else if (chunk.type === 'tool-call-delta') {
          const cur = calls.get(chunk.index) ?? { id: chunk.id, name: chunk.name ?? '', arguments: '' }
          if (chunk.name && !cur.name) cur.name = chunk.name
          cur.arguments += chunk.argumentsDelta
          calls.set(chunk.index, cur)
        } else if (chunk.type === 'block-end') {
          blocks.push(chunk.block)
        }
      },
      snapshot() {
        return { text, reasoning, toolCalls: [...calls.values()], blocks }
      },
    }
  }

  const resolveAskTimeoutMs = (): number => {
    const n = effective.askTimeoutMs
    return typeof n === 'number' && Number.isFinite(n) && n >= 0 ? n : DEFAULT_ASK_TIMEOUT_MS
  }

  const requestApprovalWithTimeout = async (
    agent: DshAgentLike,
    toolName: string,
    callId: string | undefined,
    reason: { zh: string; en: string },
    execSignal?: AbortSignal,
  ): Promise<{ outcome: 'allowed-once' | 'rejected' | 'cancelled' | 'unavailable'; timedOut: boolean; secs: number } | undefined> => {
    const timeoutMs = resolveAskTimeoutMs()
    const approvalService = (ctx.get?.('approval') ?? ctx.approval) as DshApprovalService | undefined
    if (!approvalService || typeof approvalService.request !== 'function' || timeoutMs <= 0) {
      return undefined
    }
    const secs = Math.max(1, Math.ceil(timeoutMs / 1000))
    const enReason = `${reason.en} (auto-denies in ${secs}s if unanswered)`
    const zhReason = `${reason.zh}（${secs}秒内未确认将自动拒绝）`
    const deadlineMs = Date.now() + timeoutMs
    const timeoutCtrl = new AbortController()
    let timedOut = false
    const timer = setTimeout(() => {
      timedOut = true
      timeoutCtrl.abort(new Error('approval timed out'))
    }, timeoutMs)
    timer.unref?.()
    const signal = execSignal ? AbortSignal.any([execSignal, timeoutCtrl.signal]) : timeoutCtrl.signal
    try {
      const outcome = await approvalService.request({
        agent,
        toolName,
        callId,
        reason: enReason,
        displayReason: {
          zh: zhReason,
          en: enReason,
          [APPROVAL_TIMEOUT_MS_KEY]: String(timeoutMs),
          [APPROVAL_DEADLINE_MS_KEY]: String(deadlineMs),
          [APPROVAL_BASE_EN_KEY]: reason.en,
          [APPROVAL_BASE_ZH_KEY]: reason.zh,
        },
        signal,
      })
      return { outcome, timedOut, secs }
    } catch {
      return { outcome: 'rejected', timedOut, secs }
    } finally {
      clearTimeout(timer)
    }
  }

  let requestSeq = 0
  let guardSeq = 0
  async function* intercept(
    options: GenerateOptions,
    overlay: SessionOverlay,
    next: () => AsyncIterable<StreamChunk>,
  ): AsyncIterable<StreamChunk> {
    const req = ++requestSeq
    const started = Date.now()
    const redactor = factory.forOverlay(overlay)
    const sessionCfg = mergeSessionConfig(effective, overlay)
    const failurePolicy = sessionCfg.onDetectorFailure ?? 'fallback-rules'
    monitor.observeRequest(options.sessionId, options.provider, options.model, true)
    let scrubbedMessages: unknown = options.messages
    let imagesScrubbed = false
    if (Array.isArray(options.messages)) {
      const approvals = collectGuardApprovals(options.sessionId)
      const scrubRes = scrubUnapprovedToolImages(
        options.messages as unknown as Array<Record<string, unknown>>,
        approvals,
      )
      if (scrubRes.changed) {
        scrubbedMessages = scrubRes.messages
        imagesScrubbed = true
        dbg('request/scrubbed-tool-images', { req, sessionId: options.sessionId })
      }
    }
    const llmSource: GenerateOptions = imagesScrubbed ? ({ ...options, messages: scrubbedMessages } as GenerateOptions) : options
    const llmContent = pickFields(llmSource, LLM_CONTENT_FIELDS)
    const fastContent = pickFields(options, FAST_CONTENT_FIELDS)
    const vaultBefore = vault.size
    let redactedLlm: Record<string, unknown> = {}
    let llmChanged = false
    let llmIncomplete = false
    let detectorErrors: unknown[] = []
    let redactedFast: Record<string, unknown> = {}
    let fastChanged = false
    try {
      if (Object.keys(llmContent).length) {
        const res = await redactor.redactDeepWithStatus(llmContent, {
          signal: options.signal,
          skipLlm: isRestoredText,
          onDetectorFailure: failurePolicy,
        })
        redactedLlm = res.value
        llmChanged = res.changed || imagesScrubbed
        llmIncomplete = res.incomplete
        detectorErrors = res.detectorErrors
      }
      if (Object.keys(fastContent).length) {
        const fastRedactor = overlay.mode === 'model' ? factory.forOverlay({ ...overlay, mode: 'rules' }) : redactor
        const res = await fastRedactor.redactDeepWithStatus(fastContent, { signal: options.signal })
        redactedFast = res.value
        fastChanged = res.changed
      }
    } catch (e) {
      dbg('request/redact-error', { req, sessionId: options.sessionId, ms: Date.now() - started, ...errorInfo(e) })
      throw e
    }
    if (llmIncomplete && failurePolicy === 'ask') {
      const agent = options.sessionId ? agentsService?.get(options.sessionId) : undefined
      const approvalRes = agent
        ? await requestApprovalWithTimeout(
            agent,
            'agentveil:detector',
            undefined,
            {
              zh: '本地检测模型调用失败或超时，若继续仅按规则脱敏可能存在语义信息漏检风险，是否允许继续发送？',
              en: 'Detection model failed or timed out; continuing with rules-only redaction risks semantic leakage. Allow request?',
            },
            options.signal,
          )
        : undefined
      if (!approvalRes || approvalRes.outcome !== 'allowed-once') {
        dbg('request/detector-ask-denied', { req, sessionId: options.sessionId, outcome: approvalRes?.outcome ?? 'unavailable' })
        throw new DetectorFailureError(1, detectorErrors)
      }
      dbg('request/detector-ask-allowed', { req, sessionId: options.sessionId })
    }
    const redacted = { ...redactedLlm, ...redactedFast }
    const changed = llmChanged || fastChanged
    if (wireTrace.enabled) {
      const tracePayload = changed ? redacted : { ...llmContent, ...fastContent }
      wireTrace.write(`dsh-req-${String(req).padStart(4, '0')}.json`, {
        t: new Date().toISOString(),
        req,
        sessionId: options.sessionId ?? null,
        provider: options.provider,
        model: options.model,
        mode: overlay.mode ?? null,
        changed,
        imagesScrubbed,
        vaultSize: vault.size,
        placeholders: extractTracePlaceholders(tracePayload),
        payload: tracePayload,
      })
    }
    if (dbg.enabled) {
      const wire = JSON.stringify(redacted)
      const placeholders = wire.match(/__AV_[A-Z][A-Z0-9]*_\d+__/g) ?? []
      dbg('request/redacted', {
        req,
        sessionId: options.sessionId,
        provider: options.provider,
        model: options.model,
        mode: overlay.mode,
        detectorModel: overlay.mode === 'model' ? (overlay.detectorModel ?? effective.detectorModel ?? null) : null,
        redactMs: Date.now() - started,
        messages: Array.isArray(options.messages) ? options.messages.length : undefined,
        vaultNew: vault.size - vaultBefore,
        vaultSize: vault.size,
        placeholders: placeholders.length,
        distinctPlaceholders: new Set(placeholders).size,
        wire: preview(redacted),
      })
    }
    // Idempotent: nothing changed → pass through without re-entering `ctx.llm.stream`.
    if (!changed) {
      dbg('request/unchanged', { req, sessionId: options.sessionId })
      if (!wireTrace.enabled) {
        return yield* next()
      }
      const rawAcc = createStreamAccumulator()
      try {
        for await (const chunk of next()) {
          rawAcc.push(chunk)
          yield chunk
        }
      } finally {
        const raw = rawAcc.snapshot()
        wireTrace.write(`dsh-res-${String(req).padStart(4, '0')}.json`, {
          t: new Date().toISOString(),
          req,
          sessionId: options.sessionId ?? null,
          provider: options.provider,
          model: options.model,
          raw: { ...raw, placeholders: extractTracePlaceholders(raw) },
          restored: raw,
        })
      }
      return
    }
    const forwardedRequest = { ...options, ...redacted } as GenerateOptions
    let cachedFp: string | undefined
    const pendingEntry: PendingForward = {
      request: forwardedRequest,
      messages: redacted.messages,
      getFp: () => (cachedFp ??= fingerprint(contentOf(forwardedRequest))),
    }
    forwardedPending.push(pendingEntry)
    const release = () => {
      const idx = forwardedPending.indexOf(pendingEntry)
      if (idx >= 0) forwardedPending.splice(idx, 1)
    }
    const upstream = forwardedCall.run(true, () => ctx.llm.stream(forwardedRequest))
    if (!dbg.enabled && !wireTrace.enabled) {
      try {
        return yield* restoreChunks(upstream, redactor, rememberRestored)
      } finally {
        release()
      }
    }
    const counts: Record<string, number> = {}
    let finish: unknown
    const rawAcc = wireTrace.enabled ? createStreamAccumulator() : undefined
    const restoredAcc = wireTrace.enabled ? createStreamAccumulator() : undefined
    const hooks = wireTrace.enabled
      ? {
          onRawChunk: (chunk: StreamChunk) => rawAcc!.push(chunk),
          onRestoredChunk: (chunk: StreamChunk) => restoredAcc!.push(chunk),
        }
      : undefined
    let completed = false
    let errored = false
    try {
      for await (const chunk of restoreChunks(upstream, redactor, rememberRestored, hooks)) {
        if (dbg.enabled) {
          counts[chunk.type] = (counts[chunk.type] ?? 0) + 1
          if (chunk.type === 'finish') finish = chunk.reason.kind
        }
        yield chunk
      }
      completed = true
      if (dbg.enabled) {
        dbg('request/done', { req, sessionId: options.sessionId, totalMs: Date.now() - started, chunks: counts, finish })
      }
    } catch (e) {
      errored = true
      if (dbg.enabled) {
        dbg('request/stream-error', { req, sessionId: options.sessionId, totalMs: Date.now() - started, chunks: counts, ...errorInfo(e) })
      }
      throw e
    } finally {
      if (dbg.enabled && !completed && !errored) {
        dbg('request/aborted', { req, sessionId: options.sessionId, totalMs: Date.now() - started, chunks: counts, finish })
      }
      release()
      if (wireTrace.enabled) {
        const raw = rawAcc!.snapshot()
        wireTrace.write(`dsh-res-${String(req).padStart(4, '0')}.json`, {
          t: new Date().toISOString(),
          req,
          sessionId: options.sessionId ?? null,
          provider: options.provider,
          model: options.model,
          raw: { ...raw, placeholders: extractTracePlaceholders(raw) },
          restored: restoredAcc!.snapshot(),
        })
      }
    }
  }

  let agentsService: PluginContext['agents']

  const sessionRoute = (sessionId: string): string | undefined => {
    const agent = agentsService?.get(sessionId)
    if (agent) monitor.observeAgent(agent)
    return monitor.get(sessionId)?.provider
  }

  const prefetchForSession = (sessionId: string | undefined, value: unknown, reason: string): void => {
    if (!sessionId || !value) return
    const overlay = resolveOverlay(sessionId)
    const mode = resolveDetectionMode(effective, overlay, true)
    if (mode !== 'model') return
    if (!monitor.get(sessionId)) sessionRoute(sessionId)
    const row = monitor.get(sessionId)
    if (row?.provider && row?.model && trust.isTrusted(row.provider, row.model)) return
    const merged = mergeSessionConfig(effective, { ...overlay, mode: 'model' })
    if (!merged.detectorModel) return
    dbg('prefetch/start', { sessionId, reason, detectorModel: merged.detectorModel })
    void factory
      .forOverlay({ ...overlay, mode: 'model' })
      .prefetchDeep(value, { skipLlm: isRestoredText })
      .catch((e) => dbg('prefetch/error', { sessionId, reason, ...errorInfo(e) }))
  }

  if (ctx.on) {
    addDisposer(ctx, ctx.on('loader/volatile-update', () => rebuildRuntime()))
    addDisposer(ctx, ctx.on('llm/adapters-updated', () => effortCache.clear()))
    addDisposer(ctx, ctx.on('llm/models-updated', () => effortCache.clear()))
    addDisposer(ctx, ctx.on('session/event', (
      session: { id?: string; deriveEventMessage?: (e: unknown) => unknown },
      event: { type?: string; data?: { message?: unknown } },
    ) => {
      const type = event?.type
      if (type !== 'tool/result' && type !== 'user/message' && type !== 'system/message') return
      const msg = typeof session?.deriveEventMessage === 'function'
        ? session.deriveEventMessage(event)
        : (type === 'user/message' ? event.data : event.data?.message)
      if (msg) prefetchForSession(session?.id, msg, type)
    }, { global: true }))
    addDisposer(ctx, ctx.on('llm/stream', (options: GenerateOptions, next: () => AsyncIterable<StreamChunk>) => {
      if (forwardedCall.getStore()) return next()
      const purpose = (options as { purpose?: string }).purpose
      const base = { sessionId: options.sessionId ?? null, provider: options.provider, model: options.model, purpose }
      if (purpose === 'agentveil-redaction') return next()
      if (takeForwarded(options)) {
        dbg('request/skip', { ...base, reason: 'forwarded' })
        return next()
      }
      if (trust.isTrusted(options.provider, options.model)) {
        dbg('request/skip', { ...base, reason: 'trusted' })
        return next()
      }
      const overlay = resolveOverlay(options.sessionId)
      // Fail closed: with no choice made yet, the default is rules (or model when configured), not off.
      const mode = resolveDetectionMode(effective, overlay, true)
      if (dbg.enabled) {
        dbg('request/decide', {
          ...base,
          chain: options.sessionId ? monitor.parentChain(options.sessionId) : null,
          mode,
          overlay: overlay ? { mode: overlay.mode, detectorModel: overlay.detectorModel, extraAllow: overlay.extraAllow?.length, extraDictionary: overlay.extraDictionary?.length } : null,
        })
      }
      if (mode === 'off') {
        monitor.observeRequest(options.sessionId, options.provider, options.model, false)
        return next()
      }
      return intercept(options, { ...overlay, mode }, next)
    }, { global: true }))

    interface DshExec {
      callId: string
      rootCallId?: string
      name: string
      arguments?: unknown
      agent?: DshAgentLike & { session?: { id?: string; deriveMessages?: () => unknown[] } }
      signal?: AbortSignal
    }
    interface DshExecResult {
      isError?: boolean
      value?: unknown
      content?: unknown
      error?: unknown
    }
    const execSessionId = (exec: DshExec): string | undefined => exec.agent?.session?.id ?? exec.agent?.id

    const askWithDownstream = async (
      exec: DshExec,
      next: () => Promise<Record<string, unknown>>,
      decision: Extract<GuardDecision, { decision: 'ask' }>,
      onAllowed?: () => void,
    ): Promise<Record<string, unknown>> => {
      const downstream = await next()
      if (downstream.kind !== 'allow') return downstream

      const timeoutMs = resolveAskTimeoutMs()
      const secs = timeoutMs > 0 ? Math.max(1, Math.ceil(timeoutMs / 1000)) : 0
      const enReason = timeoutMs > 0 ? `${decision.reason.en} (auto-denies in ${secs}s if unanswered)` : decision.reason.en
      const zhReason = timeoutMs > 0 ? `${decision.reason.zh}（${secs}秒内未确认将自动拒绝）` : decision.reason.zh

      const approvalRes = exec.agent
        ? await requestApprovalWithTimeout(exec.agent, exec.name, exec.callId, decision.reason, exec.signal)
        : undefined
      if (approvalRes) {
        if (approvalRes.outcome === 'allowed-once') {
          onAllowed?.()
          return { kind: 'allow' }
        }
        if (approvalRes.timedOut && !exec.signal?.aborted) {
          dbg('guard/ask-timeout', { sessionId: execSessionId(exec), tool: exec.name, code: decision.code, timeoutMs })
          return { kind: 'deny', reason: `${decision.reason.en} (auto-denied after ${approvalRes.secs}s without confirmation)` }
        }
        if (approvalRes.outcome === 'cancelled' && exec.signal?.aborted) {
          return { kind: 'cancel' }
        }
        return { kind: 'deny', reason: decision.reason.en }
      }

      onAllowed?.()
      return {
        kind: 'ask',
        reason: enReason,
        displayReason: { zh: zhReason, en: enReason },
      }
    }

    addDisposer(
      ctx,
      ctx.on(
        'tools/pre-execute',
        async (exec: DshExec, next: () => Promise<Record<string, unknown>>) => {
          const sessionId = execSessionId(exec)
          const overlay = resolveOverlay(sessionId)
          const mode = resolveDetectionMode(effective, overlay, true)
          const merged = mergeSessionConfig(effective, overlay)
          const st = getGuardState(sessionId)
          const args = isRecord(exec.arguments) ? exec.arguments : {}
          const workspace = effective.workspace ?? process.cwd()
          const scripts = collectSessionScripts(sessionId)

          const decision = evaluateToolCall({
            toolName: exec.name,
            args,
            vault,
            blockUnknownPlaceholders: merged.blockUnknownPlaceholders,
            exitCodeTripped: st.exitCodeMonitor.isTripped(),
            exitCodeDetail: st.exitCodeMonitor.detailReason(),
            sessionScripts: scripts,
            vaultPaths: store ? [store.path] : undefined,
            cwd: workspace,
            externalToolPolicy: merged.externalToolPolicy,
            trustedTools: merged.trustedTools,
            guardedTools: merged.guardedTools,
          })

          const traceGuard = async (decisionRecord: GuardDecision, extra: Record<string, unknown> = {}) => {
            if (!wireTrace.enabled) return
            const argsRedacted = await factory.forOverlay({ ...overlay, mode: 'rules' }).redactDeep(args)
            wireTrace.write(`dsh-guard-${String(++guardSeq).padStart(4, '0')}.json`, {
              t: new Date().toISOString(),
              seq: guardSeq,
              sessionId: sessionId ?? null,
              callId: exec.callId,
              tool: exec.name,
              mode,
              argsRedacted,
              decision: decisionRecord,
              ...extra,
            })
          }

          if (mode === 'off' && decision.decision !== 'deny') {
            await traceGuard(decision, { bypassed: true })
            return next()
          }
          if (decision.decision === 'deny') {
            dbg('guard/deny', { sessionId, tool: exec.name, code: decision.code })
            await traceGuard(decision)
            return { kind: 'deny', reason: decision.reason.en }
          }
          if (decision.decision === 'ask') {
            dbg('guard/ask', { sessionId, tool: exec.name, code: decision.code })
            await traceGuard(decision)
            return askWithDownstream(exec, next, decision, () => {
              if (decision.code === 'AGENTVEIL_IMAGE_READ') st.askedImageCalls.add(exec.callId)
              if (decision.code === 'AGENTVEIL_EXIT_CODE_ANOMALY') st.pendingExitResetCalls.add(exec.callId)
            })
          }
          if (decision.decision === 'review' && merged.toolReview === true) {
            const reviewModelRef = overlay?.detectorModel ?? merged.detectorModel ?? effective.detectorModel
            const reviewComplete = buildComplete(reviewModelRef)
            if (!reviewComplete) {
              const unavailable: GuardDecision = {
                decision: 'ask',
                code: 'AGENTVEIL_REVIEW_UNAVAILABLE',
                reason: {
                  zh: '已开启指令审查但未配置检测模型，请确认是否允许执行该命令。',
                  en: 'Tool privacy review is enabled without a detection model configured; confirm before executing.',
                },
              }
              await traceGuard(unavailable)
              return askWithDownstream(exec, next, unavailable)
            }
            const cmdStr = typeof args.command === 'string' ? args.command : typeof args.cmd === 'string' ? args.cmd : ''
            const referencedScripts = findReferencedSessionScripts(cmdStr, scripts, workspace)
            const rawMsgs = typeof exec.agent?.session?.deriveMessages === 'function'
              ? exec.agent.session.deriveMessages()
              : []
            const recentRaw = rawMsgs
              .slice(-6)
              .map((m) => {
                const msg = m as { role?: unknown; content?: unknown }
                const role = typeof msg.role === 'string' ? msg.role : 'unknown'
                const text = collectStrings(msg.content ?? '').join(' ').trim()
                return text ? { role, text } : undefined
              })
              .filter((x): x is { role: string; text: string } => Boolean(x))
            const rulesRedactor = factory.forOverlay({ ...overlay, mode: 'rules' })
            const recentContext = recentRaw.length ? await rulesRedactor.redactDeep(recentRaw) : []

            const reviewed = await reviewToolCallWithModel({
              toolName: exec.name,
              args,
              recentContext,
              scriptContents: referencedScripts,
              complete: reviewComplete,
              supportsSystemPrompt: reviewComplete.supportsSystemPrompt,
            })
            if (dbg.enabled) {
              const rawReason = 'reason' in reviewed && reviewed.reason?.en ? reviewed.reason.en : undefined
              const redactedReason = rawReason ? (await rulesRedactor.redact(rawReason)).slice(0, 300) : undefined
              const redactedScripts = referencedScripts.length
                ? await rulesRedactor.redactDeep(referencedScripts.map((s) => s.path))
                : undefined
              dbg('guard/model-review', {
                sessionId,
                tool: exec.name,
                model: reviewModelRef,
                decision: reviewed.decision,
                ...(redactedReason ? { reason: redactedReason } : {}),
                ...(redactedScripts ? { scripts: redactedScripts } : {}),
              })
            }
            await traceGuard(decision, { recentContext, reviewed })
            if (reviewed.decision === 'deny') {
              return { kind: 'deny', reason: reviewed.reason.en }
            }
            if (reviewed.decision === 'ask') {
              return askWithDownstream(exec, next, reviewed)
            }
            return next()
          }
          await traceGuard(decision)
          return next()
        },
        { global: true, prepend: true },
      ),
    )

    addDisposer(
      ctx,
      ctx.on(
        'tools/post-execute',
        async (exec: DshExec, result: Readonly<DshExecResult>, next: () => Promise<Record<string, unknown>>) => {
          const sessionId = execSessionId(exec)
          const st = getGuardState(sessionId)
          const toolLower = exec.name.trim().toLowerCase()
          const workspace = effective.workspace ?? process.cwd()

          if (st.askedImageCalls.delete(exec.callId) && !result?.isError) {
            st.approvedImageCalls.add(exec.callId)
            for (const key of collectImageKeys(result?.content)) st.approvedImageKeys.add(key)
            const val = result?.value
            if (val && typeof val === 'object') {
              for (const key of collectImageKeys((val as { content?: unknown }).content)) st.approvedImageKeys.add(key)
              const k = imageBlockKey(val)
              if (k) st.approvedImageKeys.add(k)
            }
          }

          if (WRITE_EDIT_TOOLS.has(toolLower) && !result?.isError && isRecord(exec.arguments)) {
            recordSessionScript(st, exec.arguments, workspace)
          }

          if (isShellTool(exec.name)) {
            if (st.pendingExitResetCalls.delete(exec.callId)) {
              st.exitCodeMonitor.reset()
            }
            const exitCode = extractExitCode(result)
            const tripped = st.exitCodeMonitor.record(exitCode)
            if (tripped) {
              dbg('guard/exit-code-tripped', {
                sessionId,
                exitCode,
                anomalies: st.exitCodeMonitor.recentAnomalies(),
              })
            }
          }
          return next()
        },
        { global: true },
      ),
    )
  }

  // ---- per-session state shared by /agentveil and the composer control ----

  const listModels = async (): Promise<Array<{ ref: string; provider: string; providerName: string; model: string; name: string }>> => {
    const providers = ctx.llm.listProviders()
    const settled = await Promise.allSettled(providers.map((p) => ctx.llm.listModels(p.id)))
    const out: Array<{ ref: string; provider: string; providerName: string; model: string; name: string }> = []
    settled.forEach((result, i) => {
      if (result.status !== 'fulfilled') return
      const p = providers[i]!
      for (const m of result.value) {
        out.push({ ref: `${p.id}/${m.id}`, provider: p.id, providerName: p.name ?? p.id, model: m.id, name: m.name ?? m.id })
      }
    })
    return out
  }

  const describeSession = (sessionId: string) => {
    ensureSeeded(monitor.parentChain(sessionId)[0]!)
    const overlay = resolveOverlay(sessionId)
    const route = sessionRoute(sessionId)
    const mode = resolveDetectionMode(effective, overlay, true)
    const merged = mergeSessionConfig(effective, mode === 'model' ? { ...overlay, mode: 'model' } : overlay)
    return {
      sessionId,
      mode,
      explicitMode: overlays.get(sessionId)?.mode ?? null,
      route: route ?? null,
      detectorModel: overlay?.detectorModel ?? null,
      effectiveDetectorModel: mode === 'model' ? (merged.detectorModel ?? null) : null,
      defaultDetectorModel: effective.detectorModel ?? null,
      toolReview: merged.toolReview ?? false,
      onDetectorFailure: merged.onDetectorFailure ?? 'fallback-rules',
      vaultSize: vault.size,
    }
  }

  /** Apply a session update; returns an error message when the input is invalid. */
  const updateSession = (
    sessionId: string,
    update: { mode?: unknown; detectorModel?: unknown; toolReview?: unknown },
  ): string | undefined => {
    ensureSeeded(monitor.parentChain(sessionId)[0]!)
    const overlay = { ...(overlays.get(sessionId) ?? {}) }
    if (update.mode !== undefined) {
      if (!isDetectionMode(update.mode)) return `invalid mode: ${String(update.mode)} (expected off | rules | model)`
      overlay.mode = update.mode
      delete overlay.bypass
      delete overlay.disableDetectorModel
    }
    if (update.detectorModel !== undefined) {
      if (typeof update.detectorModel === 'string' && update.detectorModel.trim()) {
        const ref = update.detectorModel.trim()
        try {
          splitModelRef(ref)
        } catch {
          return `detection model must be "provider/model", got "${ref}"`
        }
        overlay.detectorModel = ref
      } else {
        return 'detectorModel must be a non-empty "provider/model" string'
      }
    }
    if (update.toolReview !== undefined) {
      if (typeof update.toolReview !== 'boolean') {
        return `invalid toolReview: ${String(update.toolReview)} (expected boolean)`
      }
      overlay.toolReview = update.toolReview
    }
    if (overlay.mode === 'model' && !overlay.detectorModel && !effective.detectorModel) {
      return 'mode "model" needs a detection model: pick one or configure a default'
    }
    overlays.set(sessionId, overlay)
    // Remember the manual choice for new sessions.
    const next = { ...sessionDefaults }
    if (update.mode !== undefined) next.mode = overlay.mode
    if (update.detectorModel !== undefined) {
      next.detectorModel = overlay.detectorModel
    }
    if (update.toolReview !== undefined) {
      next.toolReview = overlay.toolReview
    }
    saveSessionDefaults(next)
    dbg('session/update', { sessionId, update, overlay: { mode: overlay.mode, detectorModel: overlay.detectorModel, toolReview: overlay.toolReview }, defaults: next })
    return undefined
  }

  withOptionalServices(ctx, ['webServer'], (webCtx) => {
    if (!webCtx.webServer) return
    const send = (res: ServerResponseLike, status: number, payload: unknown) => {
      res.writeHead(status, { 'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8' })
      res.end(JSON.stringify(payload))
    }
    const dispose = webCtx.webServer.register({
      kind: 'exact',
      path: SESSION_API_PATH,
      handler: async (req, res) => {
        dbg('http/session', { method: req.method, url: req.url })
        try {
          if (req.method === 'GET') {
            const sessionId = new URL(req.url ?? '/', 'http://localhost').searchParams.get('sessionId')
            if (!sessionId) return send(res, 400, { error: 'sessionId is required' })
            const models = await listModels()
            ensureModel(sessionId, models)
            return send(res, 200, { ...describeSession(sessionId), models })
          }
          if (req.method === 'POST') {
            const body = (await readJsonBody(req)) as {
              sessionId?: unknown
              mode?: unknown
              detectorModel?: unknown
              toolReview?: unknown
            }
            if (typeof body.sessionId !== 'string' || !body.sessionId) return send(res, 400, { error: 'sessionId is required' })
            const models = await listModels()
            ensureModel(body.sessionId, models)
            const error = updateSession(body.sessionId, body)
            if (error) {
              dbg('http/session-rejected', { body, error })
              return send(res, 400, { error })
            }
            return send(res, 200, { ...describeSession(body.sessionId), models })
          }
          res.writeHead(405, { allow: 'GET, POST' })
          res.end()
        } catch (e) {
          dbg('http/session-error', errorInfo(e))
          send(res, 500, { error: e instanceof Error ? e.message : String(e) })
        }
      },
    })
    addDisposer(webCtx, dispose)
  })

  withOptionalServices(ctx, ['agents'], (agentCtx) => {
    agentsService = agentCtx.agents
    for (const agent of agentCtx.agents?.list() ?? []) monitor.observeAgent(agent)
    if (agentCtx.on) {
      addDisposer(agentCtx, agentCtx.on('agent/created', (payload) => {
        dbg('agent/created', { id: payload.agent?.id })
        monitor.observeAgent(payload.agent)
        queueMicrotask(() => {
          const session = (payload.agent as { session?: { deriveMessages?: () => unknown[] } })?.session
          const msgs = typeof session?.deriveMessages === 'function' ? session.deriveMessages() : undefined
          if (msgs?.length) prefetchForSession(payload.agent?.id, msgs, 'agent/created')
        })
      }))
      addDisposer(agentCtx, agentCtx.on('agent/status', (payload) => {
        monitor.observeAgent(payload.agent)
      }))
      addDisposer(agentCtx, agentCtx.on('agent/disposed', (payload) => {
        dbg('agent/disposed', { id: payload.agent?.id })
        monitor.remove(payload.agent.id)
        overlays.delete(payload.agent.id)
        sessionGuards.delete(payload.agent.id)
      }))
      addDisposer(agentCtx, agentCtx.on('session/disposed', (session) => {
        if (session?.id) {
          overlays.delete(session.id)
          sessionGuards.delete(session.id)
        }
      }))
    }
  })

  withOptionalServices(ctx, ['agents', 'subagents'], (subCtx) => {
    if (!subCtx.on || !subCtx.subagents) return
    const refreshTree = (parentSessionId: string) => {
      const parentAgent = subCtx.agents?.get(parentSessionId)
      let rootId = parentSessionId
      if (parentAgent && subCtx.subagents) {
        try {
          rootId = subCtx.subagents.rootOf(parentAgent).id
        } catch {
          rootId = parentSessionId
        }
      }
      void subCtx.subagents!
        .listDescendants(rootId)
        .then((entries) => monitor.observeDescendants(entries))
        .catch((e) => log?.warn('could not refresh subagent tree', e))
    }
    addDisposer(subCtx, subCtx.on('subagent/start', (info: DshSubagentRunInfo) => {
      dbg('subagent/start', { id: info.id, parent: info.parentSessionId, provider: info.provider, local: info.local })
      monitor.observeSubagentStart(info)
      refreshTree(info.parentSessionId)
    }))
    addDisposer(subCtx, subCtx.on('subagent/end', (info: DshSubagentRunEndInfo) => {
      dbg('subagent/end', { id: info.id, parent: info.parentSessionId, stopReason: info.stopReason })
      monitor.observeSubagentEnd(info)
      refreshTree(info.parentSessionId)
    }))
  })

  withOptionalServices(ctx, ['commands'], (cmdCtx) => {
    if (!cmdCtx.commands) return
    const disposeCmd = cmdCtx.commands.register({
      name: 'agentveil',
      description: 'Inspect or configure agentveil privacy redaction, session overrides, and subagent monitoring',
      input: {
        hint: 'status | agents | mode off|rules|model | guard on|off | fail-policy fallback-rules|ask|block|default | model <provider/model> | allow <val> | dict <term> [KIND] | purge | reset | save',
      },
      handler: (invocation): DshCommandResult => {
        const sessionId = invocation.agent.id
        monitor.observeAgent(invocation.agent)
        const trimmed = invocation.rawInput.trim()
        const space = trimmed.indexOf(' ')
        const cmd = (space < 0 ? trimmed : trimmed.slice(0, space)).toLowerCase()
        const rest = space < 0 ? '' : trimmed.slice(space + 1).trim()
        const overlay = overlays.get(sessionId) ?? {}
        dbg('command', { sessionId, cmd, argChars: rest.length })

        switch (cmd) {
          case '':
          case 'status': {
            const currentOverlay = resolveOverlay(sessionId)
            const state = describeSession(sessionId)
            const vaultStorage = store ? `${store.path}, enc=${store.keySource}` : 'memory-only'
            const lines = [
              `agent: ${sessionId}${state.route ? ` (route ${state.route})` : ''}`,
              `detection mode: ${state.mode}${state.explicitMode ? ' (session override)' : ' (default)'}`,
              `detection model: ${state.detectorModel ?? state.defaultDetectorModel ?? '(none)'}${state.mode === 'model' ? '' : ' (unused in this mode)'}`,
              `detector fail policy: ${state.onDetectorFailure}`,
              `tool review: ${state.toolReview ? 'on' : 'off'}`,
              `session overrides: ${formatOverlaySummary(currentOverlay)}`,
              `vault: ${vault.size} values (${vaultStorage})`,
            ]
            return { kind: 'success', text: lines.join('\n') }
          }
          case 'fail-policy': {
            const val = rest.toLowerCase()
            ensureSeeded(monitor.parentChain(sessionId)[0]!)
            const nextOverlay = { ...(overlays.get(sessionId) ?? {}) }
            if (val === 'default') {
              delete nextOverlay.onDetectorFailure
            } else if (isDetectorFailurePolicy(val)) {
              nextOverlay.onDetectorFailure = val
            } else {
              return { kind: 'error', text: 'Usage: /agentveil fail-policy fallback-rules|ask|block|default' }
            }
            overlays.set(sessionId, nextOverlay)
            const state = describeSession(sessionId)
            return { kind: 'success', text: `session ${sessionId}: detector fail policy ${state.onDetectorFailure}` }
          }
          case 'purge': {
            const removed = store ? store.purge(vault) : (vault.clear(), false)
            restoredHashes.clear()
            dbg('vault/purged', { sessionId, removed })
            return {
              kind: 'success',
              text: store
                ? `purged workspace vault (${removed ? 'removed disk file' : 'no disk file'} + cleared memory)`
                : 'cleared in-memory vault',
            }
          }
          case 'mode': {
            const error = updateSession(sessionId, { mode: rest })
            if (error) return { kind: 'error', text: `${error}\nUsage: /agentveil mode off|rules|model` }
            const state = describeSession(sessionId)
            return { kind: 'success', text: `session ${sessionId}: detection mode ${state.mode}${state.effectiveDetectorModel ? ` (${state.effectiveDetectorModel})` : ''}` }
          }
          case 'guard': {
            const val = rest.toLowerCase()
            if (val !== 'on' && val !== 'off') {
              return { kind: 'error', text: 'Usage: /agentveil guard on|off' }
            }
            const error = updateSession(sessionId, { toolReview: val === 'on' })
            if (error) return { kind: 'error', text: error }
            const state = describeSession(sessionId)
            return { kind: 'success', text: `session ${sessionId}: tool review ${state.toolReview ? 'on' : 'off'}` }
          }
          case 'model': {
            if (!rest) return { kind: 'error', text: 'Usage: /agentveil model <provider/model>' }
            const error = updateSession(sessionId, { detectorModel: rest })
            if (error) return { kind: 'error', text: error }
            const state = describeSession(sessionId)
            return { kind: 'success', text: `session ${sessionId}: detection model ${state.detectorModel ?? rest}, mode ${state.mode}` }
          }
          case 'agents': {
            for (const agent of cmdCtx.agents?.list() ?? ctx.agents?.list() ?? []) {
              monitor.observeAgent(agent)
            }
            return { kind: 'success', text: monitor.formatTable() }
          }
          case 'allow': {
            if (!rest) return { kind: 'error', text: 'Usage: /agentveil allow <value>' }
            overlay.extraAllow = [...new Set([...(overlay.extraAllow ?? []), rest])]
            overlays.set(sessionId, overlay)
            return { kind: 'success', text: `added session allow entry: ${rest}` }
          }
          case 'dict': {
            const parsed = parseDictArgs(rest)
            if (!parsed) return { kind: 'error', text: 'Usage: /agentveil dict <term> [KIND]' }
            overlay.extraDictionary = [...(overlay.extraDictionary ?? []), parsed]
            overlays.set(sessionId, overlay)
            return { kind: 'success', text: `added session dictionary term: ${parsed.term} (${parsed.kind ?? 'TERM'})` }
          }
          case 'reset': {
            overlays.delete(sessionId)
            return { kind: 'success', text: `session ${sessionId}: overrides cleared` }
          }
          case 'save': {
            const cfgPath = readVal(raw.configPath)
            const target = cfgPath && cfgPath !== '/nonexistent' ? cfgPath : configPath()
            const existing = loadConfig(target)
            const allow = [...new Set([...(existing.allow ?? []), ...(overlay.extraAllow ?? [])])]
            const dictionary = [...(existing.dictionary ?? []), ...(overlay.extraDictionary ?? [])]
            saveConfig(
              {
                ...existing,
                ...(allow.length ? { allow } : {}),
                ...(dictionary.length ? { dictionary } : {}),
              },
              target,
            )
            return { kind: 'success', text: `saved allow/dictionary to ${target}` }
          }
          default:
            return {
              kind: 'error',
              text: 'Usage: /agentveil [status|agents|mode off|rules|model|guard on|off|fail-policy fallback-rules|ask|block|default|model <provider/model>|allow <val>|dict <term> [KIND]|purge|reset|save]',
            }
        }
      },
    })
    addDisposer(cmdCtx, disposeCmd)
  })

  let heartbeat: ReturnType<typeof setInterval> | undefined
  if (dbg.enabled) {
    const vitals = () => ({
      ...memorySnapshot(),
      vaultSize: vault.size,
      overlays: overlays.size,
      monitorRows: monitor.snapshot().length,
      redactors: (factory as unknown as { cache?: Map<unknown, unknown> }).cache?.size,
      forwardedPending: forwardedPending.length,
      restoredHashes: restoredHashes.size,
      detectionCache: detectionCache ? { ...detectionCache.stats } : 'unavailable',
      requests: requestSeq,
    })
    dbg('plugin/start', {
      node: process.version,
      cwd: process.cwd(),
      vaultPath: store?.path ?? null,
      persistVault: Boolean(store),
      vaultEncryption: store?.encryption ?? 'none',
      vaultKeySource: store?.keySource ?? 'none',
      defaultsFile: sessionDefaultsFile,
      defaults: sessionDefaults,
      config: {
        detectorModel: effective.detectorModel ?? null,
        trusted: effective.trusted,
        dictionaryTerms: effective.dictionary?.length ?? 0,
        customRules: effective.customRules?.length ?? 0,
        allow: effective.allow?.length ?? 0,
        disabledRules: effective.disabledRules,
        blockUnknownPlaceholders: effective.blockUnknownPlaceholders,
        onDetectorFailure: effective.onDetectorFailure,
        externalToolPolicy: effective.externalToolPolicy,
        persistDetectionCache: Boolean(effective.persistDetectionCache),
      },
      ...vitals(),
    })
    heartbeat = setInterval(() => dbg('vitals', vitals()), 30_000)
    heartbeat.unref?.()
  }

  return () => {
    dbg('plugin/stop', { requests: requestSeq, ...memorySnapshot() })
    if (heartbeat) clearInterval(heartbeat)
    offVaultDebug()
    for (const dispose of disposers) dispose()
    detach()
    detectionCache?.close()
  }
}

type DeltaKind = 'text-delta' | 'reasoning-delta'

/** Restore placeholders inside a dsh chunk stream, holding back placeholder prefixes split across chunks. */
export async function* restoreChunks(
  chunks: AsyncIterable<StreamChunk>,
  redactor: Redactor,
  onRestoredBlock?: (block: unknown) => void,
  hooks?: {
    onRawChunk?: (chunk: StreamChunk) => void
    onRestoredChunk?: (chunk: StreamChunk) => void
  },
): AsyncIterable<StreamChunk> {
  const texts = new Map<number, { kind: DeltaKind; restorer: StreamRestorer }>()
  const calls = new Map<number, { id: Extract<StreamChunk, { type: 'tool-call-delta' }>['id']; restorer: StreamRestorer }>()
  const emit = (out: StreamChunk): StreamChunk => {
    hooks?.onRestoredChunk?.(out)
    return out
  }

  for await (const chunk of chunks) {
    hooks?.onRawChunk?.(chunk)
    switch (chunk.type) {
      case 'text-delta':
      case 'reasoning-delta': {
        let state = texts.get(chunk.index)
        if (!state) texts.set(chunk.index, (state = { kind: chunk.type, restorer: redactor.createStreamRestorer() }))
        const text = state.restorer.push(chunk.text)
        if (text) yield emit({ ...chunk, text })
        break
      }
      case 'tool-call-delta': {
        let state = calls.get(chunk.index)
        // Arguments are raw JSON text: restored values must be JSON-string escaped.
        if (!state) calls.set(chunk.index, (state = { id: chunk.id, restorer: redactor.createStreamRestorer({ json: true }) }))
        const argumentsDelta = state.restorer.push(chunk.argumentsDelta)
        if (argumentsDelta || chunk.name !== undefined) yield emit({ ...chunk, argumentsDelta })
        break
      }
      case 'block-end': {
        const text = texts.get(chunk.index)
        if (text) {
          const rest = text.restorer.flush()
          if (rest) yield emit({ type: text.kind, index: chunk.index, text: rest })
          texts.delete(chunk.index)
        }
        const call = calls.get(chunk.index)
        if (call) {
          const rest = call.restorer.flush()
          if (rest) yield emit({ type: 'tool-call-delta', index: chunk.index, id: call.id, argumentsDelta: rest })
          calls.delete(chunk.index)
        }
        const restored = restoreBlock(chunk.block, redactor)
        onRestoredBlock?.(restored)
        yield emit({ ...chunk, block: restored })
        break
      }
      default:
        yield emit(chunk)
    }
  }
}

function restoreBlock<B>(block: B, redactor: Redactor): B {
  const b = block as { type?: string; arguments?: unknown }
  if (b.type === 'tool-call' && typeof b.arguments === 'string') {
    return { ...block, arguments: redactor.restore(b.arguments, { json: true }) }
  }
  return redactor.restoreDeep(block)
}
