/**
 * End-to-end: real pi AgentSession + this extension against a local mock OpenAI-compatible server.
 * Verifies what actually goes over the wire, and that tools run with the real values.
 */
import { createServer, type Server } from 'node:http'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import {
  createAgentSession,
  DefaultResourceLoader,
  ModelRuntime,
  SessionManager,
  SettingsManager,
} from '@earendil-works/pi-coding-agent'
import { createAgentveilExtension } from '../src/index.ts'
import { inspectSubagents, RuntimeMonitor } from '../src/monitor.ts'
import type { AgentveilConfig } from '@psychoscales/agentveil'

const PASSWORD = 's3cr3tPassw0rd!'
const OWNER = 'alice@contoso.com'
const USER_EMAIL = 'bob@contoso.com'

type Reply = (body: string) => object[]

function sse(chunks: object[]): string {
  const base = { id: 'c', object: 'chat.completion.chunk', created: 0, model: 'm' }
  return chunks.map((c) => `data: ${JSON.stringify({ ...base, ...c })}\n\n`).join('') + 'data: [DONE]\n\n'
}
const toolCall = (name: string, args: object) => [
  { choices: [{ index: 0, delta: { role: 'assistant', tool_calls: [{ index: 0, id: `call_${name}`, type: 'function', function: { name, arguments: JSON.stringify(args) } }] }, finish_reason: null }] },
  { choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } },
]
const text = (t: string) => [
  // Split mid-placeholder to exercise streaming paths.
  ...[t.slice(0, 7), t.slice(7)].map((part) => ({ choices: [{ index: 0, delta: { content: part }, finish_reason: null }] })),
  { choices: [{ index: 0, delta: {}, finish_reason: 'stop' }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } },
]

let server: Server | undefined
afterEach(() => server?.close())

async function run(
  config: AgentveilConfig,
  replies: Reply[],
  after?: (session: { compact(): Promise<unknown>; prompt(t: string): Promise<void> }) => Promise<void>,
) {
  const bodies: string[] = []
  server = createServer((req, res) => {
    let body = ''
    req.on('data', (c) => (body += c))
    req.on('end', () => {
      bodies.push(body)
      const reply = replies.shift()
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end(sse(reply ? reply(body) : text('done')))
    })
  })
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r))
  const port = (server.address() as { port: number }).port

  const root = mkdtempSync(join(tmpdir(), 'av-pi-'))
  const cwd = join(root, 'work')
  const agentDir = join(root, 'agent')
  for (const d of [cwd, agentDir]) await import('node:fs').then((fs) => fs.mkdirSync(d, { recursive: true }))
  writeFileSync(join(cwd, 'secret.env'), `DB_PASSWORD="${PASSWORD}"\nOWNER=${OWNER}\n`)
  writeFileSync(join(agentDir, 'models.json'), JSON.stringify({
    providers: {
      mock: {
        baseUrl: `http://127.0.0.1:${port}/v1`, api: 'openai-completions', apiKey: 'test',
        models: [{ id: 'm', name: 'm', reasoning: false, input: ['text'], contextWindow: 100000, maxTokens: 1000 }],
      },
    },
  }))

  const modelRuntime = await ModelRuntime.create({ authPath: join(agentDir, 'auth.json'), modelsPath: join(agentDir, 'models.json') })
  const model = modelRuntime.getModel('mock', 'm')!
  const resourceLoader = new DefaultResourceLoader({
    cwd, agentDir, noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true,
    extensionFactories: [createAgentveilExtension({ config: { vaultDir: join(root, 'vaults'), ...config } })],
  } as never)
  await resourceLoader.reload()
  const { session } = await createAgentSession({
    cwd, agentDir, model, thinkingLevel: 'off', modelRuntime, resourceLoader,
    tools: ['read', 'bash'],
    sessionManager: SessionManager.inMemory(cwd),
    settingsManager: SettingsManager.inMemory({ compaction: { enabled: false, keepRecentTokens: 1 }, retry: { enabled: false } }),
  })
  await session.bindExtensions({})
  try {
    await session.prompt(`Read secret.env. My email is ${USER_EMAIL}.`)
    await after?.(session as never)
    return { bodies, cwd, lastText: session.getLastAssistantText() }
  } finally {
    session.dispose()
  }
}

describe('pi extension end-to-end', () => {
  it('redacts the wire and restores tool arguments', async () => {
    let passwordPlaceholder = ''
    const { bodies, cwd } = await run({}, [
      () => toolCall('read', { path: 'secret.env' }),
      (body) => {
        // The model only ever sees placeholders; it echoes the one standing for the password.
        passwordPlaceholder = /DB_PASSWORD=\\"(__AV_SECRET_\d+__)\\"/.exec(body)?.[1] ?? ''
        return toolCall('bash', { command: `printf '%s' '${passwordPlaceholder}' > out.txt` })
      },
      () => text('done, __AV_EMAIL_1__'),
    ])

    expect(bodies).toHaveLength(3)
    for (const body of bodies) {
      expect(body).not.toContain(PASSWORD)
      expect(body).not.toContain(OWNER)
      expect(body).not.toContain(USER_EMAIL)
    }
    expect(passwordPlaceholder).toMatch(/^__AV_SECRET_\d+__$/)
    // The tool ran with the real value.
    expect(readFileSync(join(cwd, 'out.txt'), 'utf8')).toBe(PASSWORD)
  }, 20_000)

  it('blocks tool calls with invented placeholders', async () => {
    const { bodies, cwd } = await run({}, [
      () => toolCall('bash', { command: `echo __AV_SECRET_99__ > out.txt` }),
      () => text('ok'),
    ])
    expect(bodies[1]).toContain('Unknown redaction placeholder')
    expect(() => readFileSync(join(cwd, 'out.txt'))).toThrow()
  }, 20_000)

  it('redacts compaction summary requests (pi sends these without the payload hook)', async () => {
    const { bodies, cwd } = await run({}, [
      () => toolCall('read', { path: 'secret.env' }),
      () => text('read it'),
      () => text('## Goal\nsummary mentions __AV_EMAIL_1__'),
    ], (session) => session.compact().then(() => undefined))
    expect(bodies).toHaveLength(3)
    expect(bodies[2]).toContain('summar')
    for (const body of bodies) {
      expect(body).not.toContain(PASSWORD)
      expect(body).not.toContain(USER_EMAIL)
    }
    void cwd
  }, 20_000)

  it('sends raw content to trusted models', async () => {
    const { bodies } = await run({ trusted: ['mock/*'] }, [() => text('ok')])
    expect(bodies[0]).toContain(USER_EMAIL)
  }, 20_000)

  it('supports /redaction session commands while keeping prior vault placeholders restorable', async () => {
    let secretPlaceholder = ''
    const { bodies, cwd } = await run({}, [
      () => toolCall('read', { path: 'secret.env' }),
      (body) => {
        secretPlaceholder = /DB_PASSWORD=\\"(__AV_SECRET_\d+__)\\"/.exec(body)?.[1] ?? ''
        return text('captured secret')
      },
      () => toolCall('bash', { command: `printf '%s' '${secretPlaceholder}' > restored.txt` }),
      () => text('done'),
      () => text('bypassed raw'),
      () => text('re-enabled redaction'),
    ], async (session) => {
      await session.prompt('/redaction dict SecretProject PROJECT')
      await session.prompt('/redaction allow ok-public@contoso.com')
      await session.prompt('Check SecretProject and ok-public@contoso.com')
      await session.prompt('/redaction bypass on --force')
      await session.prompt('Send raw SecretProject in bypass mode')
      await session.prompt('/redaction reset')
      await session.prompt(`Final mail ${USER_EMAIL}`)
    })

    expect(bodies).toHaveLength(6)
    expect(bodies[2]).toContain('__AV_PROJECT_1__')
    expect(bodies[2]).not.toContain('SecretProject')
    expect(bodies[2]).toContain('ok-public@contoso.com')
    // Vault stayed intact across overlay rebuilds so tool call still restores earlier placeholder.
    expect(readFileSync(join(cwd, 'restored.txt'), 'utf8')).toBe(PASSWORD)
    // Bypass mode (bodies[4]) sends raw outbound text.
    expect(bodies[4]).toContain('SecretProject')
    // Reset (bodies[5]) restores redaction rules.
    expect(bodies[5]).not.toContain(USER_EMAIL)
  }, 20_000)

  it('switches detection mode and detection model per session via /redaction', async () => {
    const smart: Reply = (body) => {
      if (!body.includes('data-privacy filter')) return text('ok')
      return text(body.includes('Acme Widgets') ? '[{"text":"Acme Widgets","kind":"ORG"}]' : '[]')
    }
    const { bodies } = await run({ trusted: ['mock/*'] }, Array.from({ length: 40 }, () => smart), async (session) => {
      await session.prompt('/redaction mode rules')
      await session.prompt('rules mode mail dave@contoso.com')
      // Picking a model does not change the mode; this prompt is still rules-only.
      await session.prompt('/redaction model mock/m')
      await session.prompt('still rules for Acme Widgets')
      await session.prompt('/redaction mode model')
      await session.prompt('We signed the contract with Acme Widgets for next quarter')
      await session.prompt('/redaction mode off --force')
      await session.prompt('plain again erin@contoso.com')
    })
    const main = bodies.filter((b) => !b.includes('data-privacy filter'))
    const detector = bodies.filter((b) => b.includes('data-privacy filter'))
    // Trusted model → first prompt raw.
    expect(main[0]).toContain(USER_EMAIL)
    // Session forced rules mode → redacted even on a trusted model, no detection model calls yet.
    expect(main[1]).not.toContain('dave@contoso.com')
    // Model picked but mode still rules → no detection, org name sent as-is.
    expect(main[2]).toContain('Acme Widgets')
    // Mode model → session-picked detection model ran and its finding was redacted.
    expect(detector.length).toBeGreaterThan(0)
    expect(main[3]).not.toContain('Acme Widgets')
    expect(main[3]).toContain('__AV_ORG_1__')
    // Mode off → raw again.
    expect(main[4]).toContain('erin@contoso.com')
  }, 30_000)

  it('monitors subagent heartbeats, detects unprotected gaps, and inherits parent overlay files', () => {
    const root = mkdtempSync(join(tmpdir(), 'av-mon-'))
    const vaultDir = join(root, 'vaults')
    const cwd = join(root, 'ws')
    const prevParent = process.env.AGENTVEIL_PARENT_PID
    const prevOverlay = process.env.AGENTVEIL_OVERLAY_FILE
    // Earlier in-process sessions export their overlay; start from a clean parent environment.
    delete process.env.AGENTVEIL_PARENT_PID
    delete process.env.AGENTVEIL_OVERLAY_FILE

    try {
      const parentPid = process.pid + 10_000
      const parent = new RuntimeMonitor(cwd, vaultDir, parentPid)
      parent.writeHeartbeat({ cwd, model: 'mock/m', redacted: true, requests: 1 })
      parent.writeOverlay({ extraAllow: ['parent-allowed'], disableDetectorModel: true })

      // Child (using live process.pid) reads parent's overlay file via inherited env vars.
      const child = new RuntimeMonitor(cwd, vaultDir, process.pid)
      expect(child.readParentOverlay()).toEqual({ extraAllow: ['parent-allowed'], disableDetectorModel: true })

      // One active subagent call with no child heartbeat yet → 1 unprotected warning.
      const gap = parent.inspectSubagents(1)
      expect(gap.unprotectedCount).toBe(1)
      expect(gap.warning).toMatch(/unprotected|heartbeat/i)

      // Child registers live heartbeat + stale dead PID heartbeat is pruned.
      child.writeHeartbeat({ cwd, model: 'mock/m', redacted: true, requests: 2 })
      writeFileSync(join(parent.dir, 'agent-999999.json'), JSON.stringify({
        pid: 999999, ppid: parentPid, parentPid, cwd, model: 'mock/m', redacted: true, requests: 1, updatedAt: Date.now(),
      }))

      const covered = parent.inspectSubagents(1)
      expect(covered.children).toHaveLength(1)
      expect(covered.children[0]!.pid).toBe(process.pid)
      expect(covered.unprotectedCount).toBe(0)
      expect(covered.warning).toBeUndefined()

      // Two active subagents with only 1 live child heartbeat flags 1 gap.
      expect(parent.inspectSubagents(2).unprotectedCount).toBe(1)

      child.cleanup()
      parent.cleanup()
    } finally {
      if (prevParent === undefined) delete process.env.AGENTVEIL_PARENT_PID
      else process.env.AGENTVEIL_PARENT_PID = prevParent
      if (prevOverlay === undefined) delete process.env.AGENTVEIL_OVERLAY_FILE
      else process.env.AGENTVEIL_OVERLAY_FILE = prevOverlay
    }
  })
})
