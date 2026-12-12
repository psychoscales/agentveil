import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import type { GenerateOptions, StreamChunk } from '@deepseek-ai/dsh-llm'
import { apply } from '../src/index.ts'

const SECRET = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789AB'
const EMAIL = 'carol@contoso.com'

/** Minimal stand-in for dsh's LlmRuntime: records requests, replays a scripted upstream stream, runs `llm/stream` listeners. */
function fakeRuntime(script: (req: GenerateOptions) => StreamChunk[]) {
  const requests: GenerateOptions[] = []
  const listeners = new Map<string, Array<(...args: any[]) => any>>()
  const on = (event: string, fn: (...args: any[]) => any) => {
    listeners.set(event, [...(listeners.get(event) ?? []), fn])
    return () => listeners.set(event, (listeners.get(event) ?? []).filter((f) => f !== fn))
  }
  const llm = {
    listProviders: () => [{ id: 'upstream', name: 'Upstream' }],
    providerRetryPolicy: () => undefined,
    async listModels() { return [{ provider: 'upstream', id: 'm', name: 'm' }] },
    async resolveModelInfo(provider: string, id: string) { return { provider, id, name: id } },
    stream(req: GenerateOptions): AsyncIterable<StreamChunk> {
      const terminal = async function* () {
        requests.push(req)
        yield* script(req)
      }
      const chain = [...(listeners.get('llm/stream') ?? [])]
      const run = (i: number): AsyncIterable<StreamChunk> => (i < chain.length ? chain[i]!(req, () => run(i + 1)) : terminal())
      return run(0)
    },
  }
  return { llm, requests, listeners, on }
}

async function collect(it: AsyncIterable<StreamChunk>) {
  const out: StreamChunk[] = []
  for await (const c of it) out.push(c)
  return out
}

describe('dsh privacy proxy', () => {
  it('redacts the upstream request and restores streamed text and tool arguments', async () => {
    let placeholders: string[] = []
    const { llm, requests, on } = fakeRuntime((req) => {
      const wire = JSON.stringify(req.messages)
      placeholders = [...wire.matchAll(/__AV_[A-Z]+_\d+__/g)].map((m) => m[0])
      const [secretPh, emailPh] = [placeholders.find((p) => p.includes('SECRET'))!, placeholders.find((p) => p.includes('EMAIL'))!]
      const args = JSON.stringify({ command: `curl -H "token: ${secretPh}" -d ${emailPh}` })
      const text = `I will email ${emailPh}.`
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text: text.slice(0, 18) },
        { type: 'text-delta', index: 0, text: text.slice(18) },
        { type: 'block-end', index: 0, block: { type: 'text', text } },
        { type: 'block-start', index: 1, blockType: 'tool-call' },
        { type: 'tool-call-delta', index: 1, id: 'c1' as never, name: 'bash', argumentsDelta: args.slice(0, 30) },
        { type: 'tool-call-delta', index: 1, id: 'c1' as never, argumentsDelta: args.slice(30) },
        { type: 'block-end', index: 1, block: { type: 'tool-call', id: 'c1' as never, name: 'bash', arguments: args } },
        { type: 'usage', usage: { inputTokens: 1, outputTokens: 1 } },
        { type: 'finish', reason: { kind: 'tool-calls' } },
      ] as StreamChunk[]
    })

    // No session and no choice made yet → fails closed to rules.
    apply({ llm: llm as never, on }, {
      vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-')),
      configPath: '/nonexistent',
    })
    const chunks = await collect(llm.stream({
      provider: 'upstream', model: 'm',
      system: `Owner: ${EMAIL}`,
      messages: [{ role: 'user', content: [{ type: 'text', text: `use token ${SECRET} and mail ${EMAIL}` }] }] as never,
    }))

    // Wire: no originals.
    expect(requests).toHaveLength(1)
    const wire = JSON.stringify({ ...requests[0], signal: undefined })
    expect(wire).not.toContain(SECRET)
    expect(wire).not.toContain(EMAIL)
    expect(requests[0]!.provider).toBe('upstream')
    expect(placeholders.length).toBeGreaterThanOrEqual(2)

    // Stream: deltas reassemble to the restored block; tool args are valid JSON with real values.
    const text = chunks.filter((c) => c.type === 'text-delta').map((c) => (c as { text: string }).text).join('')
    expect(text).toBe(`I will email ${EMAIL}.`)
    const argDeltas = chunks.filter((c) => c.type === 'tool-call-delta').map((c) => (c as { argumentsDelta: string }).argumentsDelta).join('')
    const endArgs = (chunks.find((c) => c.type === 'block-end' && c.index === 1) as { block: { arguments: string } }).block.arguments
    expect(argDeltas).toBe(endArgs)
    expect(JSON.parse(endArgs)).toEqual({ command: `curl -H "token: ${SECRET}" -d ${EMAIL}` })
    expect(chunks.at(-1)).toEqual({ type: 'finish', reason: { kind: 'tool-calls' } })
  })

  it('supports /agentveil commands, subagent overlay inheritance, mode off, and requests without sessionId', async () => {
    const { llm, requests, listeners, on } = fakeRuntime((req) => {
      const text = `reply: ${JSON.stringify(req.messages)}`
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text },
        { type: 'block-end', index: 0, block: { type: 'text', text } },
        { type: 'finish', reason: { kind: 'stop' } },
      ] as StreamChunk[]
    })

    const commands = new Map<string, { handler: (inv: { agent: any; rawInput: string }) => any }>()
    const rootAgent = { id: 'root-1', status: 'running', model: { current: () => ({ provider: 'upstream', model: 'm' }) } }
    const sub1Agent = { id: 'sub-1', status: 'running', model: { current: () => ({ provider: 'upstream', model: 'm' }) } }
    const sub2Agent = { id: 'sub-2', status: 'running', model: { current: () => ({ provider: 'upstream', model: 'm' }) } }
    const agentMap = new Map([
      ['root-1', rootAgent],
      ['sub-1', sub1Agent],
      ['sub-2', sub2Agent],
    ])
    const treeQueries: string[] = []

    const dispose = apply(
      {
        llm: llm as never,
        agents: { list: () => [...agentMap.values()], get: (id: string) => agentMap.get(id) } as never,
        subagents: {
          rootOf: () => rootAgent,
          listDescendants: async (rootId: string) => {
            treeQueries.push(rootId)
            return [
              { id: 'sub-1', parentId: 'root-1', depth: 1, path: 'researcher', provider: 'upstream', activity: 'running', kind: 'child', hasChildren: true },
              { id: 'sub-2', parentId: 'sub-1', depth: 2, path: 'researcher/coder', provider: 'upstream', activity: 'running', kind: 'child', hasChildren: false },
            ]
          },
        } as never,
        commands: {
          register: (def: { name: string; handler: any }) => {
            commands.set(def.name, def)
            return () => commands.delete(def.name)
          },
        } as never,
        on,
      },
      {
        vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-sess-')),
        configPath: '/nonexistent',
      },
    )

    const cmd = commands.get('agentveil')!
    expect(cmd).toBeDefined()

    // Emit depth-1 and depth-2 subagent/start events; tree resolution must resolve root-1, not sub-1.
    for (const fn of listeners.get('subagent/start') ?? []) {
      fn({ id: 'sub-1', parentSessionId: 'root-1', provider: 'upstream', local: true })
      fn({ id: 'sub-2', parentSessionId: 'sub-1', provider: 'upstream', local: true })
    }
    await Promise.resolve()
    expect(treeQueries).toEqual(['root-1', 'root-1'])

    // Configure dict + allow on root-1; sub-2 inherits both!
    expect(cmd.handler({ agent: rootAgent, rawInput: ' dict SecretProj PROJECT' }).kind).toBe('success')
    expect(cmd.handler({ agent: rootAgent, rawInput: ' allow public@contoso.com' }).kind).toBe('success')

    await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 'sub-2' as never,
      messages: [{ role: 'user', content: [{ type: 'text', text: 'SecretProj public@contoso.com' }] }] as never,
    }))
    const wireSub2 = JSON.stringify(requests[0]!.messages)
    expect(wireSub2).not.toContain('SecretProj')
    expect(wireSub2).toContain('public@contoso.com')

    // Missing sessionId: remembered defaults only, never a session's allow-list.
    await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      messages: [{ role: 'user', content: [{ type: 'text', text: 'SecretProj leak@contoso.com' }] }] as never,
    }))
    const wireNoSession = JSON.stringify(requests[1]!.messages)
    expect(wireNoSession).not.toContain('SecretProj')
    expect(wireNoSession).not.toContain('leak@contoso.com')

    // Mode off on root-1 → outbound goes raw.
    expect(cmd.handler({ agent: rootAgent, rawInput: ' mode off' }).kind).toBe('success')
    await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 'root-1' as never,
      messages: [{ role: 'user', content: [{ type: 'text', text: 'raw SecretProj' }] }] as never,
    }))
    expect(JSON.stringify(requests[2]!.messages)).toContain('raw SecretProj')

    // /agentveil agents displays hierarchy and protected counts.
    const agentsRes = cmd.handler({ agent: rootAgent, rawInput: ' agents' })
    expect(agentsRes.kind).toBe('success')
    expect(agentsRes.text).toContain('researcher/coder')
    expect(agentsRes.text).toContain('protected=1')
    expect(agentsRes.text).toContain('unredacted=1')

    // Reset drops session-only overrides (allow/dict) and returns to the remembered defaults.
    expect(cmd.handler({ agent: rootAgent, rawInput: ' reset' }).kind).toBe('success')
    const statusRes = cmd.handler({ agent: rootAgent, rawInput: ' status' })
    expect(statusRes.kind).toBe('success')
    expect(statusRes.text).not.toContain('public@contoso.com')
    expect(statusRes.text).toContain('detection mode: off')

    dispose()
    expect(commands.size).toBe(0)
  })

  it('does not loop when the host runs llm/stream listeners lazily, outside the forwarding context', async () => {
    const { llm, requests, on, listeners } = fakeRuntime((req) => {
      const text = `ok ${JSON.stringify(req.messages)}`
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text },
        { type: 'block-end', index: 0, block: { type: 'text', text } },
        { type: 'finish', reason: { kind: 'stop' } },
      ] as StreamChunk[]
    })
    // Like the desktop host: the waterfall only starts when the stream is iterated.
    const eager = llm.stream
    llm.stream = async function* (req: GenerateOptions) {
      await new Promise((r) => setImmediate(r))
      yield* eager(req)
    } as typeof llm.stream
    apply({ llm: llm as never, on }, { vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-lazy-')), configPath: '/nonexistent' })
    let decides = 0
    const counting = listeners.get('llm/stream')![0]!
    listeners.set('llm/stream', [(o: any, n: any) => { decides++; return counting(o, n) }])

    const out = await collect(llm.stream({ provider: 'upstream', model: 'm', sessionId: 's' as never, messages: [{ role: 'user', content: [{ type: 'text', text: `mail ${EMAIL} token ${SECRET}` }] }] as never }))
    expect(requests).toHaveLength(1)
    expect(decides).toBe(2) // original + the re-issued redacted request, passed through
    expect(JSON.stringify(requests[0]!.messages)).not.toContain(EMAIL)
    expect(out.filter((c) => c.type === 'text-delta').map((c: any) => c.text).join('')).toContain(EMAIL)

    // Metadata keys such as `source.kind` are never rewritten.
    await collect(llm.stream({ provider: 'upstream', model: 'm', sessionId: 's' as never, messages: [{ role: 'user', source: { kind: `${EMAIL}-title` }, content: [{ type: 'text', text: 'hi' }] }] as never }))
    expect(JSON.stringify(requests.at(-1)!.messages)).toContain(`"kind":"${EMAIL}-title"`)
  })

  it('applies volatile config updates (HMR) while preserving vault restoration', async () => {
    const { llm, requests, on, listeners } = fakeRuntime((req) => {
      const text = `ok: ${JSON.stringify(req.messages)}`
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text },
        { type: 'block-end', index: 0, block: { type: 'text', text } },
        { type: 'finish', reason: { kind: 'stop' } },
      ] as StreamChunk[]
    })
    const volatile = <T,>(initial: T) => {
      let current = initial
      return { get: () => current, set: (next: T) => { current = next } }
    }
    const dictionaryText = volatile('')
    const allowText = volatile('')
    const dispose = apply({ llm: llm as never, on }, {
      dictionaryText,
      allowText,
      vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-hmr-')),
      configPath: '/nonexistent',
    })

    // First turn registers a value into the workspace vault.
    await collect(llm.stream({ provider: 'upstream', model: 'm', messages: [{ role: 'user', content: [{ type: 'text', text: 'alice@contoso.com' }] }] as never }))
    expect(JSON.stringify(requests[0]!.messages)).toContain('__AV_EMAIL_1__')

    // Volatile config update takes effect immediately.
    dictionaryText.set('SecretCodename:PROJECT')
    allowText.set('public@contoso.com')
    for (const fn of listeners.get('loader/volatile-update') ?? []) fn()

    const second = await collect(llm.stream({ provider: 'upstream', model: 'm', messages: [{ role: 'user', content: [{ type: 'text', text: 'SecretCodename public@contoso.com __AV_EMAIL_1__' }] }] as never }))
    const wire2 = JSON.stringify(requests[1]!.messages)
    expect(wire2).not.toContain('SecretCodename')
    expect(wire2).toContain('__AV_PROJECT_1__')
    expect(wire2).toContain('public@contoso.com')
    const out2 = second.filter((c) => c.type === 'text-delta').map((c) => (c as { text: string }).text).join('')
    expect(out2).toContain('alice@contoso.com')

    dispose()
  })

  it('registers plugins.bundle.config and plugins.row.config slots in client bundle', async () => {
    const { resolve } = await import('node:path')
    const code = readFileSync(resolve(import.meta.dirname, '../client/client.js'), 'utf8')

    let loaded: { id: string; factory: (req: (id: string) => any) => any } | undefined
    const fn = new Function('window', code)
    fn({
      __ModuleLoader__: {
        load(spec: any) {
          loaded = spec
        },
      },
    })
    expect(loaded?.id).toBe('@psychoscales/agentveil-dsh')

    const hookOverrides = new Map<number, unknown>()
    let hookIndex = 0
    const fakeReact = {
      createElement: (type: any, props: any, ...children: any[]) => ({ type, props, children }),
      Fragment: 'Fragment',
      useState: (initial: unknown) => {
        const i = hookIndex++
        return [hookOverrides.has(i) ? hookOverrides.get(i) : initial, () => {}]
      },
      useRef: () => ({ current: null }),
      useCallback: (fn: unknown) => fn,
      useEffect: () => {},
    }
    const mod = loaded!.factory((id: string) => {
      if (id === 'react') return fakeReact
      if (id === 'react-dom') throw new Error('no react-dom in test')
      if (id === '@deepseek-ai/dsh-client-ui-primitives') {
        return {
          SettingsForm: 'SettingsForm',
          SettingsValueField: 'SettingsValueField',
          Switch: 'Switch',
          settingsTextField: (name: string) => ({ name }),
          SettingsFormModel: class {
            bind() { return () => ({}) }
            shell() { return { available: true, writable: true, dirty: false, saving: false, failed: false } }
            field() { return { text: '' } }
            actions() { return { edit() {}, resetField() {}, save() {}, discard() {} } }
            dispose() {}
          },
        }
      }
      throw new Error(`unexpected require: ${id}`)
    })

    const registeredSlots: Array<{ name: string; key: string; render: any }> = []
    const locales: string[] = []
    const cleanups: Array<() => void> = []
    mod.apply({
      effect(cb: () => (() => void) | void) {
        const d = cb()
        if (typeof d === 'function') cleanups.push(d)
      },
      locale: {
        register(ns: string) {
          locales.push(ns)
          return () => {}
        },
      },
      configForms: {
        get: () => ({}),
        whileServed: (_ids: string[], cb: () => () => void) => cb(),
      },
      slots: {
        inject: (_slot: string, cb: () => () => void) => cb(),
        register: (meta: any, render: any) => {
          registeredSlots.push({ name: meta.name, key: meta.key, render })
          return () => {}
        },
      },
    })

    expect(locales).toEqual(['agentveil'])
    expect(registeredSlots.map((s) => [s.name, s.key])).toEqual([
      ['plugins.bundle.config', '@psychoscales/agentveil-dsh'],
      ['plugins.row.config', '@psychoscales/agentveil-dsh#agentveil'],
      ['conversation.input.left', undefined],
      ['conversation.composer', undefined],
    ])
    expect(code).not.toContain('routePrefix')
    expect(registeredSlots[0]!.render({ t: (k: string) => k, view: 'summary' })).toBe('description')
    const pageTree = registeredSlots[0]!.render({
      t: (k: string) => k,
      view: 'page',
      useAgentveilCard: () => ({ writable: true, saving: false }),
      edit() {},
      resetField() {},
      save() {},
      discard() {},
    })
    expect(pageTree).toBeTruthy()

    // Composer control: closed trigger shows the session's mode; open popover lists modes and raw models.
    const flatten = (node: any): string[] => {
      if (node == null || typeof node === 'boolean') return []
      if (typeof node === 'string' || typeof node === 'number') return [String(node)]
      if (Array.isArray(node)) return node.flatMap(flatten)
      return (node.children ?? []).flatMap(flatten)
    }
    const Composer = registeredSlots[2]!.render
    const sessionState = {
      mode: 'model', effectiveDetectorModel: 'ollama/qwen3:8b', detectorModel: null, defaultDetectorModel: 'ollama/qwen3:8b',
      vaultSize: 3,
      models: [{ ref: 'ollama/qwen3:8b', provider: 'ollama', providerName: 'Ollama', model: 'qwen3:8b', name: 'qwen3:8b' }],
    }
    hookOverrides.set(0, sessionState)
    hookIndex = 0
    const closed = Composer({ sessionId: 's1', t: (k: string) => k })
    expect(flatten(closed).join(' ')).toContain('qwen3:8b')
    hookOverrides.set(2, true)
    hookIndex = 0
    const opened = flatten(Composer({ sessionId: 's1', t: (k: string) => k })).join(' ')
    for (const key of ['modeOff', 'modeRules', 'modeModel', 'modelSection', 'Ollama']) expect(opened).toContain(key)
    hookIndex = 0
    expect(Composer({ sessionId: undefined, t: (k: string) => k })).toBeNull()
    for (const c of cleanups) c()
  })

  it('serves per-session mode/detection-model over HTTP; new sessions follow the last manual choice', async () => {
    const providers = [
      { id: 'cc-switch-mini-max', name: 'MiniMax' },
      { id: 'ollama', name: 'Ollama' },
    ]
    const adapters = new Map<string, any>()
    const registered = new Map<string, any>()
    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    const requests: GenerateOptions[] = []
    const localPrompts: string[] = []
    const emit = (event: string) => { for (const fn of listeners.get(event) ?? []) fn() }
    const raw = async function* (req: GenerateOptions): AsyncIterable<StreamChunk> {
      if (req.provider === 'ollama') {
        localPrompts.push(JSON.stringify(req.messages))
        const reply = '[{"text":"Contoso Ltd","kind":"ORG"}]'
        yield { type: 'text-delta', index: 0, text: reply } as StreamChunk
        yield { type: 'finish', reason: { kind: 'stop' } } as StreamChunk
        return
      }
      requests.push(req)
      const text = `echo ${JSON.stringify(req.messages)}`
      yield { type: 'block-start', index: 0, blockType: 'text' } as StreamChunk
      yield { type: 'text-delta', index: 0, text } as StreamChunk
      yield { type: 'block-end', index: 0, block: { type: 'text', text } } as StreamChunk
      yield { type: 'finish', reason: { kind: 'stop' } } as StreamChunk
    }
    const llm = {
      registerAdapter(ids: string[], adapter: any) {
        for (const id of ids) { adapters.set(id, adapter); registered.set(id, adapter.providerInfo(id)) }
        emit('llm/adapters-updated')
        return () => ids.forEach((id) => { adapters.delete(id); registered.delete(id) })
      },
      listProviders: () => [...providers, ...registered.values()],
      providerRetryPolicy: () => undefined,
      async listModels(provider: string) {
        if (provider === 'ollama') return [{ provider, id: 'qwen3:8b', name: 'qwen3:8b' }]
        return [{ provider, id: 'MiniMax-M4', name: 'MiniMax-M4' }]
      },
      async resolveModelInfo(provider: string, id: string) { return { provider, id, name: id } },
      stream(req: GenerateOptions): AsyncIterable<StreamChunk> {
        // Simplified dsh waterfall: every llm/stream listener may short-circuit.
        const terminal = () => {
          const a = adapters.get(req.provider)
          return a ? a.stream(req) : raw(req)
        }
        const chain = [...(listeners.get('llm/stream') ?? [])]
        const run = (i: number): AsyncIterable<StreamChunk> => (i < chain.length ? chain[i]!(req, () => run(i + 1)) : terminal())
        return run(0)
      },
    }

    let route: any
    const agent = { id: 'sess-1', status: 'idle', model: { current: () => ({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4' }) } }
    const commands = new Map<string, any>()
    const httpVaultDir = mkdtempSync(join(tmpdir(), 'av-dsh-http-'))
    const dispose = apply(
      {
        llm: llm as never,
        agents: { list: () => [agent], get: (id: string) => (id === agent.id ? agent : undefined) } as never,
        commands: { register: (def: any) => { commands.set(def.name, def); return () => commands.delete(def.name) } } as never,
        webServer: { register: (r: any) => { route = r; return () => { route = undefined } } },
        on: (event: string, fn: (...args: any[]) => any) => {
          listeners.set(event, [...(listeners.get(event) ?? []), fn])
          return () => listeners.set(event, (listeners.get(event) ?? []).filter((f) => f !== fn))
        },
      },
      { vaultDir: httpVaultDir, configPath: '/nonexistent' },
    )
    expect(route.path).toBe('/agentveil/session')

    const call = async (method: string, url: string, body?: unknown) => {
      let status = 0
      let payload = ''
      const req = Object.assign(
        (async function* () { if (body !== undefined) yield Buffer.from(JSON.stringify(body)) })(),
        { method, url },
      )
      await route.handler(req, { writeHead: (s: number) => { status = s }, end: (b?: string) => { payload = b ?? '' } })
      return { status, body: payload ? JSON.parse(payload) : undefined }
    }

    // Nothing chosen yet → fails closed to rules.
    let res = await call('GET', '/agentveil/session?sessionId=sess-1')
    expect(res.status).toBe(200)
    expect(res.body).toMatchObject({ mode: 'rules', route: 'cc-switch-mini-max', defaultDetectorModel: null })
    expect(res.body.models.map((m: any) => m.ref)).toEqual(['cc-switch-mini-max/MiniMax-M4', 'ollama/qwen3:8b'])
    // A model is always selected (first available when nothing is configured or remembered).
    expect(res.body.detectorModel).toBe('cc-switch-mini-max/MiniMax-M4')

    const text = 'mail alice@contoso.com about the Contoso Ltd invoice please'
    await collect(llm.stream({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4', sessionId: 'sess-1' as never, messages: [{ role: 'user', content: [{ type: 'text', text }] }] as never }))
    expect(JSON.stringify(requests.at(-1)!.messages)).not.toContain('alice@contoso.com')

    // Invalid inputs are rejected.
    expect((await call('POST', '/agentveil/session', { sessionId: 'sess-1', mode: 'bogus' })).status).toBe(400)
    expect((await call('POST', '/agentveil/session', { sessionId: 'sess-1', detectorModel: '' })).status).toBe(400)

    // Rules mode → regex rules redact, the org name needs the detection model.
    res = await call('POST', '/agentveil/session', { sessionId: 'sess-1', mode: 'rules' })
    expect(res.body.mode).toBe('rules')
    const rulesOut = await collect(llm.stream({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4', sessionId: 'sess-1' as never, messages: [{ role: 'user', content: [{ type: 'text', text }] }] as never }))
    const rulesWire = JSON.stringify(requests.at(-1)!.messages)
    expect(rulesWire).not.toContain('alice@contoso.com')
    expect(rulesWire).toContain('Contoso Ltd')
    expect(rulesOut.filter((c) => c.type === 'text-delta').map((c: any) => c.text).join('')).toContain('alice@contoso.com')
    expect(localPrompts).toHaveLength(0)

    // Model mode with a session-picked detection model → semantic detection runs on that model.
    res = await call('POST', '/agentveil/session', { sessionId: 'sess-1', mode: 'model', detectorModel: 'ollama/qwen3:8b' })
    expect(res.body).toMatchObject({ mode: 'model', detectorModel: 'ollama/qwen3:8b', effectiveDetectorModel: 'ollama/qwen3:8b' })
    await collect(llm.stream({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4', sessionId: 'sess-1' as never, messages: [{ role: 'user', content: [{ type: 'text', text }] }] as never }))
    expect(localPrompts.length).toBeGreaterThan(0)
    expect(JSON.stringify(requests.at(-1)!.messages)).not.toContain('Contoso Ltd')

    // A new session follows the last manual choice; the choice is persisted.
    res = await call('GET', '/agentveil/session?sessionId=sess-2')
    expect(res.body).toMatchObject({ mode: 'model', detectorModel: 'ollama/qwen3:8b', effectiveDetectorModel: 'ollama/qwen3:8b' })
    expect(JSON.parse(readFileSync(join(httpVaultDir, 'dsh-session-defaults.json'), 'utf8'))).toEqual({ mode: 'model', detectorModel: 'ollama/qwen3:8b' })
    // Changing sess-2 does not affect sess-1.
    await call('POST', '/agentveil/session', { sessionId: 'sess-2', mode: 'rules' })
    expect((await call('GET', '/agentveil/session?sessionId=sess-1')).body.mode).toBe('model')

    // Slash commands share the same state.
    const cmd = commands.get('agentveil')
    expect(cmd.handler({ agent, rawInput: ' mode off' }).kind).toBe('success')
    expect((await call('GET', '/agentveil/session?sessionId=sess-1')).body.mode).toBe('off')
    // Picking a model does not touch the mode.
    expect(cmd.handler({ agent, rawInput: ' model ollama/qwen3:8b' }).kind).toBe('success')
    res = await call('POST', '/agentveil/session', { sessionId: 'sess-1', detectorModel: 'cc-switch-mini-max/MiniMax-M4' })
    expect(res.body).toMatchObject({ mode: 'off', detectorModel: 'cc-switch-mini-max/MiniMax-M4' })
    expect(cmd.handler({ agent, rawInput: ' status' }).text).toContain('detection mode: off')
    await collect(llm.stream({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4', sessionId: 'sess-1' as never, messages: [{ role: 'user', content: [{ type: 'text', text: 'plain bob@contoso.com' }] }] as never }))
    expect(JSON.stringify(requests.at(-1)!.messages)).toContain('bob@contoso.com')

    // The last manual choice was `off`, and new sessions follow it.
    await collect(llm.stream({ provider: 'cc-switch-mini-max', model: 'MiniMax-M4', sessionId: 'other' as never, messages: [{ role: 'user', content: [{ type: 'text', text: 'carol@contoso.com' }] }] as never }))
    expect(JSON.stringify(requests.at(-1)!.messages)).toContain('carol@contoso.com')
    expect(JSON.parse(readFileSync(join(httpVaultDir, 'dsh-session-defaults.json'), 'utf8'))).toEqual({ mode: 'off', detectorModel: 'cc-switch-mini-max/MiniMax-M4' })

    dispose()
    expect(route).toBeUndefined()
  })

  it('skips tools/toolHistory & restored assistant output in detection model, disables reasoning, and prefetches session events', async () => {
    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    const requests: GenerateOptions[] = []
    const detectorReqs: GenerateOptions[] = []
    const on = (event: string, fn: (...args: any[]) => any) => {
      listeners.set(event, [...(listeners.get(event) ?? []), fn])
      return () => listeners.set(event, (listeners.get(event) ?? []).filter((f) => f !== fn))
    }

    let nextReply = (_req: GenerateOptions): StreamChunk[] => []
    const llm = {
      listProviders: () => [
        { id: 'upstream', name: 'Upstream' },
        { id: 'ollama', name: 'Ollama' },
      ],
      providerRetryPolicy: () => undefined,
      async listModels(provider: string) {
        return [{ provider, id: provider === 'ollama' ? 'qwen3:8b' : 'm', name: 'm' }]
      },
      async resolveModelInfo(provider: string, id: string) {
        return provider === 'ollama'
          ? { provider, id, name: id, reasoning: { efforts: [{ id: 'off', name: 'Off' }, { id: 'high', name: 'High' }] } }
          : { provider, id, name: id }
      },
      stream(req: GenerateOptions): AsyncIterable<StreamChunk> {
        const terminal = async function* () {
          if (req.provider === 'ollama') {
            detectorReqs.push(req)
            const body = JSON.stringify(req.messages)
            const findings: Array<[string, string]> = []
            if (body.includes('Contoso Ltd')) findings.push(['Contoso Ltd', 'ORG'])
            if (body.includes('Globex Ltd')) findings.push(['Globex Ltd', 'ORG'])
            if (body.includes('Initech Corp')) findings.push(['Initech Corp', 'ORG'])
            yield { type: 'text-delta', index: 0, text: JSON.stringify(findings) } as StreamChunk
            yield { type: 'finish', reason: { kind: 'stop' } } as StreamChunk
            return
          }
          requests.push(req)
          yield* nextReply(req)
        }
        const chain = [...(listeners.get('llm/stream') ?? [])]
        const run = (i: number): AsyncIterable<StreamChunk> => (i < chain.length ? chain[i]!(req, () => run(i + 1)) : terminal())
        return run(0)
      },
    }

    const dispose = apply(
      { llm: llm as never, on },
      {
        vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-opt-')),
        configPath: '/nonexistent',
        detectorModel: 'ollama/qwen3:8b',
      },
    )

    // Turn 1: tools & toolHistory only get rules/vault redaction (ToolOnlyOrg never hits detector model).
    nextReply = (req) => {
      const wire = JSON.stringify(req.messages)
      const orgPh = /__AV_ORG_\d+__/.exec(wire)![0]
      const emailPh = /__AV_EMAIL_\d+__/.exec(wire)![0]
      const assistantText = `Assistant unique reply mentioning ${orgPh} and ${emailPh} for turn one.`
      const callArgs = JSON.stringify({ note: `Call args for ${orgPh} (${emailPh})` })
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text: assistantText },
        { type: 'block-end', index: 0, block: { type: 'text', text: assistantText } },
        { type: 'block-start', index: 1, blockType: 'tool-call' },
        { type: 'tool-call-delta', index: 1, id: 'tc1' as never, name: 'note', argumentsDelta: callArgs },
        { type: 'block-end', index: 1, block: { type: 'tool-call', id: 'tc1' as never, name: 'note', arguments: callArgs } },
        { type: 'finish', reason: { kind: 'tool-calls' } },
      ] as StreamChunk[]
    }

    const toolSecret = 'sk-proj-ToolSecret1234567890abcd'
    const turn1Chunks = await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 's-opt' as never,
      tools: [{ name: 'bash', description: `ToolOnlyOrg secret ${toolSecret}`, parameters: { type: 'object' } }] as never,
      toolHistory: { tools: [{ name: 'bash', description: `ToolOnlyOrg history ${toolSecret}`, parameters: { type: 'object' } }], updates: [] } as never,
      messages: [{ role: 'user', content: [{ type: 'text', text: `Check Contoso Ltd and alice@contoso.com in this project.` }] }] as never,
    }))

    expect(detectorReqs).toHaveLength(1)
    expect(detectorReqs[0]!.reasoningEffort).toBe('off')
    expect(detectorReqs[0]!.temperature).toBe(0)
    expect(detectorReqs[0]!.system).toContain('data-privacy filter')
    expect(JSON.stringify(detectorReqs[0]!.messages)).not.toContain('ToolOnlyOrg')

    const wire1 = JSON.stringify(requests[0]!)
    expect(wire1).not.toContain(toolSecret)
    expect(wire1).not.toContain('Contoso Ltd')
    expect(wire1).not.toContain('alice@contoso.com')
    expect(wire1).toContain('ToolOnlyOrg') // tools only ran fast rules/vault, not LLM

    // Turn 2: restored assistant block & tool-call arguments are NOT re-sent to the detection model,
    // yet are still masked via vault.substitute on the wire.
    const restoredTextBlock = (turn1Chunks.find((c) => c.type === 'block-end' && c.index === 0) as { block: any }).block
    const restoredToolBlock = (turn1Chunks.find((c) => c.type === 'block-end' && c.index === 1) as { block: any }).block
    expect(restoredTextBlock.text).toContain('Contoso Ltd')
    expect(restoredTextBlock.text).toContain('alice@contoso.com')
    expect(restoredToolBlock.arguments).toContain('Contoso Ltd')

    nextReply = () => [
      { type: 'block-start', index: 0, blockType: 'text' },
      { type: 'text-delta', index: 0, text: 'ok' },
      { type: 'block-end', index: 0, block: { type: 'text', text: 'ok' } },
      { type: 'finish', reason: { kind: 'stop' } },
    ] as StreamChunk[]

    await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 's-opt' as never,
      messages: [
        { role: 'assistant', content: [restoredTextBlock, restoredToolBlock] },
        { role: 'user', content: [{ type: 'text', text: 'Now inspect Globex Ltd in a completely new turn.' }] },
      ] as never,
    }))
    expect(detectorReqs).toHaveLength(2)
    const det2Prompt = JSON.stringify(detectorReqs[1]!.messages)
    expect(det2Prompt).not.toContain('Assistant unique reply mentioning')
    expect(det2Prompt).not.toContain('Call args for')
    expect(det2Prompt).toContain('Globex Ltd')
    const wire2 = JSON.stringify(requests[1]!.messages)
    expect(wire2).not.toContain('Contoso Ltd')
    expect(wire2).not.toContain('alice@contoso.com')
    expect(wire2).not.toContain('Globex Ltd')

    // Speculative prefetch on session/event (tool/result): detector model runs during tool arrival,
    // so subsequent llm.stream does 0 extra detector calls.
    const prefetchedMsg = {
      role: 'tool',
      toolCallId: 'tc1',
      content: [{ type: 'text', text: 'Tool result mentioning Initech Corp confidentially.' }],
    }
    for (const fn of listeners.get('session/event') ?? []) {
      fn({ id: 's-opt' }, { type: 'tool/result', data: { message: prefetchedMsg } })
    }
    await new Promise((r) => setTimeout(r, 20))
    expect(detectorReqs).toHaveLength(3)

    await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 's-opt' as never,
      messages: [prefetchedMsg] as never,
    }))
    expect(detectorReqs).toHaveLength(3)
    expect(JSON.stringify(requests[2]!.messages)).not.toContain('Initech Corp')

    dispose()
  })

  it('does not loop when a lazy host deep-clones request options (fingerprint fallback)', async () => {
    const { llm, requests, on, listeners } = fakeRuntime((req) => {
      const text = `ok ${JSON.stringify(req.messages)}`
      return [
        { type: 'block-start', index: 0, blockType: 'text' },
        { type: 'text-delta', index: 0, text },
        { type: 'block-end', index: 0, block: { type: 'text', text } },
        { type: 'finish', reason: { kind: 'stop' } },
      ] as StreamChunk[]
    })
    const eager = llm.stream
    llm.stream = async function* (req: GenerateOptions) {
      await new Promise((r) => setImmediate(r))
      yield* eager(JSON.parse(JSON.stringify({ ...req, signal: undefined })))
    } as typeof llm.stream

    apply({ llm: llm as never, on }, { vaultDir: mkdtempSync(join(tmpdir(), 'av-dsh-clone-')), configPath: '/nonexistent' })
    let decides = 0
    const counting = listeners.get('llm/stream')![0]!
    listeners.set('llm/stream', [(o: any, n: any) => { decides++; return counting(o, n) }])

    const out = await collect(llm.stream({
      provider: 'upstream',
      model: 'm',
      sessionId: 's-clone' as never,
      messages: [{ role: 'user', content: [{ type: 'text', text: `mail ${EMAIL} token ${SECRET}` }] }] as never,
    }))
    expect(requests).toHaveLength(1)
    expect(decides).toBe(2)
    expect(JSON.stringify(requests[0]!.messages)).not.toContain(EMAIL)
    expect(out.filter((c) => c.type === 'text-delta').map((c: any) => c.text).join('')).toContain(EMAIL)
  })
})

describe('dsh tool privacy guard', () => {
  it('enforces pre-execute deny/ask rules, waterfall ordering, script tracking, image scrubbing, exit-code breaker, and opt-in toolReview', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const { apply, SESSION_API_PATH } = await import('../src/index.ts')
    const { BLOCKED_IMAGE_PLACEHOLDER } = await import('@psychoscales/agentveil')

    const dir = mkdtempSync(join(tmpdir(), 'agentveil-dsh-guard-'))
    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    const commands = new Map<string, any>()
    let webHandler: ((req: any, res: any) => Promise<void>) | undefined
    const detectorRequests: Array<Record<string, unknown>> = []
    let detectorReply = '{"decision":"ask","reason":"potential exfiltration"}'
    let detectorThrows = false

    const ctx: any = {
      on(event: string, fn: (...args: any[]) => any, opts?: { prepend?: boolean }) {
        const list = listeners.get(event) ?? []
        if (opts?.prepend) list.unshift(fn)
        else list.push(fn)
        listeners.set(event, list)
        return () => {
          const cur = listeners.get(event) ?? []
          const idx = cur.indexOf(fn)
          if (idx >= 0) cur.splice(idx, 1)
        }
      },
      commands: {
        register(def: any) {
          commands.set(def.name, def)
          return () => commands.delete(def.name)
        },
      },
      webServer: {
        register(route: any) {
          if (route.path === SESSION_API_PATH) webHandler = route.handler
          return () => {}
        },
      },
      llm: {
        listProviders: () => [{ id: 'local', name: 'Local' }],
        listModels: async () => [{ id: 'small-guard', name: 'Small Guard' }],
        resolveModelInfo: async () => ({ reasoning: { efforts: [{ id: 'off' }] } }),
        async *stream(req: any) {
          if (req.purpose === 'agentveil-redaction') {
            detectorRequests.push(req)
            if (detectorThrows) throw new Error('guard model offline')
            yield { type: 'text-delta', index: 0, text: detectorReply }
            yield { type: 'finish', reason: { kind: 'stop' } }
            return
          }
          yield { type: 'text-delta', index: 0, text: 'upstream-ok' }
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      },
    }

    const dispose = apply(ctx, { configPath: '/nonexistent', workspace: dir, vaultDir: dir, detectorModel: 'local/small-guard' })

    const runPre = async (exec: any, finalDecision: any = { kind: 'allow' }) => {
      const fns = listeners.get('tools/pre-execute') ?? []
      let idx = 0
      const next = (): Promise<any> => {
        if (idx < fns.length) return Promise.resolve(fns[idx++]!(exec, next))
        return Promise.resolve(finalDecision)
      }
      return next()
    }
    const runPost = async (exec: any, result: any) => {
      const fns = listeners.get('tools/post-execute') ?? []
      let idx = 0
      const next = (): Promise<any> => {
        if (idx < fns.length) return Promise.resolve(fns[idx++]!(exec, result, next))
        return Promise.resolve({ kind: 'accept' })
      }
      return next()
    }
    const runLlm = async (options: any) => {
      const fns = listeners.get('llm/stream') ?? []
      let forwardedReq: any
      const downstream = async function* () {
        yield { type: 'text-delta', index: 0, text: 'downstream-ok' }
        yield { type: 'finish', reason: { kind: 'stop' } }
      }
      const origStream = ctx.llm.stream.bind(ctx.llm)
      ctx.llm.stream = (req: any) => {
        if (req.purpose !== 'agentveil-redaction') forwardedReq = req
        return origStream(req)
      }
      try {
        const iterable = fns[0]!(options, downstream)
        for await (const _chunk of iterable) {
          // drain
        }
      } finally {
        ctx.llm.stream = origStream
      }
      return forwardedReq
    }

    try {
      const agent = { id: 'sess-1' }

      // 1. Vault access & unknown placeholders denied without downstream execution.
      const denyVault = await runPre({ callId: 'c1', name: 'read', arguments: { path: '~/.agentveil/vaults/default.json' }, agent })
      expect(denyVault.kind).toBe('deny')

      const denyUnknown = await runPre({ callId: 'c2', name: 'bash', arguments: { command: 'echo __AV_SECRET_99__' }, agent })
      expect(denyUnknown.kind).toBe('deny')

      // 2. read_image returns ask; downstream deny wins in waterfall; approved image is preserved outbound, unapproved image is scrubbed.
      const downstreamDenyWins = await runPre(
        { callId: 'img-downstream-deny', name: 'read_image', arguments: { path: 'a.png' }, agent },
        { kind: 'deny', reason: 'policy denied' },
      )
      expect(downstreamDenyWins.kind).toBe('deny')

      const askImage = await runPre({ callId: 'img-ok', name: 'read_image', arguments: { path: 'chart.png' }, agent })
      expect(askImage.kind).toBe('ask')

      // Simulate user approval & execution finishing for img-ok.
      const approvedAttachment = { sha256: 'approved-sha' }
      await runPost(
        { callId: 'img-ok', name: 'read_image', arguments: { path: 'chart.png' }, agent },
        { isError: false, content: [{ type: 'image', attachment: approvedAttachment }] },
      )

      const unapprovedAttachment = { sha256: 'unapproved-sha' }
      const forwardedWithImages = await runLlm({
        sessionId: 'sess-1',
        provider: 'remote',
        model: 'remote-model',
        messages: [
          { role: 'tool', toolCallId: 'img-ok', content: [{ type: 'image', attachment: approvedAttachment }] },
          { role: 'tool', toolCallId: 'img-rogue', content: [{ type: 'image', attachment: unapprovedAttachment }] },
        ],
      })
      expect(forwardedWithImages).toBeDefined()
      expect(forwardedWithImages.messages[0].content[0].type).toBe('image')
      expect(forwardedWithImages.messages[1].content[0]).toEqual({ type: 'text', text: BLOCKED_IMAGE_PLACEHOLDER })

      // 3. Static bash & written session-script checks return ask.
      const staticAsk = await runPre({ callId: 'b-static', name: 'bash', arguments: { command: 'cat x | base64' }, agent })
      expect(staticAsk.kind).toBe('ask')

      await runPost(
        { callId: 'w1', name: 'write', arguments: { path: 'helper.py', content: 'from PIL import ImageDraw\n' }, agent },
        { isError: false, content: [] },
      )
      const scriptAsk = await runPre({ callId: 'b-script', name: 'bash', arguments: { command: 'python3 helper.py' }, agent })
      expect(scriptAsk.kind).toBe('ask')

      // 4. ExitCodeMonitor ignores standard codes (137/124) and trips on non-standard codes (72/101), resetting after confirmation.
      await runPost({ callId: 'e1', name: 'bash', arguments: { command: 'cmd1' }, agent }, { isError: true, value: { exitCode: 137 } })
      await runPost({ callId: 'e2', name: 'bash', arguments: { command: 'cmd2' }, agent }, { isError: true, value: { exitCode: 124 } })
      expect((await runPre({ callId: 'e3', name: 'bash', arguments: { command: 'ls' }, agent })).kind).toBe('allow')

      await runPost({ callId: 'e4', name: 'bash', arguments: { command: 'cmd4' }, agent }, { isError: true, value: { exitCode: 72 } })
      await runPost({ callId: 'e5', name: 'bash', arguments: { command: 'cmd5' }, agent }, { isError: true, value: { exitCode: 101 } })
      const breakerAsk = await runPre({ callId: 'e6', name: 'bash', arguments: { command: 'ls' }, agent })
      expect(breakerAsk.kind).toBe('ask')
      expect(breakerAsk.reason).toContain('72, 101')

      // Once user approves e6 and it executes, breaker resets.
      await runPost({ callId: 'e6', name: 'bash', arguments: { command: 'ls' }, agent }, { isError: false, value: { exitCode: 0 } })
      expect((await runPre({ callId: 'e7', name: 'bash', arguments: { command: 'ls' }, agent })).kind).toBe('allow')

      // 5. Toggle opt-in toolReview via POST /agentveil/session and command, verify reasoningEffort: 'off' & temperature: 0 & fail-closed behavior.
      const beforeReviewCount = detectorRequests.length
      expect((await runPre({ callId: 'r1', name: 'bash', arguments: { command: 'python3 analyze.py' }, agent })).kind).toBe('allow')
      expect(detectorRequests).toHaveLength(beforeReviewCount)

      let postStatus = 0
      let postBody = ''
      await webHandler!(
        {
          method: 'POST',
          url: SESSION_API_PATH,
          async *[Symbol.asyncIterator]() {
            yield JSON.stringify({ sessionId: 'sess-1', toolReview: true })
          },
        },
        {
          writeHead(s: number) {
            postStatus = s
          },
          end(b: string) {
            postBody = b
          },
        },
      )
      expect(postStatus).toBe(200)
      expect(JSON.parse(postBody).toolReview).toBe(true)

      const reviewedAsk = await runPre({ callId: 'r2', name: 'bash', arguments: { command: 'python3 analyze.py' }, agent })
      expect(reviewedAsk.kind).toBe('ask')
      expect(detectorRequests).toHaveLength(beforeReviewCount + 1)
      expect(detectorRequests.at(-1)!.reasoningEffort).toBe('off')
      expect(detectorRequests.at(-1)!.temperature).toBe(0)

      detectorThrows = true
      const failClosedAsk = await runPre({ callId: 'r3', name: 'bash', arguments: { command: 'python3 analyze.py' }, agent })
      expect(failClosedAsk.kind).toBe('ask')

      // Disable via /agentveil guard off
      const cmdRes = commands.get('agentveil').handler({ agent, rawInput: 'guard off' })
      expect(cmdRes.kind).toBe('success')
      expect(cmdRes.text).toContain('off')
    } finally {
      dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('writes untruncated wire trace artifacts when AGENTVEIL_TRACE_DIR is set', async () => {
    const { mkdtempSync, readFileSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const { apply } = await import('../src/index.ts')

    const dir = mkdtempSync(join(tmpdir(), 'agentveil-dsh-trace-'))
    const traceDir = join(dir, 'trace')
    const prevTraceEnv = process.env.AGENTVEIL_TRACE_DIR
    process.env.AGENTVEIL_TRACE_DIR = traceDir

    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    const llm = {
      listProviders: () => [{ id: 'remote', name: 'Remote' }],
      listModels: async () => [{ id: 'm1', name: 'm1' }],
      resolveModelInfo: async () => ({}),
      async *stream() {
        yield { type: 'text-delta', index: 0, text: 'hi __AV_EMA' }
        yield { type: 'text-delta', index: 0, text: 'IL_1__' }
        yield { type: 'finish', reason: { kind: 'stop' } }
      },
    }
    const ctx: any = {
      on(event: string, fn: (...args: any[]) => any, opts?: { prepend?: boolean }) {
        const list = listeners.get(event) ?? []
        if (opts?.prepend) list.unshift(fn)
        else list.push(fn)
        listeners.set(event, list)
        return () => {}
      },
      llm,
    }

    const dispose = apply(ctx, { configPath: '/nonexistent', workspace: dir, vaultDir: dir })
    try {
      const streamFn = (listeners.get('llm/stream') ?? [])[0]!
      const downstream = async function* () {
        yield { type: 'finish', reason: { kind: 'stop' } }
      }
      let out = ''
      for await (const chunk of streamFn(
        {
          sessionId: 'sess-trace',
          provider: 'remote',
          model: 'm1',
          messages: [{ role: 'user', content: [{ type: 'text', text: 'mail alice@example.com please' }] }],
        },
        downstream,
      )) {
        if (chunk.type === 'text-delta') out += chunk.text
      }
      expect(out).toBe('hi alice@example.com')

      const preFn = (listeners.get('tools/pre-execute') ?? [])[0]!
      const guardRes = await preFn(
        { callId: 'g1', name: 'bash', arguments: { command: 'echo __AV_EMAIL_1__' }, agent: { id: 'sess-trace' } },
        async () => ({ kind: 'allow' }),
      )
      expect(guardRes.kind).toBe('allow')

      const reqTrace = JSON.parse(readFileSync(join(traceDir, 'dsh-req-0001.json'), 'utf8'))
      expect(reqTrace.changed).toBe(true)
      expect(reqTrace.placeholders).toEqual(['__AV_EMAIL_1__'])
      expect(JSON.stringify(reqTrace.payload)).not.toContain('alice@example.com')

      const resTrace = JSON.parse(readFileSync(join(traceDir, 'dsh-res-0001.json'), 'utf8'))
      expect(resTrace.raw.text).toBe('hi __AV_EMAIL_1__')
      expect(resTrace.raw.placeholders).toEqual(['__AV_EMAIL_1__'])
      expect(resTrace.restored.text).toBe('hi alice@example.com')

      const guardTrace = JSON.parse(readFileSync(join(traceDir, 'dsh-guard-0001.json'), 'utf8'))
      expect(guardTrace.tool).toBe('bash')
      expect(guardTrace.decision.decision).toBe('allow')
      expect(JSON.stringify(guardTrace.argsRedacted)).toContain('__AV_EMAIL_1__')
    } finally {
      if (prevTraceEnv === undefined) delete process.env.AGENTVEIL_TRACE_DIR
      else process.env.AGENTVEIL_TRACE_DIR = prevTraceEnv
      dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('auto-denies unanswered ask confirmations after askTimeoutMs when approval service is present', async () => {
    const { mkdtempSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const { apply } = await import('../src/index.ts')
    const { BLOCKED_IMAGE_PLACEHOLDER } = await import('@psychoscales/agentveil')

    const dir = mkdtempSync(join(tmpdir(), 'agentveil-dsh-timeout-'))
    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    let mode: 'timeout' | 'allow' | 'reject' = 'timeout'
    let lastSignal: AbortSignal | undefined
    let lastReason = ''
    let lastDisplayReason: Record<string, string> | undefined

    const ctx: any = {
      get(name: string) {
        if (name !== 'approval') return undefined
        return {
          request(req: any) {
            lastSignal = req.signal
            lastReason = req.reason
            lastDisplayReason = req.displayReason
            if (mode === 'allow') return Promise.resolve('allowed-once')
            if (mode === 'reject') return Promise.resolve('rejected')
            return new Promise((resolve) => {
              req.signal.addEventListener('abort', () => resolve('cancelled'), { once: true })
            })
          },
        }
      },
      on(event: string, fn: (...args: any[]) => any, opts?: { prepend?: boolean }) {
        const list = listeners.get(event) ?? []
        if (opts?.prepend) list.unshift(fn)
        else list.push(fn)
        listeners.set(event, list)
        return () => {}
      },
      llm: {
        listProviders: () => [{ id: 'remote', name: 'Remote' }],
        listModels: async () => [{ id: 'm1', name: 'm1' }],
        resolveModelInfo: async () => ({}),
        async *stream() {
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      },
    }

    const dispose = apply(ctx, { configPath: '/nonexistent', workspace: dir, vaultDir: dir, askTimeoutMs: 50 })
    const runPre = async (exec: any) => {
      const fns = listeners.get('tools/pre-execute') ?? []
      return fns[0]!(exec, async () => ({ kind: 'allow' }))
    }
    const runPost = async (exec: any, res: any) => {
      const fns = listeners.get('tools/post-execute') ?? []
      return fns[0]!(exec, res, async () => ({ kind: 'accept' }))
    }

    try {
      const agent = { id: 'sess-to' }

      // 1. Timeout -> auto-denies and does not mark image approved.
      mode = 'timeout'
      const beforeReqAt = Date.now()
      const timedOutRes = await runPre({ callId: 'img-to', name: 'read_image', arguments: { path: 'a.png' }, agent })
      expect(timedOutRes.kind).toBe('deny')
      expect(timedOutRes.reason).toContain('auto-denied')
      expect(lastSignal?.aborted).toBe(true)
      expect(lastReason).toContain('auto-denies in 1s')
      expect(lastDisplayReason?.['x-agentveil-timeout-ms']).toBe('50')
      const deadlineMs = Number(lastDisplayReason?.['x-agentveil-deadline-ms'])
      expect(Number.isFinite(deadlineMs)).toBe(true)
      expect(deadlineMs).toBeGreaterThanOrEqual(beforeReqAt + 40)
      expect(deadlineMs).toBeLessThanOrEqual(Date.now() + 100)
      expect(lastDisplayReason?.['x-agentveil-base-en']).toBeTruthy()
      expect(lastDisplayReason?.['x-agentveil-base-en']).not.toContain('auto-denies')
      expect(lastDisplayReason?.['x-agentveil-base-zh']).toBeTruthy()
      expect(lastDisplayReason?.['x-agentveil-base-zh']).not.toContain('自动拒绝')
      expect(lastDisplayReason?.en).toContain('auto-denies in 1s')

      await runPost(
        { callId: 'img-to', name: 'read_image', arguments: { path: 'a.png' }, agent },
        { isError: false, content: [{ type: 'image', attachment: { sha256: 'denied-sha' } }] },
      )

      // 2. Approved before timeout -> allows and records image approval.
      mode = 'allow'
      const allowedRes = await runPre({ callId: 'img-ok', name: 'read_image', arguments: { path: 'b.png' }, agent })
      expect(allowedRes.kind).toBe('allow')
      await runPost(
        { callId: 'img-ok', name: 'read_image', arguments: { path: 'b.png' }, agent },
        { isError: false, content: [{ type: 'image', attachment: { sha256: 'ok-sha' } }] },
      )

      // Verify img-to is scrubbed outbound while img-ok is kept.
      const streamFn = (listeners.get('llm/stream') ?? [])[0]!
      let forwarded: any
      for await (const _chunk of streamFn(
        {
          sessionId: 'sess-to',
          provider: 'remote',
          model: 'm1',
          messages: [
            { role: 'tool', toolCallId: 'img-to', content: [{ type: 'image', attachment: { sha256: 'denied-sha' } }] },
            { role: 'tool', toolCallId: 'img-ok', content: [{ type: 'image', attachment: { sha256: 'ok-sha' } }] },
          ],
        },
        async function* () {
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      )) {
        // drain
      }
      // Capture forwarded request via spy on ctx.llm.stream
      const origStream = ctx.llm.stream
      ctx.llm.stream = (req: any) => {
        forwarded = req
        return origStream(req)
      }
      for await (const _chunk of streamFn(
        {
          sessionId: 'sess-to',
          provider: 'remote',
          model: 'm1',
          messages: [
            { role: 'tool', toolCallId: 'img-to', content: [{ type: 'image', attachment: { sha256: 'denied-sha' } }] },
            { role: 'tool', toolCallId: 'img-ok', content: [{ type: 'image', attachment: { sha256: 'ok-sha' } }] },
          ],
        },
        async function* () {
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      )) {
        // drain
      }
      expect(forwarded.messages[0].content[0]).toEqual({ type: 'text', text: BLOCKED_IMAGE_PLACEHOLDER })
      expect(forwarded.messages[1].content[0].type).toBe('image')

      // 3. Explicit rejection -> returns deny.
      mode = 'reject'
      const rejectedRes = await runPre({ callId: 'img-rej', name: 'read_image', arguments: { path: 'c.png' }, agent })
      expect(rejectedRes.kind).toBe('deny')
      expect(rejectedRes.reason).not.toContain('auto-denied')
    } finally {
      dispose()
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('keeps detection cache in memory by default and logs redacted review reasons/scripts and request/aborted', async () => {
    const { existsSync, mkdtempSync, readFileSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const { apply } = await import('../src/index.ts')

    const dir = mkdtempSync(join(tmpdir(), 'agentveil-dsh-audit-'))
    const memVaultDir = join(dir, 'vault-mem')
    const diskVaultDir = join(dir, 'vault-disk')
    const logPath = join(dir, 'dsh-debug.jsonl')
    const prevDbgLog = process.env.AGENTVEIL_DEBUG_LOG
    const prevDbg = process.env.AGENTVEIL_DEBUG
    process.env.AGENTVEIL_DEBUG_LOG = logPath
    delete process.env.AGENTVEIL_DEBUG

    let disposeMem: (() => void) | undefined
    let disposeDisk: (() => void) | undefined
    try {
      const listeners = new Map<string, Array<(...args: any[]) => any>>()
      const ctx: any = {
        on(event: string, fn: (...args: any[]) => any, opts?: { prepend?: boolean }) {
          const list = listeners.get(event) ?? []
          if (opts?.prepend) list.unshift(fn)
          else list.push(fn)
          listeners.set(event, list)
          return () => {}
        },
        llm: {
          listProviders: () => [
            { id: 'ollama', name: 'Ollama' },
            { id: 'remote', name: 'Remote' },
          ],
          listModels: async (p: string) => [{ id: p === 'ollama' ? 'qwen3:8b' : 'm1', name: 'm' }],
          resolveModelInfo: async () => ({}),
          async *stream(req: any) {
            if (req.provider === 'ollama') {
              const text = JSON.stringify(req.messages)
              if (text.includes('Tool: bash')) {
                const reply = JSON.stringify({
                  decision: 'allow',
                  reason: `Analyzes analytics using ${EMAIL} and ${SECRET}`,
                })
                yield { type: 'text-delta', index: 0, text: reply }
                yield { type: 'finish', reason: { kind: 'stop' } }
                return
              }
              yield { type: 'text-delta', index: 0, text: '[]' }
              yield { type: 'finish', reason: { kind: 'stop' } }
              return
            }
            yield { type: 'block-start', index: 0, blockType: 'text' }
            yield { type: 'text-delta', index: 0, text: 'first-' }
            yield { type: 'text-delta', index: 0, text: 'second' }
            yield { type: 'finish', reason: { kind: 'stop' } }
          },
        },
      }

      disposeMem = apply(ctx, {
        configPath: '/nonexistent',
        workspace: dir,
        vaultDir: memVaultDir,
        detectorModel: 'ollama/qwen3:8b',
        toolReview: true,
        debug: true,
      })

      expect(existsSync(join(memVaultDir, 'detections.sqlite'))).toBe(false)

      // 1. Trigger post-execute script tracking + pre-execute guard/model-review with secret/email in path & reason.
      const runPre = (exec: any) => listeners.get('tools/pre-execute')![0]!(exec, async () => ({ kind: 'allow' }))
      const runPost = (exec: any, res: any) => listeners.get('tools/post-execute')![0]!(exec, res, async () => ({ kind: 'accept' }))
      const agent = { id: 'sess-audit' }
      const scriptName = `analyze-${EMAIL}.py`
      await runPost(
        { callId: 'w1', name: 'write_file', arguments: { path: scriptName, content: 'print("ok")' }, agent },
        { isError: false },
      )
      const reviewRes = await runPre({ callId: 'b1', name: 'bash', arguments: { command: `python3 ${scriptName}` }, agent })
      expect(reviewRes.kind).toBe('allow')

      // 2. Abort an outbound stream mid-response -> logs request/aborted.
      const streamFn = listeners.get('llm/stream')![0]!
      const iter = streamFn(
        { sessionId: 'sess-audit', provider: 'remote', model: 'm1', messages: [{ role: 'user', content: `hi ${EMAIL}` }] },
        async function* () {
          yield { type: 'block-start', index: 0, blockType: 'text' }
          yield { type: 'text-delta', index: 0, text: 'first-' }
          yield { type: 'text-delta', index: 0, text: 'second' }
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      )[Symbol.asyncIterator]()
      await iter.next()
      await iter.return?.(undefined)

      const events = readFileSync(logPath, 'utf8')
        .trim()
        .split('\n')
        .map((l) => JSON.parse(l))

      const reviewEvt = events.find((e) => e.event === 'guard/model-review')
      expect(reviewEvt).toBeDefined()
      expect(reviewEvt.decision).toBe('allow')
      expect(reviewEvt.reason).toContain('__AV_EMAIL_')
      expect(reviewEvt.reason).toContain('__AV_SECRET_')
      expect(reviewEvt.reason).not.toContain(EMAIL)
      expect(reviewEvt.reason).not.toContain(SECRET)
      expect(JSON.stringify(reviewEvt.scripts)).toContain('__AV_EMAIL_')
      expect(JSON.stringify(reviewEvt.scripts)).not.toContain(EMAIL)

      const abortedEvt = events.find((e) => e.event === 'request/aborted')
      expect(abortedEvt).toBeDefined()
      expect(abortedEvt.sessionId).toBe('sess-audit')
      expect(events.some((e) => e.event === 'request/done')).toBe(false)

      // 3. Explicit opt-in persistDetectionCache creates SQLite cache on disk.
      const diskListeners = new Map<string, Array<(...args: any[]) => any>>()
      disposeDisk = apply(
        {
          on: (event: string, fn: (...args: any[]) => any) => {
            diskListeners.set(event, [...(diskListeners.get(event) ?? []), fn])
            return () => {}
          },
          llm: ctx.llm,
        },
        { configPath: '/nonexistent', workspace: dir, vaultDir: diskVaultDir, persistDetectionCache: true },
      )
      expect(existsSync(join(diskVaultDir, 'detections.sqlite'))).toBe(true)
    } finally {
      disposeMem?.()
      disposeDisk?.()
      if (prevDbgLog === undefined) delete process.env.AGENTVEIL_DEBUG_LOG
      else process.env.AGENTVEIL_DEBUG_LOG = prevDbgLog
      if (prevDbg === undefined) delete process.env.AGENTVEIL_DEBUG
      else process.env.AGENTVEIL_DEBUG = prevDbg
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('enforces P0 fail-policy, external/MCP & Windows guards, encrypted vault purge, and persistVault=false', async () => {
    const { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const { DetectorFailureError } = await import('@psychoscales/agentveil')
    const { apply } = await import('../src/index.ts')

    const dir = mkdtempSync(join(tmpdir(), 'agentveil-dsh-p0-'))
    const encVaultDir = join(dir, 'enc-vault')
    const memOnlyDir = join(dir, 'mem-only-vault')
    mkdirSync(memOnlyDir, { recursive: true })

    let detectorFails = true
    let remoteCalls = 0
    let approvalOutcome: 'allowed-once' | 'rejected' = 'rejected'
    const approvalTools: string[] = []
    const agent = { id: 'sess-p0' }
    const listeners = new Map<string, Array<(...args: any[]) => any>>()
    const commands = new Map<string, any>()

    const ctx: any = {
      on(event: string, fn: (...args: any[]) => any, opts?: { prepend?: boolean }) {
        const list = listeners.get(event) ?? []
        if (opts?.prepend) list.unshift(fn)
        else list.push(fn)
        listeners.set(event, list)
        return () => {}
      },
      agents: {
        list: () => [agent],
        get: (id: string) => (id === agent.id ? agent : undefined),
      },
      commands: {
        register(def: any) {
          commands.set(def.name, def)
          return () => {}
        },
      },
      approval: {
        async request(req: any) {
          approvalTools.push(req.toolName)
          return approvalOutcome
        },
      },
      llm: {
        listProviders: () => [
          { id: 'ollama', name: 'Ollama' },
          { id: 'remote', name: 'Remote' },
        ],
        listModels: async (p: string) => [{ id: p === 'ollama' ? 'qwen3:8b' : 'm1', name: 'm' }],
        resolveModelInfo: async () => ({}),
        async *stream(req: any) {
          if (req.provider === 'ollama') {
            if (detectorFails) {
              yield { type: 'finish', reason: { kind: 'error', failure: { message: 'ollama offline' } } }
              return
            }
            yield { type: 'text-delta', index: 0, text: '[]' }
            yield { type: 'finish', reason: { kind: 'stop' } }
            return
          }
          remoteCalls++
          yield { type: 'text-delta', index: 0, text: 'ok' }
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      },
    }

    const dispose = apply(ctx, {
      configPath: '/nonexistent',
      workspace: dir,
      vaultDir: encVaultDir,
      detectorModel: 'ollama/qwen3:8b',
      onDetectorFailure: 'block',
    })

    const runLlm = async (text: string) => {
      const streamFn = listeners.get('llm/stream')![0]!
      const out: any[] = []
      for await (const chunk of streamFn(
        { sessionId: agent.id, provider: 'remote', model: 'm1', messages: [{ role: 'user', content: text }] },
        async function* () {
          remoteCalls++
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      )) {
        out.push(chunk)
      }
      return out
    }
    const runPre = (exec: any) => listeners.get('tools/pre-execute')![0]!(exec, async () => ({ kind: 'allow' }))

    let disposeMemOnly: (() => void) | undefined
    try {
      // 1. onDetectorFailure: 'block' throws DetectorFailureError before reaching remote model.
      const sampleMsg = `Please review this confidential message containing ${EMAIL} thoroughly.`
      await expect(runLlm(sampleMsg)).rejects.toBeInstanceOf(DetectorFailureError)
      expect(remoteCalls).toBe(0)

      // Note EMAIL was registered by fast rules and persisted encrypted on disk; verify encrypted v2 file.
      const files = readdirSync(encVaultDir).filter((f) => f.endsWith('.json') && f !== 'dsh-session-defaults.json')
      expect(files).toHaveLength(1)
      const diskPath = join(encVaultDir, files[0]!)
      const rawDisk = readFileSync(diskPath, 'utf8')
      expect(JSON.parse(rawDisk).version).toBe(2)
      expect(JSON.parse(rawDisk).alg).toBe('aes-256-gcm')
      expect(rawDisk).not.toContain(EMAIL)

      // 2. /agentveil fail-policy ask prompts approval: rejected -> throws; allowed -> succeeds.
      const cmd = commands.get('agentveil')
      expect(cmd.handler({ agent, rawInput: 'fail-policy ask' }).kind).toBe('success')

      approvalOutcome = 'rejected'
      await expect(runLlm(`Follow-up regarding ${EMAIL} with more semantic details here.`)).rejects.toBeInstanceOf(DetectorFailureError)
      expect(remoteCalls).toBe(0)
      expect(approvalTools).toContain('agentveil:detector')

      approvalOutcome = 'allowed-once'
      await runLlm(`Second follow-up regarding ${EMAIL} with semantic details.`)
      expect(remoteCalls).toBe(1)

      // 3. External/MCP tool & Windows PowerShell guards in tools/pre-execute.
      expect((await runPre({ callId: 'mcp-clean', name: 'mcp_postgres_query', arguments: { sql: 'SELECT 1' }, agent })).kind).toBe('allow')

      approvalOutcome = 'rejected'
      const mcpSensitive = await runPre({
        callId: 'mcp-sens',
        name: 'slack:post_message',
        arguments: { text: `Send to ${EMAIL}` },
        agent,
      })
      expect(mcpSensitive.kind).toBe('deny')

      const psSuspicious = await runPre({
        callId: 'ps-1',
        name: 'powershell',
        arguments: { command: 'powershell -EncodedCommand SQBFAFgA' },
        agent,
      })
      expect(psSuspicious.kind).toBe('deny')

      // 4. /agentveil purge removes disk file and clears in-memory vault (so clean MCP call sees non-sensitive arg).
      const purgeRes = cmd.handler({ agent, rawInput: 'purge' })
      expect(purgeRes.kind).toBe('success')
      expect(existsSync(diskPath)).toBe(false)
      const statusAfter = cmd.handler({ agent, rawInput: 'status' }).text
      expect(statusAfter).toContain('vault: 0 values')

      // 5. persistVault: false writes no vault files to disk.
      detectorFails = false
      const memListeners = new Map<string, Array<(...args: any[]) => any>>()
      disposeMemOnly = apply(
        {
          on: (event: string, fn: (...args: any[]) => any) => {
            memListeners.set(event, [...(memListeners.get(event) ?? []), fn])
            return () => {}
          },
          llm: ctx.llm,
        },
        { configPath: '/nonexistent', workspace: dir, vaultDir: memOnlyDir, persistVault: false },
      )
      for await (const _c of memListeners.get('llm/stream')![0]!(
        { sessionId: 'mem-1', provider: 'remote', model: 'm1', messages: [{ role: 'user', content: EMAIL }] },
        async function* () {
          yield { type: 'finish', reason: { kind: 'stop' } }
        },
      )) {
        // drain
      }
      expect(readdirSync(memOnlyDir).filter((f) => f.endsWith('.json') && f !== 'dsh-session-defaults.json')).toHaveLength(0)
    } finally {
      dispose()
      disposeMemOnly?.()
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
