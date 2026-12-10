import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it, vi } from 'vitest'

const CLIENT_JS_PATH = resolve(import.meta.dirname, '../client/client.js')

interface FakeElement {
  tagName: string
  className: string
  disabled?: boolean
  parentNode: FakeElement | null
  children: FakeElement[]
  nextElementSibling: FakeElement | null
  attrs: Record<string, string>
  style: Record<string, string>
  textContent: string
  setAttribute(k: string, v: string): void
  getAttribute(k: string): string | undefined
  appendChild(child: FakeElement): FakeElement
  removeChild(child: FakeElement): FakeElement
  querySelector(selector: string): FakeElement | null
}

function createFakeElement(tagName: string, className = ''): FakeElement {
  const el: FakeElement = {
    tagName: tagName.toUpperCase(),
    className,
    parentNode: null,
    children: [],
    nextElementSibling: null,
    attrs: {},
    style: {},
    textContent: '',
    setAttribute(k: string, v: string) {
      this.attrs[k] = v
    },
    getAttribute(k: string) {
      return this.attrs[k]
    },
    appendChild(child: FakeElement) {
      if (child.parentNode && child.parentNode !== this) {
        child.parentNode.removeChild(child)
      }
      if (!this.children.includes(child)) this.children.push(child)
      child.parentNode = this
      return child
    },
    removeChild(child: FakeElement) {
      const idx = this.children.indexOf(child)
      if (idx >= 0) this.children.splice(idx, 1)
      if (child.parentNode === this) child.parentNode = null
      return child
    },
    querySelector(selector: string): FakeElement | null {
      const match = (node: FakeElement): boolean => {
        if (selector === 'button[class*="reject"]') {
          return node.tagName === 'BUTTON' && node.className.includes('reject')
        }
        if (selector === '[data-approval-scroll]') {
          return 'data-approval-scroll' in node.attrs
        }
        if (selector === '[data-agentveil-countdown="1"]') {
          return node.attrs['data-agentveil-countdown'] === '1'
        }
        if (selector === 'button') {
          return node.tagName === 'BUTTON'
        }
        return false
      }
      for (const child of this.children) {
        if (match(child)) return child
        const nested = child.querySelector(selector)
        if (nested) return nested
      }
      return null
    },
  }
  return el
}

function loadClientModule(opts?: {
  wrapNode?: FakeElement | null
  computedStyle?: { display?: string; columnGap?: string; gap?: string }
}) {
  const src = readFileSync(CLIENT_JS_PATH, 'utf8')
  let loadedExports: Record<string, any> | undefined
  const effects: Array<() => unknown> = []

  const fakeReact = {
    Fragment: Symbol('Fragment'),
    createElement: (type: unknown, props: Record<string, unknown> | null, ...children: unknown[]) => ({
      type,
      props,
      children,
    }),
    useState: <T,>(init: T): [T, () => void] => [init, () => {}],
    useCallback: <T,>(fn: T) => fn,
    useRef: <T,>(init: T) => ({ current: opts?.wrapNode !== undefined && init === null ? opts.wrapNode : init }),
    useEffect: (fn: () => unknown) => {
      effects.push(fn)
    },
  }

  const fakeUi = {
    SettingsFormModel: class {
      field() { return {} }
      shell() { return {} }
      bind() { return {} }
      actions() { return {} }
      dispose() {}
    },
    settingsTextField: (k: string) => k,
    SettingsValueField: () => null,
    SettingsForm: () => null,
  }

  const fakeWindow = {
    innerHeight: 900,
    getComputedStyle: () => opts?.computedStyle ?? { display: 'inline-flex', columnGap: '6px', gap: '6px' },
    __ModuleLoader__: {
      load(entry: { id: string; factory: (req: (id: string) => unknown) => Record<string, any> }) {
        loadedExports = entry.factory((id) => {
          if (id === 'react') return fakeReact
          if (id === '@deepseek-ai/dsh-client-ui-primitives') return fakeUi
          return {}
        })
      },
    },
  }

  const run = new Function('window', src)
  run(fakeWindow)
  if (!loadedExports) throw new Error('client.js failed to register module')
  return { mod: loadedExports, effects }
}

describe('dsh web client approval countdown', () => {
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
  })

  it('selects only agentveil approvals carrying countdown metadata', () => {
    const { mod } = loadClientModule()
    expect(mod.selectAgentveilApproval(null)).toBeNull()
    expect(mod.selectAgentveilApproval({ kind: 'question', key: 'q:1' })).toBeNull()
    expect(mod.selectAgentveilApproval({ kind: 'approval', key: 'a:1', displayReason: { en: 'plain' } })).toBeNull()
    expect(
      mod.selectAgentveilApproval({
        kind: 'approval',
        key: 'a:2',
        displayReason: { en: 'plain', 'x-agentveil-timeout-ms': '0' },
      }),
    ).toBeNull()

    const pending = {
      kind: 'approval',
      key: 'approval:10',
      displayReason: {
        en: 'Confirm (auto-denies in 15s if unanswered)',
        'x-agentveil-timeout-ms': '15000',
        'x-agentveil-deadline-ms': '1700000015000',
      },
    }
    expect(mod.selectAgentveilApproval(pending)).toEqual({
      approval: pending,
      timeoutMs: 15000,
      deadlineMs: 1700000015000,
    })

    // Deadline alone is also valid.
    expect(
      mod.selectAgentveilApproval({
        kind: 'approval',
        key: 'approval:11',
        displayReason: { en: 'Confirm', 'x-agentveil-deadline-ms': '1700000015000' },
      }),
    ).toEqual({
      approval: expect.objectContaining({ key: 'approval:11' }),
      timeoutMs: 0,
      deadlineMs: 1700000015000,
    })
  })

  it('caches resolved deadline per approval key and corrects clock skew', () => {
    const { mod } = loadClientModule()
    const now = 1_000_000

    // Normal in-range deadline is preserved and cached across remounts.
    expect(mod.resolveApprovalDeadline('k-ok', 15000, now + 14800, now)).toBe(now + 14800)
    expect(mod.resolveApprovalDeadline('k-ok', 15000, now + 5000, now + 1000)).toBe(now + 14800)

    // Large clock skew falls back to now + timeoutMs.
    expect(mod.resolveApprovalDeadline('k-skew-future', 15000, now + 60_000, now)).toBe(now + 15000)
    expect(mod.resolveApprovalDeadline('k-skew-past', 15000, now - 10_000, now)).toBe(now + 15000)

    // Timeout-only fallback uses now + timeoutMs.
    expect(mod.resolveApprovalDeadline('k-timeout-only', 12000, 0, now)).toBe(now + 12000)
  })

  it('computes ticking countdown seconds and clamps timer jitter', () => {
    const { mod } = loadClientModule()
    const deadline = 100_000
    expect(mod.remainingCountdownSeconds(deadline, 15000, 84_999)).toBe(15)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 85_000)).toBe(15)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 85_500)).toBe(15)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 86_000)).toBe(14)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 99_001)).toBe(1)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 100_000)).toBe(0)
    expect(mod.remainingCountdownSeconds(deadline, 15000, 105_000)).toBe(0)
  })

  it('resolves clean base approval title without static timeout suffix', () => {
    const { mod } = loadClientModule()
    const resolveZh = (r: Record<string, string>) => r.zh ?? r.en
    const resolveEn = (r: Record<string, string>) => r.en

    const approval = {
      toolName: 'bash',
      reason: 'Raw command suspicious (auto-denies in 15s if unanswered)',
      displayReason: {
        en: 'Command suspicious (auto-denies in 15s if unanswered)',
        zh: '命令可疑（15秒内未确认将自动拒绝）',
        'x-agentveil-base-en': 'Command suspicious',
        'x-agentveil-base-zh': '命令可疑',
      },
    }
    expect(mod.resolveApprovalTitle(approval, resolveZh, 'fallback')).toBe('命令可疑')
    expect(mod.resolveApprovalTitle(approval, resolveEn, 'fallback')).toBe('Command suspicious')

    expect(
      mod.resolveApprovalTitle(
        { displayReason: { en: 'Fallback display', zh: '回退文案' } },
        resolveZh,
        'fallback',
      ),
    ).toBe('回退文案')
    expect(mod.resolveApprovalTitle({ reason: 'Plain reason' }, undefined, 'fallback')).toBe('Plain reason')
    expect(mod.resolveApprovalTitle({}, undefined, 'fallback')).toBe('fallback')
  })

  it('finds the reject button directly or via the scroll+actionRow fallback', () => {
    const { mod } = loadClientModule()

    // Direct match via className containing "reject".
    const root1 = createFakeElement('div')
    const allowBtn1 = createFakeElement('button', 'btnPrimary')
    const rejectBtn1 = createFakeElement('button', 'ImxglW_reject')
    root1.appendChild(allowBtn1)
    root1.appendChild(rejectBtn1)
    expect(mod.findRejectButton(root1)).toBe(rejectBtn1)

    // Fallback match via [data-approval-scroll] -> nextElementSibling -> first button.
    const root2 = createFakeElement('div')
    const scrollBody = createFakeElement('div', 'body')
    scrollBody.setAttribute('data-approval-scroll', '')
    const actionRow = createFakeElement('div', 'actionRow')
    const rejectBtn2 = createFakeElement('button', 'hashed_btn_0')
    const allowBtn2 = createFakeElement('button', 'hashed_btn_1')
    actionRow.appendChild(rejectBtn2)
    actionRow.appendChild(allowBtn2)
    scrollBody.nextElementSibling = actionRow
    root2.appendChild(scrollBody)
    root2.appendChild(actionRow)
    expect(mod.findRejectButton(root2)).toBe(rejectBtn2)

    expect(mod.findRejectButton(null)).toBeNull()
  })

  it('registers conversation.composer at priority 0 while preserving existing slots', () => {
    const { mod } = loadClientModule()
    const slotRegistrations: any[] = []
    const ctx = {
      locale: {
        register: () => () => {},
        resolveText: (r: Record<string, string>) => r.zh ?? r.en,
      },
      configForms: {
        get: () => ({ get: () => ({}), subscribe: () => () => {}, patch: () => {} }),
        whileServed: (_ids: string[], fn: () => unknown) => fn(),
      },
      slots: {
        inject: (_slot: string, fn: () => unknown) => fn(),
        register: (opts: any, component: unknown) => {
          slotRegistrations.push({ opts, component })
          return () => {}
        },
      },
      effect: (fn: () => unknown) => fn(),
    }

    mod.apply(ctx)

    expect(slotRegistrations.map((r) => r.opts.name)).toEqual([
      'plugins.bundle.config',
      'plugins.row.config',
      'conversation.input.left',
      'conversation.composer',
    ])
    const composer = slotRegistrations.find((r) => r.opts.name === 'conversation.composer')!
    expect(composer.opts.priority).toBe(0)
    expect(composer.component).toBe(mod.AgentveilApprovalPanel)
    expect(typeof composer.opts.select).toBe('function')
    expect(composer.opts.select({ pendingInteraction: { kind: 'approval', displayReason: { en: 'x', 'x-agentveil-timeout-ms': '5000' } } })).toMatchObject({
      timeoutMs: 5000,
    })
    expect(composer.opts.inject().resolveReason({ en: 'Hi', zh: '你好' })).toBe('你好')
  })

  it('mounts, ticks, hides on disable, and cleans up the countdown badge on the Reject button', () => {
    vi.useFakeTimers()
    vi.setSystemTime(1_000_000)
    vi.stubGlobal('document', {
      createElement: (tag: string) => createFakeElement(tag),
    })

    const wrap = createFakeElement('div')
    const rejectBtn = createFakeElement('button', 'ImxglW_reject')
    wrap.appendChild(rejectBtn)

    const { mod, effects } = loadClientModule({
      wrapNode: wrap,
      computedStyle: { display: 'inline-flex', columnGap: '6px', gap: '6px' },
    })

    const approval = {
      key: 'approval:live-test',
      toolName: 'bash',
      answerable: true,
      displayReason: {
        en: 'Suspicious command (auto-denies in 3s if unanswered)',
        zh: '可疑命令（3秒内未确认将自动拒绝）',
        'x-agentveil-timeout-ms': '3000',
        'x-agentveil-deadline-ms': String(1_000_000 + 3000),
        'x-agentveil-base-en': 'Suspicious command',
        'x-agentveil-base-zh': '可疑命令',
      },
      answer: vi.fn(),
    }

    let renderedCardProps: any
    mod.AgentveilApprovalPanel({
      matched: { approval, timeoutMs: 3000, deadlineMs: 1_003_000 },
      resolveReason: (r: Record<string, string>) => r.zh ?? r.en,
      t: () => 'fallback',
      renderFactorySlot: (_name: string, props: any) => {
        renderedCardProps = props
        return null
      },
    })

    expect(renderedCardProps.title).toBe('可疑命令')
    expect(effects).toHaveLength(1)

    const cleanup = effects[0]!() as () => void
    const badge = rejectBtn.querySelector('[data-agentveil-countdown="1"]')
    expect(badge).not.toBeNull()
    expect(badge?.textContent).toBe('(3s)')
    expect(badge?.style.marginLeft).toBe('0')

    vi.advanceTimersByTime(1100)
    expect(badge?.textContent).toBe('(2s)')

    // When answered/disabled, the next tick detaches the badge.
    rejectBtn.disabled = true
    vi.advanceTimersByTime(250)
    expect(rejectBtn.querySelector('[data-agentveil-countdown="1"]')).toBeNull()

    // Re-enable still cleans up cleanly on unmount.
    rejectBtn.disabled = false
    cleanup()
    expect(rejectBtn.querySelector('[data-agentveil-countdown="1"]')).toBeNull()
  })
})
