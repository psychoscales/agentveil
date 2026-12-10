window.__ModuleLoader__.load({
  id: '@psychoscales/agentveil-dsh',
  factory: (require) => {
    var module = { exports: {} }
    var exports = module.exports
    Object.defineProperty(exports, Symbol.toStringTag, { value: 'Module' })

    const React = require('react')
    const ui = require('@deepseek-ai/dsh-client-ui-primitives')
    let createPortal
    try {
      createPortal = require('react-dom').createPortal
    } catch {
      createPortal = undefined
    }
    const h = React.createElement

    const NS = 'agentveil'
    const ENTRY_ID = 'agentveil'
    const BUNDLE_KEY = '@psychoscales/agentveil-dsh'
    const ROW_KEY = '@psychoscales/agentveil-dsh#agentveil'
    const SESSION_API = 'agentveil/session'

    const zh = {
      title: 'Agentveil 隐私脱敏',
      description: '发送前在本地替换密钥、邮箱、手机号、路径等敏感信息，流式响应再还原。',
      guideTitle: '如何使用',
      guideComposer: '1. 会话设置：输入框底部「Workspace Write」旁边的「脱敏」按钮可以为当前会话切换检测模式（关闭 / 仅词典 / 主动脱敏）和检测模型（来自已配置的模型列表）。新会话沿用上一次手动选择。',
      guideCommands: '2. 命令：/agentveil status、/agentveil mode off|rules|model、/agentveil model provider/model、/agentveil dict 内部代号 PROJECT、/agentveil allow 白名单。',
      dictionaryText: '敏感词典',
      dictionaryTextHint: '逗号或换行分隔，可选 :KIND 后缀（例如 Project Falcon:PROJECT, 张三:PERSON）。',
      allowText: '白名单（永不脱敏）',
      allowTextHint: '逗号或换行分隔的精确值（例如 noreply@github.com, 8.8.8.8）。',
      disabledRulesText: '禁用的内置规则',
      disabledRulesTextHint: '逗号或换行分隔的规则名或类别（例如 public-ipv4, EMAIL）。',
      overridden: '已覆盖',
      reset: '恢复默认',
      readOnly: '当前部署以只读方式保存设置。',
      unavailable: 'agentveil 插件当前未加载，暂时无法配置。',
      save: '保存',
      saving: '保存中…',
      saveFailed: '保存未生效，已保留你的修改以便调整。',
      // composer control
      chipLabel: '脱敏',
      chipOff: '关',
      chipRules: '规则',
      chipModel: '检测',
      chipLoading: '…',
      modeSection: '检测模式',
      modeOff: '关闭',
      modeRules: '仅词典',
      modeModel: '主动脱敏',
      modelSection: '检测模型',
      toolReview: '指令审查',
      modelNone: '没有可用的原始模型路由',
      loadFailed: '读取状态失败',
      approvalFallback: '工具 {toolName} 需要确认',
    }

    const en = {
      title: 'Agentveil Privacy Redaction',
      description: 'Redacts secrets and personal data before requests leave your machine and restores them in streamed replies.',
      guideTitle: 'How to use',
      guideComposer: '1. Per-session settings: the "Redact" button next to "Workspace Write" in the composer switches the detection mode (Off / Dictionary Only / Active Desensitization) and the detection model (from your configured models) for the current session. New sessions follow your last manual choice.',
      guideCommands: '2. Commands: /agentveil status, /agentveil mode off|rules|model, /agentveil model provider/model, /agentveil dict Term PROJECT, /agentveil allow value.',
      dictionaryText: 'Custom dictionary terms',
      dictionaryTextHint: 'Comma or newline separated terms with optional :KIND (e.g. Project Falcon:PROJECT).',
      allowText: 'Allowlist (never redacted)',
      allowTextHint: 'Comma or newline separated exact values (e.g. noreply@github.com).',
      disabledRulesText: 'Disabled built-in rules',
      disabledRulesTextHint: 'Comma or newline separated rule names or kinds (e.g. public-ipv4, EMAIL).',
      overridden: 'Overridden',
      reset: 'Reset to default',
      readOnly: 'This deployment stores settings read-only.',
      unavailable: 'This plugin is not loaded, so it cannot be configured right now.',
      save: 'Save',
      saving: 'Saving…',
      saveFailed: 'The deployment did not accept these values; they were left for you to correct.',
      chipLabel: 'Redact',
      chipOff: 'off',
      chipRules: 'rules',
      chipModel: 'detect',
      chipLoading: '…',
      modeSection: 'Detection mode',
      modeOff: 'Off',
      modeRules: 'Dictionary Only',
      modeModel: 'Active Desensitization',
      modelSection: 'Detection model',
      toolReview: 'Tool Review',
      modelNone: 'No raw model routes available',
      loadFailed: 'Could not load state',
      approvalFallback: 'Tool {toolName} requires confirmation',
    }

    function formLabels(t) {
      return {
        unavailable: t('unavailable'),
        readOnly: t('readOnly'),
        saveFailed: t('saveFailed'),
        save: t('save'),
        saving: t('saving'),
      }
    }

    // ---------------- Plugins settings card ----------------

    class AgentveilCardController {
      constructor(scope) {
        this.form = new ui.SettingsFormModel(scope, [
          ui.settingsTextField('dictionaryText'),
          ui.settingsTextField('allowText'),
          ui.settingsTextField('disabledRulesText'),
        ])
        this.store = this.form.bind(() => ({
          ...this.form.shell(),
          dictionaryText: this.form.field('dictionaryText'),
          allowText: this.form.field('allowText'),
          disabledRulesText: this.form.field('disabledRulesText'),
        }))
      }

      inject() {
        return { hooks: { agentveilCard: this.store }, ...this.form.actions() }
      }

      dispose() {
        this.form.dispose()
      }
    }

    function AgentveilCard(props) {
      const { t } = props
      if (props.view === 'summary') return t('description')
      const state = props.useAgentveilCard((s) => s)
      const disabled = !state.writable

      const guideBox = h(
        'div',
        {
          style: {
            padding: '12px 14px',
            marginBottom: '16px',
            borderRadius: '8px',
            border: '1px solid var(--dsw-alias-border-subtle, rgba(128,128,128,0.2))',
            background: 'var(--dsw-alias-bg-subtle, rgba(128,128,128,0.06))',
            fontSize: '13px',
            lineHeight: '1.6',
          },
        },
        h('div', { style: { fontWeight: 600, marginBottom: '6px' } }, t('guideTitle')),
        h('div', null, t('guideComposer')),
        h('div', null, t('guideCommands')),
      )

      const textField = (key, id) =>
        h(ui.SettingsValueField, {
          key,
          id,
          label: t(key),
          hint: t(`${key}Hint`),
          overriddenLabel: t('overridden'),
          resetLabel: t('reset'),
          disabled,
          ...state[key],
          onEdit: (text) => props.edit(key, text),
          onReset: () => props.resetField(key),
        })

      return h(
        'div',
        null,
        guideBox,
        h(
          ui.SettingsForm,
          { labels: formLabels(t), state, onSave: props.save, onDiscard: props.discard },
          textField('dictionaryText', 'plugin-config-agentveil-dictionary'),
          textField('allowText', 'plugin-config-agentveil-allow'),
          textField('disabledRulesText', 'plugin-config-agentveil-disabled-rules'),
        ),
      )
    }

    // ---------------- Composer control (per-session) ----------------

    function apiUrl(query) {
      const base = typeof document === 'undefined' ? `/${SESSION_API}` : new URL(SESSION_API, document.baseURI).pathname
      return query ? `${base}?${query}` : base
    }

    async function fetchSession(sessionId) {
      const res = await fetch(apiUrl(`sessionId=${encodeURIComponent(sessionId)}`), { credentials: 'same-origin' })
      const body = await res.json()
      if (!res.ok) throw new Error(body && body.error ? body.error : `HTTP ${res.status}`)
      return body
    }

    async function postSession(sessionId, update) {
      const res = await fetch(apiUrl(), {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ sessionId, ...update }),
      })
      const body = await res.json()
      if (!res.ok) throw new Error(body && body.error ? body.error : `HTTP ${res.status}`)
      return body
    }

    const ShieldIcon = () =>
      h(
        'svg',
        { viewBox: '0 0 16 16', width: 14, height: 14, 'aria-hidden': true, style: { flex: 'none' } },
        h('path', {
          d: 'M8 1.5 2.5 3.6v4.1c0 3.2 2.3 5.8 5.5 6.8 3.2-1 5.5-3.6 5.5-6.8V3.6L8 1.5Z',
          fill: 'none',
          stroke: 'currentColor',
          strokeWidth: 1.3,
          strokeLinejoin: 'round',
        }),
      )

    function shortModel(ref) {
      if (!ref) return ''
      const i = ref.indexOf('/')
      return i < 0 ? ref : ref.slice(i + 1)
    }

    const rowStyle = (active) => ({
      display: 'flex',
      alignItems: 'flex-start',
      gap: '8px',
      width: '100%',
      padding: '6px 8px',
      border: 'none',
      borderRadius: '6px',
      background: active ? 'var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.14))' : 'transparent',
      color: 'inherit',
      textAlign: 'left',
      fontSize: '13px',
      lineHeight: '18px',
      cursor: 'pointer',
    })

    const sectionTitle = (text) =>
      h('div', { style: { padding: '6px 8px 2px', fontSize: '12px', opacity: 0.6, fontWeight: 500 } }, text)

    const check = (on) => h('span', { style: { width: '14px', flex: 'none', opacity: on ? 1 : 0 } }, '✓')

    function AgentveilComposerControl(props) {
      const { sessionId, t } = props
      const [state, setState] = React.useState(null)
      const [error, setError] = React.useState(null)
      const [open, setOpen] = React.useState(false)
      const [busy, setBusy] = React.useState(false)
      const [pos, setPos] = React.useState(null)
      const triggerRef = React.useRef(null)
      const popRef = React.useRef(null)

      const load = React.useCallback(() => {
        if (!sessionId) return
        fetchSession(sessionId)
          .then((s) => {
            setState(s)
            setError(null)
          })
          .catch((e) => setError(String(e.message || e)))
      }, [sessionId])

      React.useEffect(() => {
        setState(null)
        load()
      }, [load])

      React.useEffect(() => {
        if (!open) return undefined
        load()
        const rect = triggerRef.current && triggerRef.current.getBoundingClientRect()
        if (rect) setPos({ left: rect.left, bottom: window.innerHeight - rect.top + 6 })
        const onDown = (e) => {
          if (popRef.current && popRef.current.contains(e.target)) return
          if (triggerRef.current && triggerRef.current.contains(e.target)) return
          setOpen(false)
        }
        const onKey = (e) => {
          if (e.key === 'Escape') setOpen(false)
        }
        document.addEventListener('mousedown', onDown)
        document.addEventListener('keydown', onKey)
        return () => {
          document.removeEventListener('mousedown', onDown)
          document.removeEventListener('keydown', onKey)
        }
      }, [open, load])

      const apply = (update) => {
        setBusy(true)
        postSession(sessionId, update)
          .then((s) => {
            setState(s)
            setError(null)
          })
          .catch((e) => setError(String(e.message || e)))
          .finally(() => setBusy(false))
      }

      if (!sessionId) return null

      const mode = state ? state.mode : null
      const chipValue = !state
        ? t('chipLoading')
        : mode === 'off'
          ? t('chipOff')
          : mode === 'rules'
            ? t('chipRules')
            : shortModel(state.effectiveDetectorModel) || t('chipModel')

      const trigger = h(
        'button',
        {
          ref: triggerRef,
          type: 'button',
          title: t('title'),
          'aria-haspopup': 'menu',
          'aria-expanded': open,
          disabled: props.locked,
          onMouseDown: (e) => e.preventDefault(),
          onClick: () => setOpen((v) => !v),
          style: {
            display: 'flex',
            alignItems: 'center',
            gap: '4px',
            height: '28px',
            maxWidth: '220px',
            padding: '0 6px 0 8px',
            border: 'none',
            borderRadius: 'var(--dsw-radius-sm, 6px)',
            background: open ? 'var(--dsw-alias-interactive-bg-hover, rgba(128,128,128,0.14))' : 'transparent',
            color: mode === 'off' ? 'var(--dsw-alias-label-dimmed, inherit)' : 'var(--dsw-alias-label-secondary, inherit)',
            fontSize: '13px',
            lineHeight: '20px',
            cursor: 'pointer',
            whiteSpace: 'nowrap',
          },
        },
        h(ShieldIcon),
        h('span', null, t('chipLabel')),
        h('span', { style: { opacity: 0.7, overflow: 'hidden', textOverflow: 'ellipsis' } }, chipValue),
        h('span', { 'aria-hidden': true, style: { fontSize: '10px', opacity: 0.6 } }, '▾'),
      )

      let popover = null
      if (open) {
        const modes = [
          ['off', t('modeOff')],
          ['rules', t('modeRules')],
          ['model', t('modeModel')],
        ]
        const models = (state && state.models) || []
        const sessionModel = state ? (state.detectorModel || state.defaultDetectorModel) : null

        popover = h(
          'div',
          {
            ref: popRef,
            role: 'menu',
            style: {
              position: 'fixed',
              left: pos ? `${pos.left}px` : '16px',
              bottom: pos ? `${pos.bottom}px` : '80px',
              zIndex: 9999,
              width: '300px',
              maxHeight: '420px',
              overflowY: 'auto',
              padding: '6px',
              borderRadius: '10px',
              border: '1px solid var(--dsw-alias-border-subtle, rgba(128,128,128,0.25))',
              background: 'var(--dsw-alias-bg-elevated, var(--dsw-alias-bg-primary, #1f1f1f))',
              color: 'var(--dsw-alias-label-primary, inherit)',
              boxShadow: '0 8px 24px rgba(0,0,0,0.28)',
              opacity: busy ? 0.7 : 1,
            },
          },
          sectionTitle(t('modeSection')),
          ...modes.map(([id, label]) =>
            h(
              'button',
              { key: `mode-${id}`, type: 'button', role: 'menuitemradio', 'aria-checked': mode === id, disabled: busy, style: rowStyle(mode === id), onClick: () => apply({ mode: id }) },
              check(mode === id),
              h('span', null, label),
            ),
          ),
          h('div', { style: { height: '1px', margin: '6px 4px', background: 'var(--dsw-alias-border-subtle, rgba(128,128,128,0.2))' } }),
          h(
            'button',
            {
              key: 'tool-review',
              type: 'button',
              role: 'menuitemcheckbox',
              'aria-checked': Boolean(state && state.toolReview),
              disabled: busy,
              style: rowStyle(Boolean(state && state.toolReview)),
              onClick: () => apply({ toolReview: !(state && state.toolReview) }),
            },
            check(Boolean(state && state.toolReview)),
            h('span', null, t('toolReview')),
          ),
          h('div', { style: { height: '1px', margin: '6px 4px', background: 'var(--dsw-alias-border-subtle, rgba(128,128,128,0.2))' } }),
          sectionTitle(t('modelSection')),
          ...(models.length
            ? models.map((m) =>
                h(
                  'button',
                  {
                    key: `model-${m.ref}`,
                    type: 'button',
                    role: 'menuitemradio',
                    'aria-checked': sessionModel === m.ref,
                    disabled: busy,
                    style: rowStyle(sessionModel === m.ref),
                    onClick: () => apply({ detectorModel: m.ref }),
                  },
                  check(sessionModel === m.ref),
                  h('span', null, h('span', null, m.name), h('span', { style: { opacity: 0.55 } }, ` · ${m.providerName}`)),
                ),
              )
            : [h('div', { key: 'model-none', style: { padding: '6px 8px', fontSize: '12px', opacity: 0.6 } }, t('modelNone'))]),
          error ? h('div', { style: { padding: '4px 8px', fontSize: '12px', color: 'var(--dsw-alias-state-danger, #e5484d)' } }, error) : null,
        )
        if (createPortal && typeof document !== 'undefined') popover = createPortal(popover, document.body)
      }

      return h(React.Fragment, null, trigger, popover)
    }

    // ---------------- Approval countdown wrapper ----------------

    const TIMEOUT_MS_KEY = 'x-agentveil-timeout-ms'
    const DEADLINE_MS_KEY = 'x-agentveil-deadline-ms'
    const BASE_ZH_KEY = 'x-agentveil-base-zh'
    const BASE_EN_KEY = 'x-agentveil-base-en'
    const APPROVAL_DEADLINE_MAX_ENTRIES = 64
    const CLOCK_SKEW_TOLERANCE_MS = 2000
    const approvalDeadlines = new Map()

    function parsePositiveInt(val) {
      if (typeof val !== 'string' || !val.trim()) return 0
      const n = Number(val)
      return Number.isFinite(n) && n > 0 ? Math.floor(n) : 0
    }

    function selectAgentveilApproval(pending) {
      if (!pending || pending.kind !== 'approval') return null
      const dr = pending.displayReason
      if (!dr || typeof dr !== 'object') return null
      const timeoutMs = parsePositiveInt(dr[TIMEOUT_MS_KEY])
      const deadlineMs = parsePositiveInt(dr[DEADLINE_MS_KEY])
      if (timeoutMs <= 0 && deadlineMs <= 0) return null
      return { approval: pending, timeoutMs, deadlineMs }
    }

    function resolveApprovalDeadline(key, timeoutMs, deadlineMs, now = Date.now()) {
      if (key && approvalDeadlines.has(key)) {
        return approvalDeadlines.get(key)
      }
      let resolved
      if (deadlineMs > 0) {
        const delta = deadlineMs - now
        if (timeoutMs > 0 && (delta > timeoutMs + CLOCK_SKEW_TOLERANCE_MS || delta < -CLOCK_SKEW_TOLERANCE_MS)) {
          resolved = now + timeoutMs
        } else {
          resolved = deadlineMs
        }
      } else {
        resolved = now + timeoutMs
      }
      if (key) {
        if (approvalDeadlines.size >= APPROVAL_DEADLINE_MAX_ENTRIES) {
          const oldest = approvalDeadlines.keys().next().value
          if (oldest !== undefined) approvalDeadlines.delete(oldest)
        }
        approvalDeadlines.set(key, resolved)
      }
      return resolved
    }

    function remainingCountdownSeconds(deadline, timeoutMs, now = Date.now()) {
      const raw = Math.max(0, Math.ceil((deadline - now) / 1000))
      if (timeoutMs > 0) {
        return Math.min(Math.max(1, Math.ceil(timeoutMs / 1000)), raw)
      }
      return raw
    }

    function findRejectButton(container) {
      if (!container || typeof container.querySelector !== 'function') return null
      const direct = container.querySelector('button[class*="reject"]')
      if (direct) return direct
      const body = container.querySelector('[data-approval-scroll]')
      const row = body && body.nextElementSibling
      if (row && typeof row.querySelector === 'function') {
        return row.querySelector('button')
      }
      return null
    }

    function resolveApprovalTitle(approval, resolveReason, fallbackText) {
      const dr = approval && approval.displayReason
      const baseEn = dr && typeof dr[BASE_EN_KEY] === 'string' ? dr[BASE_EN_KEY] : ''
      const baseZh = dr && typeof dr[BASE_ZH_KEY] === 'string' ? dr[BASE_ZH_KEY] : ''
      if ((baseEn || baseZh) && typeof resolveReason === 'function') {
        return resolveReason({
          en: baseEn || baseZh,
          ...(baseZh ? { zh: baseZh } : {}),
        })
      }
      if (dr && typeof resolveReason === 'function') {
        return resolveReason(dr)
      }
      return (approval && approval.reason) || fallbackText || ''
    }

    function AgentveilApprovalPanel(props) {
      const { approval, timeoutMs, deadlineMs } = props.matched
      const deadline = resolveApprovalDeadline(approval.key, timeoutMs, deadlineMs)
      const fallbackText = typeof props.t === 'function'
        ? props.t('approvalFallback', { toolName: approval.toolName || '' })
        : (approval.toolName || '')
      const title = resolveApprovalTitle(approval, props.resolveReason, fallbackText)
      const wrapRef = React.useRef(null)

      React.useEffect(() => {
        const root = wrapRef.current
        if (!root) return undefined

        let badge = null
        let syncing = false
        let disposed = false
        let intervalId
        let rafId

        const clearTicker = () => {
          if (intervalId !== undefined) {
            clearInterval(intervalId)
            intervalId = undefined
          }
        }

        const detachBadge = () => {
          if (badge && badge.parentNode) {
            badge.parentNode.removeChild(badge)
          }
        }

        const sync = () => {
          if (disposed || syncing || !wrapRef.current) return
          syncing = true
          try {
            const btn = findRejectButton(wrapRef.current)
            if (!btn) return
            const active = approval.answerable !== false && !btn.disabled
            if (!active) {
              detachBadge()
              clearTicker()
              return
            }
            if (intervalId === undefined) {
              intervalId = setInterval(sync, 200)
            }
            if (!badge) {
              const existing =
                typeof btn.querySelector === 'function'
                  ? btn.querySelector('[data-agentveil-countdown="1"]')
                  : null
              if (existing) {
                badge = existing
              } else {
                badge = document.createElement('span')
                badge.setAttribute('data-agentveil-countdown', '1')
                badge.setAttribute('aria-hidden', 'true')
                badge.style.fontVariantNumeric = 'tabular-nums'
                badge.style.opacity = '0.8'
              }
            }
            let hasFlexGap = false
            if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
              const cs = window.getComputedStyle(btn)
              const gapPx = parseFloat(cs.columnGap || cs.gap || '0')
              hasFlexGap = typeof cs.display === 'string' && cs.display.includes('flex') && Number.isFinite(gapPx) && gapPx > 0
            }
            badge.style.marginLeft = hasFlexGap ? '0' : '4px'
            const secs = remainingCountdownSeconds(deadline, timeoutMs)
            const label = `(${secs}s)`
            if (badge.textContent !== label) {
              badge.textContent = label
            }
            if (badge.parentNode !== btn) {
              btn.appendChild(badge)
            }
          } finally {
            syncing = false
          }
        }

        sync()
        if (typeof requestAnimationFrame === 'function') {
          rafId = requestAnimationFrame(sync)
        }
        if (intervalId === undefined && approval.answerable !== false) {
          intervalId = setInterval(sync, 200)
        }
        const observer =
          typeof MutationObserver === 'function'
            ? new MutationObserver(() => sync())
            : null
        if (observer) {
          observer.observe(root, {
            childList: true,
            subtree: true,
            attributes: true,
            attributeFilter: ['disabled'],
          })
        }

        return () => {
          disposed = true
          if (rafId !== undefined && typeof cancelAnimationFrame === 'function') {
            cancelAnimationFrame(rafId)
          }
          clearTicker()
          if (observer) observer.disconnect()
          detachBadge()
          if (approval.answerable === false && approval.key) {
            approvalDeadlines.delete(approval.key)
          }
        }
      }, [approval, deadline, timeoutMs])

      return h(
        'div',
        { ref: wrapRef, style: { display: 'contents' } },
        props.renderFactorySlot('conversation.approval.card', {
          requestKey: approval.key,
          title,
          ...(approval.callId === undefined ? {} : { callId: approval.callId }),
          canAnswer: () => approval.answerable,
          onAllow: () => approval.answer('allowed-once'),
          onReject: () => approval.answer('rejected'),
        }),
      )
    }

    const inject = ['slots', 'locale', 'configForms']

    function apply(ctx) {
      ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'agentveil: dictionaries')
      const card = new AgentveilCardController(ctx.configForms.get(ENTRY_ID))
      ctx.effect(() => () => card.dispose(), 'agentveil: form subscription')
      ctx.effect(
        () =>
          ctx.configForms.whileServed([ENTRY_ID], () => {
            const disposeBundle = ctx.slots.inject('plugins.bundle.config', () =>
              ctx.slots.register(
                { name: 'plugins.bundle.config', key: BUNDLE_KEY, locale: NS, inject: () => card.inject() },
                AgentveilCard,
              ),
            )
            const disposeRow = ctx.slots.inject('plugins.row.config', () =>
              ctx.slots.register(
                { name: 'plugins.row.config', key: ROW_KEY, locale: NS, inject: () => card.inject() },
                AgentveilCard,
              ),
            )
            return () => {
              disposeBundle()
              disposeRow()
            }
          }),
        'agentveil: settings page',
      )
      ctx.effect(
        () =>
          ctx.slots.inject('conversation.input.left', () =>
            ctx.slots.register(
              { name: 'conversation.input.left', id: 'agentveil', order: 20, locale: NS },
              AgentveilComposerControl,
            ),
          ),
        'agentveil: composer control',
      )
      ctx.effect(
        () =>
          ctx.slots.inject('conversation.composer', () =>
            ctx.slots.register(
              {
                name: 'conversation.composer',
                priority: 0,
                select: ({ pendingInteraction }) => selectAgentveilApproval(pendingInteraction),
                locale: NS,
                inject: () => ({
                  resolveReason: (reason) => ctx.locale.resolveText(reason),
                }),
              },
              AgentveilApprovalPanel,
            ),
          ),
        'agentveil: approval countdown',
      )
    }

    exports.NS = NS
    exports.apply = apply
    exports.inject = inject
    exports.AgentveilComposerControl = AgentveilComposerControl
    exports.selectAgentveilApproval = selectAgentveilApproval
    exports.resolveApprovalDeadline = resolveApprovalDeadline
    exports.remainingCountdownSeconds = remainingCountdownSeconds
    exports.findRejectButton = findRejectButton
    exports.resolveApprovalTitle = resolveApprovalTitle
    exports.AgentveilApprovalPanel = AgentveilApprovalPanel
    return module.exports
  },
})
