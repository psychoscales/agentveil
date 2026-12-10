#!/usr/bin/env node
/**
 * Standalone zero-dependency HTTP/SSE MITM probe for auditing what actually leaves
 * the machine and what placeholders remote models return before restoration.
 */
import http from 'node:http'
import https from 'node:https'
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { resolve, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { brotliDecompressSync, gunzipSync, inflateSync } from 'node:zlib'

const PLACEHOLDER_RE = /__AV_[A-Z][A-Z0-9]*_[0-9]+__/g
const SENSITIVE_HEADERS = new Set([
  'authorization',
  'x-api-key',
  'api-key',
  'cookie',
  'set-cookie',
  'proxy-authorization',
])
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailers',
  'transfer-encoding',
  'upgrade',
  'content-length',
])

const RFC3986_UNRESERVED = /^[A-Za-z0-9\-_.~]$/

function encodePercentUtf8(str) {
  let out = ''
  for (const byte of Buffer.from(str, 'utf8')) {
    const ch = String.fromCharCode(byte)
    if (RFC3986_UNRESERVED.test(ch)) out += ch
    else out += '%' + byte.toString(16).toUpperCase().padStart(2, '0')
  }
  return out
}

function encodeCOctalUtf8(str) {
  let out = ''
  for (const byte of Buffer.from(str, 'utf8')) {
    if (byte >= 0x80) out += '\\' + byte.toString(8).padStart(3, '0')
    else out += String.fromCharCode(byte)
  }
  return out
}

function encodeHexEscapeUtf8(str, upper = false) {
  let out = ''
  for (const byte of Buffer.from(str, 'utf8')) {
    if (byte >= 0x80) {
      const hex = byte.toString(16).padStart(2, '0')
      out += '\\x' + (upper ? hex.toUpperCase() : hex)
    } else {
      out += String.fromCharCode(byte)
    }
  }
  return out
}

function encodeUnicodeEscape(str, upper = false) {
  let out = ''
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i)
    if (code < 0x80) {
      out += str[i]
    } else {
      const hex = code.toString(16).padStart(4, '0')
      out += '\\u' + (upper ? hex.toUpperCase() : hex)
    }
  }
  return out
}

function isAsciiOnly(str) {
  return /^[\x00-\x7f]*$/.test(str)
}

/** Build multi-encoding matchers for a list of sensitive canary strings. */
export function buildCanaryMatchers(canaries) {
  const matchers = []
  for (const item of canaries ?? []) {
    const label = String(item?.label ?? '').trim() || 'canary'
    const value = typeof item?.value === 'string' ? item.value : ''
    if (!value) continue
    const ascii = isAsciiOnly(value)
    const charCount = [...value].length
    if (charCount < (ascii ? 3 : 2)) continue

    const utf8 = Buffer.from(value, 'utf8')
    const seenNeedles = new Set()
    const forms = []
    const pushForm = (encoding, needle) => {
      if (!needle || seenNeedles.has(needle)) return
      seenNeedles.add(needle)
      forms.push({ encoding, needle })
    }

    pushForm('raw', value)

    if (utf8.length >= 6) {
      const b64 = utf8.toString('base64')
      const b64NoPad = b64.replace(/=+$/, '')
      const b64u = utf8.toString('base64url')
      const b64uNoPad = b64u.replace(/=+$/, '')
      pushForm('base64', b64)
      pushForm('base64-nopad', b64NoPad)
      pushForm('base64url', b64u)
      pushForm('base64url-nopad', b64uNoPad)

      const pctUpper = encodePercentUtf8(value)
      const pctLower = pctUpper.toLowerCase()
      if (pctUpper !== value) pushForm('percent', pctUpper)
      if (pctLower !== value && pctLower !== pctUpper) pushForm('percent-lower', pctLower)
    }

    if (!ascii) {
      const oct = encodeCOctalUtf8(value)
      pushForm('octal', oct)
      pushForm('octal-json', oct.replace(/\\/g, '\\\\'))

      const hexEscLower = encodeHexEscapeUtf8(value, false)
      const hexEscUpper = encodeHexEscapeUtf8(value, true)
      pushForm('hex-escape', hexEscLower)
      pushForm('hex-escape-json', hexEscLower.replace(/\\/g, '\\\\'))
      if (hexEscUpper !== hexEscLower) {
        pushForm('hex-escape-upper', hexEscUpper)
      }

      const uniLower = encodeUnicodeEscape(value, false)
      const uniUpper = encodeUnicodeEscape(value, true)
      pushForm('unicode', uniLower)
      pushForm('unicode-json', uniLower.replace(/\\/g, '\\\\'))
      if (uniUpper !== uniLower) {
        pushForm('unicode-upper', uniUpper)
      }
    }

    if (utf8.length >= 6 && (!ascii || utf8.length >= 8)) {
      pushForm('hex-raw', utf8.toString('hex'))
    }

    matchers.push({ label, value, forms })
  }
  return matchers
}

/** Load canary terms from CLI `--canary`, `--canary-file`, and/or `--vault` snapshots. */
export function loadCanaries({ terms = [], canaryFile, vaultFile } = {}) {
  const out = []
  let idx = 1
  for (const t of terms) {
    if (typeof t === 'string' && t.length > 0) {
      out.push({ label: `canary-${idx++}`, value: t })
    }
  }
  if (canaryFile && existsSync(canaryFile)) {
    const lines = readFileSync(canaryFile, 'utf8').split(/\r?\n/)
    for (const line of lines) {
      const trimmed = line.trim()
      if (!trimmed || trimmed.startsWith('#')) continue
      out.push({ label: `file-${idx++}`, value: trimmed })
    }
  }
  if (vaultFile && existsSync(vaultFile)) {
    const snapshot = JSON.parse(readFileSync(vaultFile, 'utf8'))
    for (const entry of snapshot?.entries ?? []) {
      if (entry && typeof entry.original === 'string' && entry.original.length > 0) {
        out.push({
          label: typeof entry.placeholder === 'string' && entry.placeholder ? entry.placeholder : `vault-${idx++}`,
          value: entry.original,
        })
      }
    }
  }
  return out
}

function joinJsonPath(parent, key) {
  if (typeof key === 'number') return parent ? `${parent}[${key}]` : `[${key}]`
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(key)) return parent ? `${parent}.${key}` : key
  return `${parent || '$'}[${JSON.stringify(key)}]`
}

function collectJsonLeaves(value, path = '', out = []) {
  if (typeof value === 'string') {
    out.push({ path: path || '$', text: value })
    return out
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      collectJsonLeaves(value[i], joinJsonPath(path, i), out)
    }
    return out
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) {
      collectJsonLeaves(v, joinJsonPath(path, k), out)
    }
  }
  return out
}

function formatLeakSample(text, index, length, showRaw) {
  if (!showRaw) return `[masked len=${length}]`
  const start = Math.max(0, index - 24)
  const end = Math.min(text.length, index + length + 24)
  return text.slice(start, end)
}

/** Scan parsed JSON leaves (and raw wire fallback) for multi-encoding canary leaks. */
export function scanPayloadForLeaks(rawText, parsedJson, matchers, { showRaw = false } = {}) {
  const leaks = []
  const seen = new Set()
  const parsedHitKeys = new Set()

  const record = (matcher, form, path, text, idx) => {
    const dedupeKey = `${matcher.label}\0${form.encoding}\0${path}`
    if (seen.has(dedupeKey)) return
    seen.add(dedupeKey)
    leaks.push({
      label: matcher.label,
      encoding: form.encoding,
      path,
      sample: formatLeakSample(text, idx, form.needle.length, showRaw),
    })
  }

  if (parsedJson !== undefined) {
    const leaves = collectJsonLeaves(parsedJson)
    for (const leaf of leaves) {
      for (const matcher of matchers) {
        for (const form of matcher.forms) {
          const idx = leaf.text.indexOf(form.needle)
          if (idx >= 0) {
            parsedHitKeys.add(`${matcher.label}\0${form.encoding}`)
            record(matcher, form, leaf.path, leaf.text, idx)
          }
        }
      }
    }
  }

  if (typeof rawText === 'string' && rawText.length > 0) {
    const fallbackPath = parsedJson === undefined ? '$raw' : '$raw-wire'
    for (const matcher of matchers) {
      for (const form of matcher.forms) {
        if (parsedJson !== undefined && parsedHitKeys.has(`${matcher.label}\0${form.encoding}`)) {
          continue
        }
        const idx = rawText.indexOf(form.needle)
        if (idx >= 0) {
          record(matcher, form, fallbackPath, rawText, idx)
        }
      }
    }
  }

  return leaks
}

function uniquePlaceholders(texts) {
  const seen = new Set()
  for (const t of texts) {
    if (!t) continue
    for (const m of t.matchAll(PLACEHOLDER_RE)) {
      seen.add(m[0])
    }
  }
  return [...seen]
}

/** Parse OpenAI Chat/Responses or Anthropic Messages SSE/JSON payloads and extract raw placeholders. */
export function extractSseSummary(rawText, contentType = '') {
  const ct = String(contentType ?? '').toLowerCase()
  const trimmed = String(rawText ?? '').trim()
  const looksLikeSse = ct.includes('text/event-stream') || /^data:\s*/m.test(trimmed)

  let text = ''
  let reasoning = ''
  const toolCalls = []
  const openaiToolMap = new Map()
  const anthropicBlocks = new Map()
  const responsesCallMap = new Map()
  let format = looksLikeSse ? 'sse' : 'raw'

  if (!looksLikeSse && trimmed.startsWith('{')) {
    try {
      const obj = JSON.parse(trimmed)
      if (Array.isArray(obj.choices)) {
        format = 'openai-chat-json'
        for (const c of obj.choices) {
          const msg = c?.message
          if (typeof msg?.content === 'string') text += msg.content
          if (typeof msg?.reasoning_content === 'string') reasoning += msg.reasoning_content
          if (Array.isArray(msg?.tool_calls)) toolCalls.push(...msg.tool_calls)
        }
      } else if (Array.isArray(obj.content) && obj.type === 'message') {
        format = 'anthropic-json'
        for (const block of obj.content) {
          if (block?.type === 'text' && typeof block.text === 'string') text += block.text
          else if (block?.type === 'thinking' && typeof block.thinking === 'string') reasoning += block.thinking
          else if (block?.type === 'tool_use') toolCalls.push(block)
        }
      } else if (Array.isArray(obj.output)) {
        format = 'openai-responses-json'
        for (const item of obj.output) {
          if (item?.type === 'message' && Array.isArray(item.content)) {
            for (const c of item.content) {
              if (typeof c?.text === 'string') text += c.text
            }
          } else if (item?.type === 'function_call') {
            toolCalls.push(item)
          }
        }
      } else {
        format = 'json'
      }
      return {
        format,
        text,
        reasoning,
        toolCalls,
        placeholders: uniquePlaceholders([text, reasoning, JSON.stringify(toolCalls), rawText]),
      }
    } catch {
      // fall through
    }
  }

  if (looksLikeSse) {
    for (const line of String(rawText).split(/\r?\n/)) {
      if (!line.startsWith('data:')) continue
      const payload = line.slice(5).trim()
      if (!payload || payload === '[DONE]') continue
      let ev
      try {
        ev = JSON.parse(payload)
      } catch {
        continue
      }

      // OpenAI Chat Completions stream
      if (Array.isArray(ev?.choices)) {
        format = 'openai-chat-sse'
        for (const c of ev.choices) {
          const d = c?.delta
          if (!d) continue
          if (typeof d.content === 'string') text += d.content
          if (typeof d.reasoning_content === 'string') reasoning += d.reasoning_content
          if (typeof d.reasoning === 'string') reasoning += d.reasoning
          if (Array.isArray(d.tool_calls)) {
            for (const tc of d.tool_calls) {
              const key = `${c.index ?? 0}:${tc.index ?? 0}`
              const cur = openaiToolMap.get(key) ?? { id: tc.id ?? '', name: '', arguments: '' }
              if (tc.id) cur.id = tc.id
              if (tc.function?.name) cur.name += tc.function.name
              if (tc.function?.arguments) cur.arguments += tc.function.arguments
              openaiToolMap.set(key, cur)
            }
          }
        }
        continue
      }

      // Anthropic Messages stream
      if (ev?.type === 'content_block_start' && ev.content_block) {
        format = 'anthropic-sse'
        anthropicBlocks.set(ev.index ?? anthropicBlocks.size, {
          type: ev.content_block.type,
          id: ev.content_block.id,
          name: ev.content_block.name,
          arguments: '',
        })
        continue
      }
      if (ev?.type === 'content_block_delta' && ev.delta) {
        format = 'anthropic-sse'
        if (ev.delta.type === 'text_delta' && typeof ev.delta.text === 'string') {
          text += ev.delta.text
        } else if (ev.delta.type === 'thinking_delta' && typeof ev.delta.thinking === 'string') {
          reasoning += ev.delta.thinking
        } else if (ev.delta.type === 'input_json_delta' && typeof ev.delta.partial_json === 'string') {
          const cur = anthropicBlocks.get(ev.index ?? 0) ?? { type: 'tool_use', arguments: '' }
          cur.arguments += ev.delta.partial_json
          anthropicBlocks.set(ev.index ?? 0, cur)
        }
        continue
      }

      // OpenAI Responses API stream
      if (ev?.type === 'response.output_text.delta' && typeof ev.delta === 'string') {
        format = 'openai-responses-sse'
        text += ev.delta
      } else if (ev?.type === 'response.reasoning_summary_text.delta' && typeof ev.delta === 'string') {
        format = 'openai-responses-sse'
        reasoning += ev.delta
      } else if (ev?.type === 'response.output_item.added' && ev.item?.type === 'function_call') {
        format = 'openai-responses-sse'
        responsesCallMap.set(ev.item.id ?? ev.output_index ?? responsesCallMap.size, {
          id: ev.item.call_id ?? ev.item.id ?? '',
          name: ev.item.name ?? '',
          arguments: ev.item.arguments ?? '',
        })
      } else if (ev?.type === 'response.function_call_arguments.delta' && typeof ev.delta === 'string') {
        format = 'openai-responses-sse'
        const key = ev.item_id ?? ev.output_index ?? 0
        const cur = responsesCallMap.get(key) ?? { id: String(key), name: '', arguments: '' }
        cur.arguments += ev.delta
        responsesCallMap.set(key, cur)
      }
    }
    for (const tc of openaiToolMap.values()) toolCalls.push(tc)
    for (const b of anthropicBlocks.values()) {
      if (b.type === 'tool_use') toolCalls.push({ id: b.id, name: b.name, arguments: b.arguments })
    }
    for (const rc of responsesCallMap.values()) toolCalls.push(rc)
  }

  return {
    format,
    text,
    reasoning,
    toolCalls,
    placeholders: uniquePlaceholders([text, reasoning, JSON.stringify(toolCalls), rawText]),
  }
}

/** Redact credential headers before persisting probe artifacts. */
export function scrubHeaders(headers) {
  const out = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lower = k.toLowerCase()
    out[k] = SENSITIVE_HEADERS.has(lower) ? '[REDACTED]' : v
  }
  return out
}

function decompressBody(buf, encodingHeader) {
  const enc = String(encodingHeader ?? '').toLowerCase().trim()
  try {
    if (enc === 'gzip' || enc === 'x-gzip') return gunzipSync(buf)
    if (enc === 'deflate') return inflateSync(buf)
    if (enc === 'br') return brotliDecompressSync(buf)
  } catch {
    // Fall back to raw bytes if decompression fails.
  }
  return buf
}

function writePrivateJson(filePath, data) {
  writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n', { mode: 0o600 })
}

function safeJsonParse(text) {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

/**
 * Create an HTTP/SSE MITM proxy server that streams responses immediately while
 * recording full wire artifacts and running multi-encoding canary leak scans.
 */
export function createProbeServer({
  upstream,
  outDir,
  canaries = [],
  showRaw = false,
  passthroughEncoding = false,
  quiet = false,
}) {
  const upstreamUrl = new URL(upstream)
  if (upstreamUrl.protocol !== 'http:' && upstreamUrl.protocol !== 'https:') {
    throw new Error(`Unsupported upstream protocol: ${upstreamUrl.protocol}`)
  }

  const resolvedOutDir = resolve(outDir || `.agentveil-probe/run-${Date.now()}`)
  mkdirSync(resolvedOutDir, { recursive: true, mode: 0o700 })
  const matchers = buildCanaryMatchers(canaries)
  const transport = upstreamUrl.protocol === 'https:' ? https : http
  let seqCounter = 0
  const pendingWrites = new Set()

  const track = (promise) => {
    pendingWrites.add(promise)
    promise.finally(() => pendingWrites.delete(promise))
    return promise
  }

  const server = http.createServer((clientReq, clientRes) => {
    const seq = ++seqCounter
    const pad = String(seq).padStart(4, '0')
    const startedAt = Date.now()
    const reqChunks = []

    clientReq.on('data', (chunk) => reqChunks.push(chunk))
    clientReq.on('error', (err) => {
      if (!clientRes.headersSent) {
        clientRes.writeHead(400, { 'content-type': 'application/json' })
        clientRes.end(JSON.stringify({ error: `client request error: ${err.message}` }))
      }
    })

    clientReq.on('end', () => {
      const reqBuf = Buffer.concat(reqChunks)
      const reqText = reqBuf.toString('utf8')
      const reqParsed = safeJsonParse(reqText)
      const leaks = scanPayloadForLeaks(reqText, reqParsed, matchers, { showRaw })
      const outboundPlaceholders = uniquePlaceholders([reqText])

      const reqArtifact = {
        seq,
        timestamp: new Date(startedAt).toISOString(),
        method: clientReq.method,
        url: clientReq.url,
        headers: scrubHeaders(clientReq.headers),
        outboundPlaceholders,
        leaks,
        body: reqParsed !== undefined ? reqParsed : reqText,
      }

      const fwdHeaders = {}
      for (const [k, v] of Object.entries(clientReq.headers)) {
        const lower = k.toLowerCase()
        if (HOP_BY_HOP_HEADERS.has(lower) || lower === 'host') continue
        if (!passthroughEncoding && lower === 'accept-encoding') continue
        if (v !== undefined) fwdHeaders[k] = v
      }
      fwdHeaders.host = upstreamUrl.host
      if (!passthroughEncoding) fwdHeaders['accept-encoding'] = 'identity'
      if (reqBuf.length > 0) fwdHeaders['content-length'] = String(reqBuf.length)

      const targetUrl = new URL(clientReq.url || '/', upstreamUrl)
      const proxyReq = transport.request(
        {
          protocol: targetUrl.protocol,
          hostname: targetUrl.hostname,
          port: targetUrl.port || (targetUrl.protocol === 'https:' ? 443 : 80),
          method: clientReq.method,
          path: targetUrl.pathname + targetUrl.search,
          headers: fwdHeaders,
        },
        (upRes) => {
          const outHeaders = { ...upRes.headers }
          delete outHeaders['transfer-encoding']
          clientRes.writeHead(upRes.statusCode ?? 502, outHeaders)

          const resChunks = []
          upRes.on('data', (chunk) => {
            resChunks.push(chunk)
            clientRes.write(chunk)
          })

          upRes.on('end', () => {
            clientRes.end()
            const durationMs = Date.now() - startedAt
            const work = (async () => {
              const rawResBuf = decompressBody(Buffer.concat(resChunks), upRes.headers['content-encoding'])
              const rawResText = rawResBuf.toString('utf8')
              const ct = String(upRes.headers['content-type'] ?? '')
              const summary = extractSseSummary(rawResText, ct)
              const ext = summary.format.includes('sse') ? 'sse' : ct.includes('json') ? 'json' : 'txt'

              writePrivateJson(join(resolvedOutDir, `req-${pad}.json`), reqArtifact)
              writeFileSync(join(resolvedOutDir, `res-${pad}.${ext}`), rawResText, { mode: 0o600 })
              writePrivateJson(join(resolvedOutDir, `res-${pad}.summary.json`), {
                seq,
                timestamp: new Date().toISOString(),
                status: upRes.statusCode ?? 502,
                durationMs,
                headers: scrubHeaders(upRes.headers),
                ...summary,
              })

              const summaryLine = {
                seq,
                timestamp: reqArtifact.timestamp,
                method: clientReq.method,
                url: clientReq.url,
                status: upRes.statusCode ?? 502,
                durationMs,
                outboundPlaceholders,
                inboundPlaceholders: summary.placeholders,
                leakCount: leaks.length,
                leaks,
              }
              appendFileSync(join(resolvedOutDir, 'summary.jsonl'), JSON.stringify(summaryLine) + '\n', { mode: 0o600 })
              if (leaks.length > 0) {
                for (const leak of leaks) {
                  appendFileSync(
                    join(resolvedOutDir, 'findings.jsonl'),
                    JSON.stringify({ seq, timestamp: reqArtifact.timestamp, url: clientReq.url, ...leak }) + '\n',
                    { mode: 0o600 },
                  )
                }
              }

              if (!quiet) {
                const leakInfo = leaks.length
                  ? `LEAKS=${leaks.length} [${leaks.map((l) => `${l.label}:${l.encoding}@${l.path}`).join(', ')}]`
                  : 'LEAKS=0'
                console.log(
                  `[probe #${pad}] ${clientReq.method} ${clientReq.url} -> ${upRes.statusCode} (${durationMs}ms) out_ph=${outboundPlaceholders.length} in_ph=${summary.placeholders.length} ${leakInfo}`,
                )
              }
            })()
            track(work)
          })

          upRes.on('error', (err) => {
            if (!clientRes.writableEnded) clientRes.end()
            const work = (async () => {
              writePrivateJson(join(resolvedOutDir, `req-${pad}.json`), reqArtifact)
              writePrivateJson(join(resolvedOutDir, `res-${pad}.error.json`), { seq, error: err.message })
            })()
            track(work)
          })
        },
      )

      proxyReq.on('error', (err) => {
        if (!clientRes.headersSent) {
          clientRes.writeHead(502, { 'content-type': 'application/json' })
        }
        if (!clientRes.writableEnded) {
          clientRes.end(JSON.stringify({ error: `upstream error: ${err.message}` }))
        }
        const work = (async () => {
          writePrivateJson(join(resolvedOutDir, `req-${pad}.json`), reqArtifact)
          writePrivateJson(join(resolvedOutDir, `res-${pad}.error.json`), { seq, error: err.message })
        })()
        track(work)
      })

      if (reqBuf.length > 0) proxyReq.write(reqBuf)
      proxyReq.end()
    })
  })

  return {
    server,
    outDir: resolvedOutDir,
    async listen(port = 18080, host = '127.0.0.1') {
      await new Promise((resolveListen, rejectListen) => {
        server.once('error', rejectListen)
        server.listen(port, host, () => {
          server.off('error', rejectListen)
          resolveListen()
        })
      })
      const addr = server.address()
      return typeof addr === 'object' && addr ? { host: addr.address, port: addr.port } : { host, port }
    },
    async close() {
      await Promise.allSettled([...pendingWrites])
      await new Promise((resolveClose) => server.close(() => resolveClose()))
    },
  }
}

function parseCliArgs(argv) {
  const opts = {
    upstream: process.env.AGENTVEIL_PROBE_UPSTREAM || '',
    port: 18080,
    host: '127.0.0.1',
    out: '',
    canaries: [],
    canaryFile: '',
    vaultFile: '',
    showRaw: false,
    passthroughEncoding: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    switch (a) {
      case '--upstream':
        opts.upstream = argv[++i] ?? ''
        break
      case '--port':
        opts.port = Number(argv[++i] ?? '18080')
        break
      case '--host':
        opts.host = argv[++i] ?? '127.0.0.1'
        break
      case '--out':
        opts.out = argv[++i] ?? ''
        break
      case '--canary':
        if (argv[i + 1] !== undefined) opts.canaries.push(argv[++i])
        break
      case '--canary-file':
        opts.canaryFile = argv[++i] ?? ''
        break
      case '--vault':
        opts.vaultFile = argv[++i] ?? ''
        break
      case '--show-raw':
        opts.showRaw = true
        break
      case '--passthrough-encoding':
        opts.passthroughEncoding = true
        break
      case '-h':
      case '--help':
        opts.help = true
        break
      default:
        throw new Error(`Unknown argument: ${a}`)
    }
  }
  return opts
}

function printHelp() {
  console.log(`Usage: node scripts/mitm-probe.mjs --upstream <url> [options]

Options:
  --upstream <url>        Target LLM API base URL (or env AGENTVEIL_PROBE_UPSTREAM)
  --port <n>              Local listen port (default: 18080)
  --host <addr>           Local listen host (default: 127.0.0.1)
  --out <dir>             Output directory (default: .agentveil-probe/run-<timestamp>)
  --canary <value>        Sensitive canary string to watch for across encodings (repeatable)
  --canary-file <path>    File containing one canary string per line (# comments allowed)
  --vault <path>          agentveil vault JSON file (~/.agentveil/vaults/<id>.json) to load canaries
  --show-raw              Include raw leak snippets in probe logs (masked by default)
  --passthrough-encoding  Preserve client Accept-Encoding instead of forcing identity
  -h, --help              Show this help`)
}

async function runCli() {
  const opts = parseCliArgs(process.argv.slice(2))
  if (opts.help) {
    printHelp()
    return
  }
  if (!opts.upstream) {
    printHelp()
    process.exitCode = 1
    return
  }
  const canaries = loadCanaries({
    terms: opts.canaries,
    canaryFile: opts.canaryFile || undefined,
    vaultFile: opts.vaultFile || undefined,
  })
  const probe = createProbeServer({
    upstream: opts.upstream,
    outDir: opts.out || `.agentveil-probe/run-${new Date().toISOString().replace(/[:.]/g, '-')}`,
    canaries,
    showRaw: opts.showRaw,
    passthroughEncoding: opts.passthroughEncoding,
  })
  const addr = await probe.listen(opts.port, opts.host)
  console.log(`agentveil MITM probe listening on http://${addr.host}:${addr.port} -> ${opts.upstream}`)
  console.log(`loaded ${canaries.length} canary value(s); artifacts -> ${probe.outDir}`)
  const shutdown = async () => {
    await probe.close()
    process.exit(0)
  }
  process.on('SIGINT', shutdown)
  process.on('SIGTERM', shutdown)
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  runCli().catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
