import http from 'node:http'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import { describe, expect, it } from 'vitest'
import {
  buildCanaryMatchers,
  createProbeServer,
  extractSseSummary,
  loadCanaries,
  scanPayloadForLeaks,
  scrubHeaders,
} from './mitm-probe.mjs'

describe('mitm-probe', () => {
  it('detects raw, base64, percent, git-octal, hex, and unicode leaks with exact JSON paths', () => {
    const name = '晏子忻'
    const matchers = buildCanaryMatchers([{ label: '__AV_PERSON_5__', value: name }])
    const payload = {
      messages: [
        { role: 'user', content: `plain=${name}` },
        { role: 'tool', content: `b64=${Buffer.from(name, 'utf8').toString('base64')}` },
        { role: 'tool', content: `pct=${encodeURIComponent(name)}` },
        { role: 'tool', content: 'git=\\346\\231\\217\\345\\255\\220\\345\\277\\273.pdf' },
        { role: 'tool', content: 'hex=\\xe6\\x99\\x8f\\xe5\\xad\\x90\\xe5\\xbf\\xbb' },
        { role: 'tool', content: 'uni=\\u664f\\u5b50\\u5ffb' },
      ],
    }

    const leaks = scanPayloadForLeaks(JSON.stringify(payload), payload, matchers)
    const encodings = new Set(leaks.map((l) => l.encoding))
    expect(encodings).toContain('raw')
    expect(encodings).toContain('base64')
    expect(encodings).toContain('percent')
    expect(encodings).toContain('octal')
    expect(encodings).toContain('hex-escape')
    expect(encodings).toContain('unicode')

    const octalLeak = leaks.find((l) => l.encoding === 'octal')
    expect(octalLeak).toBeDefined()
    expect(octalLeak.label).toBe('__AV_PERSON_5__')
    expect(octalLeak.path).toBe('messages[3].content')
    expect(octalLeak.sample).toContain('[masked')

    const rawModeLeaks = scanPayloadForLeaks(JSON.stringify(payload), payload, matchers, { showRaw: true })
    expect(rawModeLeaks.find((l) => l.encoding === 'raw')?.sample).toContain(name)
  })

  it('proxies OpenAI SSE, Anthropic SSE, and gzipped JSON while capturing pre-restore placeholders and leaks', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'av-probe-test-'))
    const vaultPath = join(dir, 'vault.json')
    writeFileSync(
      vaultPath,
      JSON.stringify({
        version: 1,
        entries: [{ original: '晏子忻', placeholder: '__AV_PERSON_1__', kind: 'PERSON' }],
      }),
    )

    let mode = 'openai-sse'
    const upstream = http.createServer((req, res) => {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        if (mode === 'openai-sse') {
          res.writeHead(200, { 'content-type': 'text/event-stream' })
          res.write('data: {"choices":[{"index":0,"delta":{"content":"Employee __AV_PER"}}]}\n\n')
          res.write('data: {"choices":[{"index":0,"delta":{"content":"SON_1__"}}]}\n\n')
          res.write('data: [DONE]\n\n')
          res.end()
        } else if (mode === 'anthropic-sse') {
          res.writeHead(200, { 'content-type': 'text/event-stream' })
          res.write('data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"tu_1","name":"bash"}}\n\n')
          res.write('data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\\"cmd\\":\\"echo __AV_PERSON_1__\\"}"}}\n\n')
          res.end()
        } else {
          const body = gzipSync(Buffer.from(JSON.stringify({ choices: [{ message: { content: 'ok __AV_PERSON_1__' } }] })))
          res.writeHead(200, { 'content-type': 'application/json', 'content-encoding': 'gzip' })
          res.end(body)
        }
      })
    })

    await new Promise((r) => upstream.listen(0, '127.0.0.1', r))
    const upAddr = upstream.address()
    const upstreamUrl = `http://127.0.0.1:${upAddr.port}`

    const outDir = join(dir, 'artifacts')
    const canaries = loadCanaries({ vaultFile: vaultPath })
    const probe = createProbeServer({ upstream: upstreamUrl, outDir, canaries, quiet: true })

    try {
      const addr = await probe.listen(0, '127.0.0.1')
      const base = `http://${addr.host}:${addr.port}`

      // 1. OpenAI SSE with leaked octal in outbound message + split placeholder in inbound stream
      const r1 = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer sk-real-secret-key' },
        body: JSON.stringify({
          messages: [{ role: 'user', content: '\\346\\231\\217\\345\\255\\220\\345\\277\\273' }],
        }),
      })
      const r1Text = await r1.text()
      expect(r1Text).toContain('Employee __AV_PER')

      // 2. Anthropic SSE
      mode = 'anthropic-sse'
      const r2 = await fetch(`${base}/v1/messages`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-api-key': 'sk-ant-real-key' },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'hi __AV_PERSON_1__' }] }),
      })
      await r2.text()

      // 3. Gzipped JSON response
      mode = 'gzip-json'
      const r3 = await fetch(`${base}/v1/chat/completions`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ messages: [{ role: 'user', content: 'clean' }] }),
      })
      expect(await r3.json()).toEqual({ choices: [{ message: { content: 'ok __AV_PERSON_1__' } }] })

      // Flush probe writes before checking files
      await probe.close()

      const req1 = JSON.parse(readFileSync(join(outDir, 'req-0001.json'), 'utf8'))
      expect(req1.headers.authorization).toBe('[REDACTED]')
      expect(req1.leaks.some((l) => l.encoding === 'octal' && l.path === 'messages[0].content')).toBe(true)

      const res1Summary = JSON.parse(readFileSync(join(outDir, 'res-0001.summary.json'), 'utf8'))
      expect(res1Summary.format).toBe('openai-chat-sse')
      expect(res1Summary.text).toBe('Employee __AV_PERSON_1__')
      expect(res1Summary.placeholders).toEqual(['__AV_PERSON_1__'])

      const req2 = JSON.parse(readFileSync(join(outDir, 'req-0002.json'), 'utf8'))
      expect(req2.headers['x-api-key']).toBe('[REDACTED]')
      expect(req2.outboundPlaceholders).toEqual(['__AV_PERSON_1__'])

      const res2Summary = JSON.parse(readFileSync(join(outDir, 'res-0002.summary.json'), 'utf8'))
      expect(res2Summary.format).toBe('anthropic-sse')
      expect(res2Summary.toolCalls[0].name).toBe('bash')
      expect(res2Summary.placeholders).toEqual(['__AV_PERSON_1__'])

      const res3Summary = JSON.parse(readFileSync(join(outDir, 'res-0003.summary.json'), 'utf8'))
      expect(res3Summary.format).toBe('openai-chat-json')
      expect(res3Summary.placeholders).toEqual(['__AV_PERSON_1__'])

      const findings = readFileSync(join(outDir, 'findings.jsonl'), 'utf8').trim().split('\n').map((l) => JSON.parse(l))
      expect(findings.length).toBeGreaterThanOrEqual(1)
      expect(findings[0].encoding).toBe('octal')

      const summaries = readFileSync(join(outDir, 'summary.jsonl'), 'utf8').trim().split('\n')
      expect(summaries).toHaveLength(3)

      expect(scrubHeaders({ Authorization: 'Bearer x', 'Content-Type': 'application/json' })).toEqual({
        Authorization: '[REDACTED]',
        'Content-Type': 'application/json',
      })
      expect(extractSseSummary('data: {"type":"response.output_text.delta","delta":"hi __AV_ORG_2__"}\n\n', 'text/event-stream')).toMatchObject({
        format: 'openai-responses-sse',
        text: 'hi __AV_ORG_2__',
        placeholders: ['__AV_ORG_2__'],
      })
    } finally {
      await new Promise((r) => upstream.close(r))
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
