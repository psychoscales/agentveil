import { describe, expect, it } from 'vitest'
import { AgentMonitor } from '../src/index.ts'

describe('dsh agent monitor', () => {
  it('joins agent lifecycle, tree discovery, and request accounting', () => {
    const monitor = new AgentMonitor()
    monitor.observeAgent({ id: 'lead', status: 'running', model: { provider: 'private', id: 'm' } })
    monitor.observeSubagentStart({ id: 'child', parentSessionId: 'lead', provider: 'private', local: true })
    monitor.observeDescendants([{ id: 'child', parentId: 'lead', depth: 1, path: 'worker', provider: 'private', activity: 'running' }])
    monitor.observeRequest('child', 'private', 'm', true)

    expect(monitor.snapshot()).toEqual([
      { id: 'lead', status: 'running', provider: 'private', model: 'm', protectedRequests: 0, bypassedRequests: 0 },
      expect.objectContaining({ id: 'child', parentId: 'lead', path: 'worker', depth: 1, protectedRequests: 1, local: true }),
    ])
    expect(monitor.parentChain('child')).toEqual(['lead', 'child'])
  })

  it('supports real dsh agent.model.current() facade, depth-2 chains, and unredacted request counts', () => {
    const monitor = new AgentMonitor()
    monitor.observeAgent({
      id: 'lead',
      status: 'idle',
      model: { current: () => ({ provider: 'private', model: 'm' }) },
    })
    monitor.observeSubagentStart({ id: 'sub1', parentSessionId: 'lead', provider: 'private', local: true })
    monitor.observeSubagentStart({ id: 'sub2', parentSessionId: 'sub1', provider: 'raw-upstream', local: true })
    monitor.observeRequest('sub2', 'raw-upstream', 'm', false)

    expect(monitor.parentChain('sub2')).toEqual(['lead', 'sub1', 'sub2'])
    const table = monitor.formatTable()
    expect(table).toContain('- lead [root]')
    expect(table).toContain('- sub2 [child of sub1] status=running route=raw-upstream/m protected=0 unredacted=1')
  })

  it('removes disposed agents without affecting other rows', () => {
    const monitor = new AgentMonitor()
    monitor.observeAgent({ id: 'lead' })
    monitor.observeAgent({ id: 'child' })
    monitor.remove('child')
    expect(monitor.snapshot().map((row) => row.id)).toEqual(['lead'])
  })
})
