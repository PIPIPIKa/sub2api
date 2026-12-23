import { beforeEach, describe, expect, it, vi } from 'vitest'

const { get, post } = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }))
vi.mock('@/api/client', () => ({ apiClient: { get, post } }))

import { getAll, getAllWithCount, list, mihomoStatus, previewMihomo } from '@/api/admin/proxies'

describe('Mihomo admin API', () => {
  it('returns status even when no node has been added yet', async () => {
    const data = { enabled: true, running: false, nodes: 0 }
    get.mockResolvedValueOnce({ data })
    await expect(mihomoStatus()).resolves.toEqual(data)
    expect(get).toHaveBeenCalledWith('/admin/proxies/mihomo/status')
  })

  it('keeps sensitive URLs inside the password field and forwards cancellation', async () => {
    const password = 'https://subscribe.example/sub?token=private-test-value'
    const data = { proxies: [], invalid: 1, duplicate: 0 }
    const { signal } = new AbortController()
    post.mockResolvedValueOnce({ data })
    await expect(previewMihomo(password, signal)).resolves.toEqual(data)
    expect(post).toHaveBeenCalledWith('/admin/proxies/mihomo/preview', { password }, { signal })
  })

  it('rejects invalid successful responses from older servers', async () => {
    get.mockResolvedValueOnce({ data: '<html>App</html>' })
    post.mockResolvedValueOnce({ data: { proxies: null } })
    await expect(mihomoStatus()).rejects.toThrow('Invalid Mihomo status')
    await expect(previewMihomo('invalid')).rejects.toThrow('Invalid Mihomo preview')
  })
})

describe.each([
  { name: 'paginated list', load: () => list(), wrap: (items: unknown[]) => ({ items, total: items.length, pages: 1 }) },
  { name: 'account selector', load: getAll, wrap: (items: unknown[]) => items },
  { name: 'account selector with counts', load: getAllWithCount, wrap: (items: unknown[]) => items },
])('$name', ({ load, wrap }) => {
  beforeEach(() => { get.mockReset() })

  it.each(['', undefined, null, {}, { items: null }, { items: {} }])(
    'rejects an empty or malformed successful response: %j',
    async (data) => {
      get.mockResolvedValue({ data })
      await expect(load()).rejects.toThrow('Invalid proxy list response')
    },
  )

  it.each([{ items: [] }, { items: [{ id: 1, name: 'valid proxy' }] }])('preserves valid rows: %j', async ({ items }) => {
    const data = wrap(items)
    get.mockResolvedValue({ data })
    await expect(load()).resolves.toBe(data)
  })
})
