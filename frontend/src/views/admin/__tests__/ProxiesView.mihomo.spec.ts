import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import ProxiesView from '../ProxiesView.vue'

const { api, store } = vi.hoisted(() => ({
  api: {
    list: vi.fn(), getAllWithCount: vi.fn(), create: vi.fn(), update: vi.fn(),
    batchCreate: vi.fn(), mihomoStatus: vi.fn(), previewMihomo: vi.fn(),
  },
  store: { showError: vi.fn(), showSuccess: vi.fn(), showInfo: vi.fn() },
}))

vi.mock('@/api/admin', () => ({ adminAPI: { proxies: api } }))
vi.mock('@/stores/app', () => ({ useAppStore: () => store }))
vi.mock('vue-i18n', async () => ({
  ...await vi.importActual<typeof import('vue-i18n')>('vue-i18n'),
  useI18n: () => ({ t: (key: string) => key }),
}))

const uri = 'trojan://synthetic-password@proxy.example:443#sample'
const node = { name: 'sample', protocol: 'trojan', host: 'proxy.example', port: 443, username: '', password: uri }
const preview = { proxies: [node], invalid: 0, duplicate: 0 }
const mountView = () => mount(ProxiesView, {
  global: { stubs: {
    AppLayout: { template: '<div><slot /></div>' },
    TablePageLayout: { template: '<div><slot name="filters"/><slot name="table"/></div>' },
    DataTable: {
      inheritAttrs: false,
      props: ['data'],
      template: '<div v-for="row in data" :key="row.id"><slot name="cell-address" :row="row" /><slot name="cell-auth" :row="row" /><slot name="cell-actions" :row="row" /></div>',
    },
    BaseDialog: { props: ['show'], template: '<div v-if="show"><slot /><slot name="footer" /></div>' },
    Select: {
      props: ['modelValue', 'options', 'disabled', 'placeholder'],
      emits: ['update:modelValue', 'change'],
      template: `<select :value="modelValue" :disabled="disabled" :data-filter="placeholder"
        @change="$emit('update:modelValue',$event.target.value); $emit('change',$event.target.value)">
        <option v-for="option in options" :key="option.value" :value="option.value">{{ option.label }}</option></select>`,
    },
    Icon: true, Pagination: true, ImportDataModal: true, ConfirmDialog: true, ProxyAdBanner: true,
  } },
})

let view: ReturnType<typeof mountView>
async function click(key: string) {
  await view.findAll('button').find((el) => el.text().includes(key))!.trigger('click')
  await flushPromises()
}

beforeEach(async () => {
  vi.resetAllMocks()
  api.list.mockResolvedValue({ items: [{ ...node, id: 6, status: 'active', expiry_warn_days: 7 }], total: 1, pages: 1 })
  api.getAllWithCount.mockResolvedValue([])
  api.mihomoStatus.mockResolvedValue({ enabled: true, running: false, nodes: 0 })
  api.previewMihomo.mockResolvedValue(preview)
  api.batchCreate.mockResolvedValue({ created: 1, skipped: 0 })
  view = mountView()
  await flushPromises()
})

afterEach(() => view.unmount())

describe('Mihomo nodes in IP management', () => {
  it('includes each supported protocol and resolves a share link before creating', async () => {
    await click('admin.proxies.createProxy')
    const select = view.get('#create-proxy-form select')
    for (const protocol of ['ss', 'vmess', 'vless', 'trojan', 'hysteria2', 'tuic']) {
      expect(select.find(`option[value="${protocol}"]`).exists()).toBe(true)
    }
    await select.setValue('trojan')
    await view.get('#create-proxy-form input[type="password"]').setValue(uri)
    await view.get('#create-proxy-form').trigger('submit')
    await flushPromises()
    expect(api.previewMihomo).toHaveBeenCalled()
    expect(api.create).toHaveBeenCalledWith(expect.objectContaining(node))
    expect(view.html()).not.toContain('synthetic-password')
  })

  it('keeps managed credentials out of row actions and metadata-only edits', async () => {
    expect(view.find('button[title="admin.proxies.copyProxyUrl"]').exists()).toBe(false)
    await click('common.edit')
    const input = view.get<HTMLInputElement>('#edit-proxy-form input[type="password"]')
    expect(input.element.value).toBe('')
    await view.get('#edit-proxy-form input[type="text"]').setValue('renamed')
    await view.get('#edit-proxy-form').trigger('submit')
    await flushPromises()
    expect(api.previewMihomo).not.toHaveBeenCalled()
    const changes = api.update.mock.calls[0][1]
    expect(changes).toMatchObject({ name: 'renamed' })
    expect(changes).not.toHaveProperty('password')
    expect(view.html()).not.toContain('synthetic-password')
  })

  it('updates the address and credentials together when a new share link is supplied', async () => {
    const next = { ...node, host: 'new.example', password: uri.replace('proxy.example', 'new.example') }
    api.previewMihomo.mockResolvedValueOnce({ ...preview, proxies: [next] })
    await click('common.edit')
    await view.get('#edit-proxy-form input[type="password"]').setValue(next.password)
    await view.get('#edit-proxy-form').trigger('submit')
    await flushPromises()
    expect(api.update).toHaveBeenCalledWith(6, expect.objectContaining(next))
  })

  it('previews and imports only selected nodes, hiding secrets even when the server fails', async () => {
    const second = { ...node, name: 'second', host: 'new.example', password: uri.replace('proxy.example', 'new.example') }
    const source = 'https://subscribe.example/sub?token=private-test-value'
    api.previewMihomo.mockResolvedValueOnce({ proxies: [node, second], invalid: 2, duplicate: 3 })
    await click('admin.proxies.createProxy')
    await click('admin.proxies.mihomo.importTab')
    await view.get('textarea').setValue(source)
    expect(api.previewMihomo).not.toHaveBeenCalled()
    await click('admin.proxies.mihomo.preview')
    expect(view.text()).toContain('new.example')
    expect(view.html()).not.toContain('private-test-value')
    expect(view.html()).not.toContain('synthetic-password')
    const checks = view.findAll('[data-test="node-row"] input')
    expect(checks).toHaveLength(2)
    await checks[1].setValue(false)
    api.batchCreate.mockRejectedValueOnce({ message: source, response: { data: { detail: uri } } })
    await click('admin.proxies.importProxies')
    expect(api.batchCreate).toHaveBeenCalledWith([node])
    expect(store.showError).toHaveBeenCalledWith('admin.proxies.failedToImport')
    expect(view.text()).not.toContain('synthetic-password')
    await click('admin.proxies.importProxies')
    expect(store.showSuccess).toHaveBeenCalled()
  })

  it('never submits a stale preview after a source change', async () => {
    let resolve!: (data: typeof preview) => void
    api.previewMihomo.mockReturnValueOnce(new Promise((done) => { resolve = done }))
    await click('admin.proxies.createProxy')
    await click('admin.proxies.mihomo.importTab')
    await view.get('textarea').setValue(uri)
    await click('admin.proxies.mihomo.preview')
    await view.get('textarea').setValue('different')
    resolve(preview)
    await flushPromises()
    expect(view.find('[data-test="node-row"]').exists()).toBe(false)
    expect(api.batchCreate).not.toHaveBeenCalled()
  })

  it('discards a pending single node after closing and reopening the form', async () => {
    let resolve!: (data: typeof preview) => void
    api.previewMihomo.mockReturnValueOnce(new Promise((done) => { resolve = done }))
    await click('admin.proxies.createProxy')
    await view.get('#create-proxy-form select').setValue('trojan')
    await view.get('#create-node-uri').setValue(uri)
    await view.get('#create-proxy-form').trigger('submit')
    await click('common.cancel')
    await click('admin.proxies.createProxy')
    resolve(preview)
    await flushPromises()
    expect(api.create).not.toHaveBeenCalled()
    expect(store.showError).not.toHaveBeenCalled()
  })

  it('rejects mismatches and leaves ordinary protocols usable without the engine', async () => {
    await click('admin.proxies.createProxy')
    await view.get('#create-proxy-form select').setValue('vless')
    await view.get('#create-proxy-form input[type="password"]').setValue(uri)
    await view.get('#create-proxy-form').trigger('submit')
    await flushPromises()
    expect(api.create).not.toHaveBeenCalled()
    expect(store.showError).toHaveBeenCalled()
    await click('common.cancel')
    api.mihomoStatus.mockRejectedValue(new Error('unavailable'))
    await click('admin.proxies.createProxy')
    await view.get('#create-proxy-form select').setValue('ss')
    expect(view.get('button[form="create-proxy-form"]').attributes('disabled')).toBeDefined()
    await view.get('#create-proxy-form select').setValue('http')
    expect(view.get('button[form="create-proxy-form"]').attributes('disabled')).toBeUndefined()
  })
})
