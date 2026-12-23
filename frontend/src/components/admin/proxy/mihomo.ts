import type { MihomoProtocol, MihomoNode, ProxyProtocol } from '@/types'

const protocolLabels: Record<MihomoProtocol, string> = {
  ss: 'Shadowsocks',
  vmess: 'VMess',
  vless: 'VLESS',
  trojan: 'Trojan',
  hysteria2: 'Hysteria2',
  tuic: 'TUIC',
}

export const mihomoOptions = Object.entries(protocolLabels).map(([value, label]) => ({ value, label }))

export function isMihomo(protocol: ProxyProtocol): protocol is MihomoProtocol {
  return Object.prototype.hasOwnProperty.call(protocolLabels, protocol)
}

export function addressOf({ host, port }: Pick<MihomoNode, 'host' | 'port'>): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]:${port}` : `${host}:${port}`
}

export function nodeName(node: MihomoNode): string {
  const name = node.name?.trim()
  if (!name || name.includes('://') || /[?&](?:token|key|password)=/i.test(name)) {
    return addressOf(node).slice(0, 100)
  }
  return name
}
