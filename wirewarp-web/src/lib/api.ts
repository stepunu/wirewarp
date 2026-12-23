const API_BASE = '/api'

function getToken(): string | null {
  return localStorage.getItem('token')
}

export function setToken(token: string) {
  localStorage.setItem('token', token)
}

export function clearToken() {
  localStorage.removeItem('token')
}

export function isAuthenticated(): boolean {
  return !!getToken()
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string>) || {}),
  }
  if (token) {
    headers['Authorization'] = `Bearer ${token}`
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers })

  if (res.status === 401) {
    clearToken()
    window.location.href = '/login'
    throw new Error('Unauthorized')
  }

  if (!res.ok) {
    const body = await res.text()
    throw new Error(`${res.status}: ${body}`)
  }

  if (res.status === 204) return undefined as T
  return res.json()
}

function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const q = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value != null && value !== '') q.set(key, String(value))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

// Auth
export const auth = {
  login: (username: string, password: string) =>
    request<{ access_token: string; token_type: string }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  ldapLogin: (username: string, password: string) =>
    request<{ access_token: string; token_type: string }>('/auth/ldap/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<void>('/auth/logout', { method: 'POST' }),
  me: () => request<import('./types').User>('/auth/me'),
  providers: () =>
    request<{ active_provider: import('./types').AuthProvider }>('/auth/providers'),
}

// Admin user management
export const users = {
  list: () => request<import('./types').User[]>('/users'),
  create: (data: {
    username: string
    email: string
    password: string
    role: import('./types').Role
  }) =>
    request<import('./types').User>('/users', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  patch: (
    id: string,
    data: { role?: import('./types').Role; is_active?: boolean },
  ) =>
    request<import('./types').User>(`/users/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) => request<void>(`/users/${id}`, { method: 'DELETE' }),
}

// Agents
export const agents = {
  list: () => request<import('./types').Agent[]>('/agents'),
  get: (id: string) => request<import('./types').Agent>(`/agents/${id}`),
  del: (id: string) => request<void>(`/agents/${id}`, { method: 'DELETE' }),
  createToken: (agent_type: string) =>
    request<import('./types').RegistrationTokenIssued>('/agents/tokens', {
      method: 'POST',
      body: JSON.stringify({ agent_type }),
    }),
  issueJwt: (id: string) =>
    request<{ agent_id: string; jwt: string }>(`/agents/${id}/issue-jwt`, { method: 'POST' }),
  update: (id: string) =>
    request<{ command_id: string }>(`/agents/${id}/update`, { method: 'POST' }),
  healEvents: (id: string, limit = 50) =>
    request<import('./types').HealEvent[]>(`/agents/${id}/heal-events?limit=${limit}`),
}

// Unified Nodes
export const edgeMigrations = {
  list: () => request<import('./types').EdgeMigration[]>('/edge/migrations'),
  preview: (data: import('./types').EdgeMigrationRequest) => request<import('./types').EdgeMigrationPreview>('/edge/migrations/preview', { method: 'POST', body: JSON.stringify(data) }),
  stage: (data: import('./types').EdgeMigrationStageRequest) => request<import('./types').EdgeMigration>('/edge/migrations', { method: 'POST', body: JSON.stringify(data) }),
  action: (id: string, action: 'provision' | 'test' | 'finalize' | 'rollback' | 'cancel', revision: number) => request<import('./types').EdgeMigration>(`/edge/migrations/${id}/${action}`, { method: 'POST', body: JSON.stringify({ revision }) }),
  discard: (id: string, revision: number) => request<void>(`/edge/migrations/${id}?revision=${revision}`, { method: 'DELETE' }),
}

export const nodes = {
  list: () => request<import('./types').Node[]>('/nodes'),
  get: (id: string) => request<import('./types').Node>(`/nodes/${id}`),
  rename: (id: string, name: string) =>
    request<import('./types').Node>(`/nodes/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ name }),
    }),
  edge: (id: string) => request<import('./types').NodeEdge>(`/nodes/${id}/edge`),
  edgeCapabilities: (id: string) =>
    request<import('./types').NodeEdgeCapabilities>(`/nodes/${id}/edge/capabilities`),
  updateEdgeCapabilities: (
    id: string,
    data: { mode?: import('./types').EdgeMode; state?: import('./types').EdgeState; components?: Record<string, string>; lan_bind_ip?: string | null; public_bind_ip?: string | null; rfc2136_nameserver_override?: string | null },
  ) =>
    request<import('./types').NodeEdgeCapabilities>(`/nodes/${id}/edge/capabilities`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),
  installEdge: (id: string) =>
    request<import('./types').NodeEdgeActionResult>(`/nodes/${id}/edge/install`, { method: 'POST' }),
  enableEdge: (id: string) =>
    request<import('./types').NodeEdgeActionResult>(`/nodes/${id}/edge/enable`, { method: 'POST' }),
  disableEdge: (id: string) =>
    request<import('./types').NodeEdgeActionResult>(`/nodes/${id}/edge/disable`, { method: 'POST' }),
  reconcileEdge: (id: string) =>
    request<{ command_id: string; sent: boolean }>(`/nodes/${id}/edge/reconcile`, {
      method: 'POST',
    }),
  edgePolicy: (id: string) =>
    request<import('./types').EdgeNodePolicy>(`/nodes/${id}/edge/policy`),
  updateEdgePolicy: (id: string, data: import('./types').EdgeNodePolicyUpdate) =>
    request<import('./types').EdgeNodePolicy>(`/nodes/${id}/edge/policy`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  updateEdgeGlobalPolicy: (id: string, data: { rate_limit_rps?: number | null; rate_limit_burst?: number | null }) =>
    request<import('./types').ServerEdgePolicy>(`/nodes/${id}/edge/global-policy`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  edgeEffective: (id: string) =>
    request<import('./types').EdgeNodePolicy>(`/nodes/${id}/edge/effective`),
  edgeRoutes: (id: string) =>
    request<import('./types').EdgeRoute[]>(`/nodes/${id}/edge/routes`),
  createEdgeRoute: (id: string, data: import('./types').EdgeRouteUpsert) =>
    request<import('./types').EdgeRoute>(`/nodes/${id}/edge/routes`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  upsertEdgeRouteByDomain: (id: string, domain: string, data: import('./types').EdgeRouteUpsert) =>
    request<import('./types').EdgeRoute>(`/nodes/${id}/edge/routes/by-domain/${encodeURIComponent(domain)}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),
  edgeAccessEvents: (
    id: string,
    params: {
      route_id?: string
      host?: string
      status?: number
      action?: string
      client_ip?: string
      country?: string
      method?: string
      path_prefix?: string
      since?: string
      until?: string
      limit?: number
    } = {},
  ) =>
    request<import('./types').EdgeAccessEventList>(`/nodes/${id}/edge/access-events${qs(params)}`),
  edgeCache: (id: string) =>
    request<import('./types').EdgeCacheState>(`/nodes/${id}/edge/cache`),
  updateEdgeCache: (id: string, data: import('./types').EdgeCachePatch) =>
    request<import('./types').EdgeCacheState>(`/nodes/${id}/edge/cache`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  purgeEdgeCache: (id: string, data: import('./types').EdgeCachePurgeRequest) =>
    request<{ status: string; scope: string; sent: boolean; command_id: string | null }>(
      `/nodes/${id}/edge/cache/purge`,
      { method: 'POST', body: JSON.stringify(data) },
    ),
  installEdgeCache: (id: string) =>
    request<{ sent: boolean; command_id: string | null }>(`/nodes/${id}/edge/cache/install`, { method: 'POST' }),
  reconcileEdgeCache: (id: string) =>
    request<{ sent: boolean; command_id: string | null }>(`/nodes/${id}/edge/cache/reconcile`, { method: 'POST' }),
  edgeCacheStats: (id: string) =>
    request<{ backend: Record<string, unknown> | null; available: boolean; policy: Record<string, unknown> }>(
      `/nodes/${id}/edge/cache/stats`,
    ),
  testEdgeCache: (id: string) =>
    request<{ status: string }>(`/nodes/${id}/edge/cache/test`, { method: 'POST' }),
  edgeRendered: (id: string) =>
    request<import('./types').EdgeRenderedConfig>(`/nodes/${id}/edge/rendered`),
  validateEdge: (id: string) =>
    request<{ valid: boolean; errors: Record<string, unknown>[]; warnings: Record<string, unknown>[] }>(
      `/nodes/${id}/edge/validate`,
      { method: 'POST' },
    ),
  edgeVersions: (id: string) =>
    request<import('./types').EdgeConfigVersion[]>(`/nodes/${id}/edge/versions`),
  rollbackEdgeVersion: (id: string, versionId: string) =>
    request<{ sent: boolean; command_id: string | null; version_id: string }>(
      `/nodes/${id}/edge/versions/${versionId}/rollback`,
      { method: 'POST' },
    ),
  edgeFragments: (id: string) =>
    request<import('./types').EdgeFragment[]>(`/nodes/${id}/edge/fragments`),
  createEdgeFragment: (id: string, data: import('./types').EdgeFragmentCreate) =>
    request<import('./types').EdgeFragment>(`/nodes/${id}/edge/fragments`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  edgeUpstreamPools: (id: string) =>
    request<import('./types').EdgeUpstreamPool[]>(`/nodes/${id}/edge/upstream-pools`),
  createEdgeUpstreamPool: (id: string, data: import('./types').EdgeUpstreamPoolUpsert) =>
    request<import('./types').EdgeUpstreamPool>(`/nodes/${id}/edge/upstream-pools`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  edgeDesiredState: (id: string, params: { include_sensitive?: boolean } = {}) =>
    request<import('./types').EdgeDesiredStateResponse>(`/nodes/${id}/edge/desired-state${qs(params)}`),
  putEdgeDesiredState: (
    id: string,
    data: Record<string, unknown>,
    params: { dry_run?: boolean; apply?: boolean; prune?: boolean; return_diff?: boolean } = {},
  ) =>
    request<import('./types').EdgeDesiredStateResponse>(
      `/nodes/${id}/edge/desired-state${qs(params)}`,
      { method: 'PUT', body: JSON.stringify(data) },
    ),
  previewTraefikImport: (id: string, data: import('./types').NodeTraefikImportRequest) =>
    request<import('./types').TraefikImportPreview>(`/nodes/${id}/edge/import/traefik/preview`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  applyTraefikImport: (
    id: string,
    data: import('./types').NodeTraefikImportRequest,
    mode: 'apply' | 'upsert' = 'apply',
  ) =>
    request<import('./types').TraefikImportResult>(`/nodes/${id}/edge/import/traefik/${mode}`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
}

// Tunnel Servers
export const tunnelServers = {
  list: () => request<import('./types').TunnelServer[]>('/tunnel-servers'),
  get: (id: string) => request<import('./types').TunnelServer>(`/tunnel-servers/${id}`),
  summary: (id: string) =>
    request<import('./types').TunnelServerSummary>(`/tunnel-servers/${id}/summary`),
  wgPeers: (id: string) =>
    request<import('./types').WgPeerSnapshot[]>(`/tunnel-servers/${id}/wg-peers`),
  crowdsec: (id: string) =>
    request<import('./types').CrowdSecStatus>(`/tunnel-servers/${id}/crowdsec`),
  installCrowdsec: (id: string) =>
    request<{ command_id: string; sent: boolean }>(
      `/tunnel-servers/${id}/crowdsec/install`,
      { method: 'POST' },
    ),
  update: (id: string, data: Record<string, unknown>) =>
    request<import('./types').TunnelServer>(`/tunnel-servers/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) => request<void>(`/tunnel-servers/${id}`, { method: 'DELETE' }),
  rebaseSuggestion: (id: string) =>
    request<{ tunnel_network: string }>(`/tunnel-servers/${id}/rebase-suggestion`),
  rebase: (id: string, tunnel_network: string) =>
    request<import('./types').TunnelServer>(`/tunnel-servers/${id}/rebase`, {
      method: 'POST',
      body: JSON.stringify({ tunnel_network }),
    }),
  traefik: (id: string) =>
    request<import('./types').TraefikStatus>(`/tunnel-servers/${id}/traefik`),
  installTraefik: (id: string) =>
    request<{ command_id: string; sent: boolean }>(
      `/tunnel-servers/${id}/traefik/install`,
      { method: 'POST' },
    ),
}

// Tunnel Server IPs
export const tunnelServerIPs = {
  list: (tunnelServerId?: string) =>
    request<import('./types').TunnelServerIP[]>(
      `/tunnel-server-ips${tunnelServerId ? `?tunnel_server_id=${tunnelServerId}` : ''}`
    ),
  create: (data: Record<string, unknown>) =>
    request<import('./types').TunnelServerIP>('/tunnel-server-ips', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  update: (id: string, data: Record<string, unknown>) =>
    request<import('./types').TunnelServerIP>(`/tunnel-server-ips/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) => request<void>(`/tunnel-server-ips/${id}`, { method: 'DELETE' }),
}

// Tunnel Clients
export const siteLinks = {
  retainedState: () => request<import('./types').SiteLinkRetainedStates>('/site-links/retained-state'),
  teardown: (data: import('./types').SiteLinkTeardownRequest) => request<import('./types').SiteLinkRetainedStates>('/site-links/teardown', { method: 'POST', body: JSON.stringify(data) }),
  options: () => request<import('./types').SiteLinkOptions>('/site-links/options'),
  list: () => request<import('./types').SiteLink[]>('/site-links'),
  get: (id: string) => request<import('./types').SiteLink>(`/site-links/${id}`),
  create: (data: import('./types').SiteLinkCreate) => request<import('./types').SiteLink>('/site-links', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: string, data: import('./types').SiteLinkUpdate) => request<import('./types').SiteLink>(`/site-links/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
  del: (id: string) => request<void>(`/site-links/${id}`, { method: 'DELETE' }),
  test: (id: string, data: import('./types').SiteLinkProbeRequest) => request<import('./types').SiteLinkProbeStarted>(`/site-links/${id}/test`, { method: 'POST', body: JSON.stringify(data) }),
  testStatus: (id: string, commandId: string) => request<import('./types').SiteLinkProbeStatus>(`/site-links/${id}/test/${commandId}`),
}

export const tunnelClients = {
  list: () => request<import('./types').TunnelClient[]>('/tunnel-clients'),
  get: (id: string) => request<import('./types').TunnelClient>(`/tunnel-clients/${id}`),
  summary: (id: string) =>
    request<import('./types').TunnelClientSummary>(`/tunnel-clients/${id}/summary`),
  wgPeers: (id: string) =>
    request<import('./types').WgPeerSnapshot[]>(`/tunnel-clients/${id}/wg-peers`),
  update: (id: string, data: Record<string, unknown>) =>
    request<import('./types').TunnelClient>(`/tunnel-clients/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) => request<void>(`/tunnel-clients/${id}`, { method: 'DELETE' }),
}

// Tunnel Client Attachments
export const tunnelClientAttachments = {
  list: (params: { tunnel_client_id?: string; tunnel_server_id?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.tunnel_client_id) q.set('tunnel_client_id', params.tunnel_client_id)
    if (params.tunnel_server_id) q.set('tunnel_server_id', params.tunnel_server_id)
    const qs = q.toString()
    return request<import('./types').TunnelClientAttachment[]>(
      `/tunnel-client-attachments${qs ? `?${qs}` : ''}`
    )
  },
  get: (id: string) =>
    request<import('./types').TunnelClientAttachment>(`/tunnel-client-attachments/${id}`),
  create: (data: { tunnel_client_id: string; tunnel_server_id: string; tunnel_ip?: string }) =>
    request<import('./types').TunnelClientAttachment>('/tunnel-client-attachments', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  update: (id: string, data: { tunnel_ip?: string }) =>
    request<import('./types').TunnelClientAttachment>(`/tunnel-client-attachments/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string, opts: { cascade?: boolean } = {}) =>
    request<void>(
      `/tunnel-client-attachments/${id}${opts.cascade ? '?cascade=1' : ''}`,
      { method: 'DELETE' }
    ),
}

// LAN Clients (per gateway)
export const lanClients = {
  listAll: () => request<import('./types').LanClient[]>('/lan-clients'),
  list: (tunnelClientId: string) =>
    request<import('./types').LanClient[]>(
      `/tunnel-clients/${tunnelClientId}/lan-clients`
    ),
  create: (
    tunnelClientId: string,
    data: {
      lan_ip: string
      mac?: string
      hostname?: string
      egress_attachment_id?: string | null
      egress_tunnel_server_ip_id?: string | null
      dns_record_ids?: import('./types').DnsRecordRef[]
    },
  ) =>
    request<import('./types').LanClient>(
      `/tunnel-clients/${tunnelClientId}/lan-clients`,
      { method: 'POST', body: JSON.stringify(data) },
    ),
  setEgress: (
    tunnelClientId: string,
    lanClientId: string,
    egress_attachment_id: string | null,
    egress_tunnel_server_ip_id: string | null = null,
  ) =>
    request<import('./types').LanClient>(
      `/tunnel-clients/${tunnelClientId}/lan-clients/${lanClientId}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ egress_attachment_id, egress_tunnel_server_ip_id }),
      },
    ),
  setEgressExceptions: (tunnelClientId: string, lanClientId: string, egress_exceptions: string[]) =>
    request<import('./types').LanClient>(
      `/tunnel-clients/${tunnelClientId}/lan-clients/${lanClientId}`,
      { method: 'PATCH', body: JSON.stringify({ egress_exceptions }) },
    ),
  updateMeta: (
    tunnelClientId: string,
    lanClientId: string,
    data: { hostname?: string; mac?: string },
  ) =>
    request<import('./types').LanClient>(
      `/tunnel-clients/${tunnelClientId}/lan-clients/${lanClientId}`,
      { method: 'PATCH', body: JSON.stringify(data) },
    ),
  setDnsRecords: (
    tunnelClientId: string,
    lanClientId: string,
    dns_record_ids: import('./types').DnsRecordRef[] | null,
  ) =>
    request<import('./types').LanClient>(
      `/tunnel-clients/${tunnelClientId}/lan-clients/${lanClientId}`,
      {
        method: 'PATCH',
        body: JSON.stringify({ dns_record_ids }),
      },
    ),
  del: (tunnelClientId: string, lanClientId: string) =>
    request<void>(
      `/tunnel-clients/${tunnelClientId}/lan-clients/${lanClientId}`,
      { method: 'DELETE' },
    ),
}

// DNS provider helpers
export const dns = {
  zones: () =>
    request<{ id: string; name: string }[]>('/lan-clients/dns/zones'),
  discover: (zone_id: string, ip: string) => {
    const q = new URLSearchParams({ zone_id, ip }).toString()
    return request<import('./types').DnsRecordRef[]>(
      `/lan-clients/dns/discover?${q}`,
    )
  },
}

// Port Forwards
export const portForwards = {
  list: (params: {
    attachment_id?: string
    tunnel_server_id?: string
    service_kind?: import('./types').ServiceKind | 'all' | null
  } = {}) => {
    const q = new URLSearchParams()
    if (params.attachment_id) q.set('attachment_id', params.attachment_id)
    if (params.tunnel_server_id) q.set('tunnel_server_id', params.tunnel_server_id)
    const serviceKind = params.service_kind ?? 'raw'
    if (serviceKind !== 'all') q.set('service_kind', serviceKind)
    const qs = q.toString()
    return request<import('./types').PortForward[]>(
      `/port-forwards${qs ? `?${qs}` : ''}`
    )
  },
  create: (data: Record<string, unknown>) =>
    request<import('./types').PortForward>('/port-forwards', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  update: (id: string, data: Record<string, unknown>) =>
    request<import('./types').PortForward>(`/port-forwards/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) => request<void>(`/port-forwards/${id}`, { method: 'DELETE' }),
  classify: (protocol: 'tcp' | 'udp', port: number, portEnd?: number | null) => {
    const q = new URLSearchParams({ protocol, port: String(port) })
    if (portEnd) q.set('port_end', String(portEnd))
    return request<{ tip: import('./types').SensitiveServiceTip | null }>(
      `/port-forwards/classify?${q.toString()}`,
    )
  },
}

// Settings
export const settings = {
  get: () => request<import('./types').SystemSettings>('/settings'),
  testAcmeDns: (data: { agent_id: string; domain: string }) =>
    request<import('./types').AcmeDnsTestStarted>('/settings/acme/test', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  acmeDnsTestStatus: (commandId: string) =>
    request<import('./types').AcmeDnsTestStatus>(`/settings/acme/test/${commandId}`),
  update: (data: import('./types').SystemSettingsUpdate) =>
    request<import('./types').SystemSettings>('/settings', {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  testAuthConnection: (
    provider: import('./types').AuthProvider,
    config?: import('./types').OidcConfig | import('./types').LdapConfig,
  ) =>
    request<{ ok: boolean; detail: string }>('/settings/auth/test', {
      method: 'POST',
      body: JSON.stringify({ provider, config: config ?? null }),
    }),
}

// Service Templates
export const serviceTemplates = {
  list: () => request<import('./types').ServiceTemplate[]>('/service-templates'),
  create: (data: Record<string, unknown>) =>
    request<import('./types').ServiceTemplate>('/service-templates', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
}

// VPN endpoints (admin)
export const vpnEndpoints = {
  list: () => request<import('./types').VpnEndpoint[]>('/vpn-endpoints'),
  get: (id: string) =>
    request<import('./types').VpnEndpoint>(`/vpn-endpoints/${id}`),
  wgPeers: (id: string) =>
    request<import('./types').WgPeerSnapshot[]>(`/vpn-endpoints/${id}/wg-peers`),
  create: (data: {
    tunnel_client_id: string
    public_endpoint: string
    listen_port?: number
    wg_interface?: string
    dns_servers?: string[] | null
    remote_subnets?: string[]
  }) =>
    request<import('./types').VpnEndpoint>('/vpn-endpoints', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  update: (
    id: string,
    data: Partial<{
      public_endpoint: string
      listen_port: number
      dns_servers: string[] | null
      enabled: boolean
      remote_subnets: string[]
    }>,
  ) =>
    request<import('./types').VpnEndpoint>(`/vpn-endpoints/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) =>
    request<void>(`/vpn-endpoints/${id}`, { method: 'DELETE' }),
  // Per-(user, endpoint) permissions:
  listPermissions: (endpointId: string) =>
    request<import('./types').VpnUserPermissions[]>(
      `/vpn-endpoints/${endpointId}/permissions`,
    ),
  setUserPermissions: (
    endpointId: string,
    userId: string,
    permissions: import('./types').VpnPermissionInput[],
  ) =>
    request<import('./types').VpnPermissionsUpdate>(
      `/vpn-endpoints/${endpointId}/users/${userId}/permissions`,
      {
        method: 'PUT',
        body: JSON.stringify({ permissions }),
      },
    ),
}

// VPN profiles (mixed admin + self-serve)
export const vpnProfiles = {
  // Self-serve
  listMine: () => request<import('./types').VpnProfile[]>('/vpn-profiles/me'),
  createMine: (data: {
    vpn_endpoint_id: string
    label: string
    tunnel_mode: import('./types').VpnTunnelMode
  }) =>
    request<import('./types').VpnProfileIssued>('/vpn-profiles/me', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  regenerateMine: (id: string) =>
    request<import('./types').VpnProfileIssued>(
      `/vpn-profiles/me/${id}/regenerate`,
      { method: 'POST' },
    ),
  deleteMine: (id: string) =>
    request<void>(`/vpn-profiles/me/${id}`, { method: 'DELETE' }),

  // Admin
  list: (params: { user_id?: string; endpoint_id?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.user_id) q.set('user_id', params.user_id)
    if (params.endpoint_id) q.set('endpoint_id', params.endpoint_id)
    const qs = q.toString()
    return request<import('./types').VpnProfile[]>(
      `/vpn-profiles${qs ? `?${qs}` : ''}`,
    )
  },
  create: (data: {
    user_id: string
    vpn_endpoint_id: string
    label: string
    tunnel_mode: import('./types').VpnTunnelMode
  }) =>
    request<import('./types').VpnProfileIssued>('/vpn-profiles', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  patch: (
    id: string,
    data: { label?: string },
  ) =>
    request<import('./types').VpnProfile>(`/vpn-profiles/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  del: (id: string) =>
    request<void>(`/vpn-profiles/${id}`, { method: 'DELETE' }),
}

// Security Edge Console
export const security = {
  overview: (range: '24h' | '7d' | '30d' = '24h') =>
    request<import('./types').SecurityOverview>(`/security/overview?range=${range}`),
  events: (params: { limit?: number; agent_id?: string; source?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    if (params.agent_id) q.set('agent_id', params.agent_id)
    if (params.source) q.set('source', params.source)
    const qs = q.toString()
    return request<import('./types').SecurityEvent[]>(`/security/events${qs ? `?${qs}` : ''}`)
  },
  eventGroups: (params: { limit?: number; agent_id?: string; source?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    if (params.agent_id) q.set('agent_id', params.agent_id)
    if (params.source) q.set('source', params.source)
    const qs = q.toString()
    return request<import('./types').SecurityEventGroup[]>(`/security/events/groups${qs ? `?${qs}` : ''}`)
  },
  serverEdgePolicy: (serverId: string) =>
    request<import('./types').ServerEdgePolicy>(`/security/servers/${serverId}/edge-policy`),
  updateServerEdgePolicy: (
    serverId: string,
    data: { rate_limit_rps?: number | null; rate_limit_burst?: number | null },
  ) =>
    request<import('./types').ServerEdgePolicy>(`/security/servers/${serverId}/edge-policy`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  previewTraefikImport: (data: import('./types').TraefikImportRequest) =>
    request<import('./types').TraefikImportPreview>('/security/traefik/import/preview', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  importTraefik: (data: import('./types').TraefikImportRequest) =>
    request<import('./types').TraefikImportResult>('/security/traefik/import', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  sites: (params: { server_id?: string; agent_id?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.server_id) q.set('server_id', params.server_id)
    if (params.agent_id) q.set('agent_id', params.agent_id)
    const qs = q.toString()
    return request<import('./types').Site[]>(`/security/sites${qs ? `?${qs}` : ''}`)
  },
  createSite: (data: import('./types').SiteCreate) =>
    request<import('./types').Site>('/security/sites', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  updateSite: (id: string, data: import('./types').SiteUpdate) =>
    request<import('./types').Site>(`/security/sites/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  deleteSite: (id: string) =>
    request<void>(`/security/sites/${id}`, { method: 'DELETE' }),
  bans: (params: { server_id?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.server_id) q.set('server_id', params.server_id)
    const qs = q.toString()
    return request<import('./types').BanEntry[]>(`/security/bans${qs ? `?${qs}` : ''}`)
  },
  certs: (params: { server_id?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.server_id) q.set('server_id', params.server_id)
    const qs = q.toString()
    return request<import('./types').CertEntry[]>(`/security/certs${qs ? `?${qs}` : ''}`)
  },
}

// Route-shaped Security Edge APIs
export const edge = {
  profiles: () => request<import('./types').EdgeProfile[]>('/edge/profiles'),
  createProfile: (data: import('./types').EdgeProfileUpsert) =>
    request<import('./types').EdgeProfile>('/edge/profiles', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  profile: (idOrSlug: string) =>
    request<import('./types').EdgeProfile>(`/edge/profiles/${encodeURIComponent(idOrSlug)}`),
  putProfile: (idOrSlug: string, data: import('./types').EdgeProfileUpsert) =>
    request<import('./types').EdgeProfile>(`/edge/profiles/${encodeURIComponent(idOrSlug)}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),
  deleteProfile: (idOrSlug: string) =>
    request<void>(`/edge/profiles/${encodeURIComponent(idOrSlug)}`, { method: 'DELETE' }),
  route: (routeId: string) =>
    request<import('./types').EdgeRoute>(`/edge/routes/${routeId}`),
  updateRoute: (routeId: string, data: import('./types').EdgeRouteUpsert) =>
    request<import('./types').EdgeRoute>(`/edge/routes/${routeId}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  deleteRoute: (routeId: string) =>
    request<void>(`/edge/routes/${routeId}`, { method: 'DELETE' }),
  routeEffective: (routeId: string) =>
    request<import('./types').EdgeEffectivePolicy>(`/edge/routes/${routeId}/effective`),
  validateRoute: (routeId: string) =>
    request<{ valid: boolean; warnings: Record<string, unknown>[] }>(`/edge/routes/${routeId}/validate`, {
      method: 'POST',
    }),
  pathRules: (routeId: string) =>
    request<import('./types').EdgePathRule[]>(`/edge/routes/${routeId}/path-rules`),
  createPathRule: (routeId: string, data: import('./types').EdgePathRuleCreate) =>
    request<import('./types').EdgePathRule>(`/edge/routes/${routeId}/path-rules`, {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  pathRule: (ruleId: string) =>
    request<import('./types').EdgePathRule>(`/edge/path-rules/${ruleId}`),
  updatePathRule: (ruleId: string, data: import('./types').EdgePathRuleCreate) =>
    request<import('./types').EdgePathRule>(`/edge/path-rules/${ruleId}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  deletePathRule: (ruleId: string) =>
    request<void>(`/edge/path-rules/${ruleId}`, { method: 'DELETE' }),
  upstreamPool: (poolId: string) =>
    request<import('./types').EdgeUpstreamPool>(`/edge/upstream-pools/${poolId}`),
  updateUpstreamPool: (poolId: string, data: import('./types').EdgeUpstreamPoolUpsert) =>
    request<import('./types').EdgeUpstreamPool>(`/edge/upstream-pools/${poolId}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  deleteUpstreamPool: (poolId: string) =>
    request<void>(`/edge/upstream-pools/${poolId}`, { method: 'DELETE' }),
  accessEvents: (
    params: {
      node_id?: string
      route_id?: string
      host?: string
      status?: number
      action?: string
      client_ip?: string
      country?: string
      method?: string
      path_prefix?: string
      since?: string
      until?: string
      limit?: number
    } = {},
  ) => request<import('./types').EdgeAccessEventList>(`/edge/access-events${qs(params)}`),
  accessEvent: (eventId: number) =>
    request<import('./types').EdgeAccessEvent>(`/edge/access-events/${eventId}`),
  fragment: (fragmentId: string) =>
    request<import('./types').EdgeFragment>(`/edge/fragments/${fragmentId}`),
  updateFragment: (fragmentId: string, data: import('./types').EdgeFragmentCreate) =>
    request<import('./types').EdgeFragment>(`/edge/fragments/${fragmentId}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    }),
  deleteFragment: (fragmentId: string) =>
    request<void>(`/edge/fragments/${fragmentId}`, { method: 'DELETE' }),
  validateFragment: (fragmentId: string) =>
    request<{ valid: boolean; errors: Record<string, unknown>[] }>(`/edge/fragments/${fragmentId}/validate`, {
      method: 'POST',
    }),
  routeCachePreview: (routeId: string) =>
    request<{ route_id: string; cache: Record<string, unknown>; available: boolean }>(
      `/edge/routes/${routeId}/cache/preview`,
      { method: 'POST' },
    ),
  routeCachePurge: (routeId: string) =>
    request<Record<string, unknown>>(`/edge/routes/${routeId}/cache/purge`, { method: 'POST' }),
}

// Audit log
export const audit = {
  list: (params: { limit?: number; agent_id?: string; event_type?: string } = {}) => {
    const q = new URLSearchParams()
    if (params.limit != null) q.set('limit', String(params.limit))
    if (params.agent_id) q.set('agent_id', params.agent_id)
    if (params.event_type) q.set('event_type', params.event_type)
    const qs = q.toString()
    return request<import('./types').AuditEntry[]>(`/audit${qs ? `?${qs}` : ''}`)
  },
}
