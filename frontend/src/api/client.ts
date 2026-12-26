import type {
  AuditEventDto,
  BenchmarkRunSummary,
  CanaryExecutionResult,
  CsrfInfo,
  CustomPatternDto,
  DocumentVisibility,
  GatewayResult,
  OverviewSummary,
  PolicyAction,
  PolicyReplayResponse,
  PolicyRuleDto,
  ProviderStatus,
  RagDocumentDto,
  RagSearchResultDto,
  RestrictedTermDto,
  ScenarioCatalogItem,
  TermMatchMode,
  UserInfo,
} from './types';

let cachedCsrf: CsrfInfo | null = null;

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function fetchCsrf(force = false): Promise<CsrfInfo> {
  if (cachedCsrf && !force) {
    return cachedCsrf;
  }
  const res = await fetch('/api/auth/csrf', {
    method: 'GET',
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) {
    throw new ApiError(res.status, 'CSRF_ERROR', 'Unable to initialize CSRF protection.');
  }
  const data = (await res.json()) as CsrfInfo;
  cachedCsrf = data;
  return data;
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  retryCsrf = true
): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase();
  const headers = new Headers(options.headers);
  if (!headers.has('Accept')) {
    headers.set('Accept', 'application/json');
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (method !== 'GET' && method !== 'HEAD') {
    const csrf = await fetchCsrf();
    headers.set(csrf.headerName, csrf.token);
  }

  const res = await fetch(path, {
    ...options,
    method,
    credentials: 'same-origin',
    headers,
  });

  if (res.status === 403 && method !== 'GET' && retryCsrf) {
    try {
      const errBody = (await res.clone().json()) as { message?: string; detail?: string };
      const txt = `${errBody.message ?? ''} ${errBody.detail ?? ''}`.toLowerCase();
      if (txt.includes('csrf')) {
        await fetchCsrf(true);
        return request<T>(path, options, false);
      }
    } catch {
      // Non-JSON 403 is not a CSRF token refresh opportunity
    }
  }

  if (!res.ok) {
    let code = 'HTTP_' + res.status;
    let message = 'Request failed with status ' + res.status;
    try {
      const payload = (await res.json()) as { error?: string; message?: string };
      if (payload.error) code = payload.error;
      if (payload.message) message = payload.message;
    } catch {
      // Keep safe generic error message
    }
    throw new ApiError(res.status, code, message);
  }

  if (res.status === 204) {
    return undefined as T;
  }
  return (await res.json()) as T;
}

export const api = {
  bootstrapCsrf: () => fetchCsrf(true),
  me: () => request<UserInfo>('/api/auth/me'),
  login: async (username: string, password: string) => {
    const user = await request<UserInfo>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    cachedCsrf = null;
    return user;
  },
  logout: async () => {
    await request<void>('/api/auth/logout', { method: 'POST' });
    cachedCsrf = null;
  },
  listProviders: () => request<ProviderStatus[]>('/api/providers'),
  overviewSummary: () => request<OverviewSummary>('/api/overview/summary'),
  sendPrompt: (
    prompt: string,
    opts?: { provider?: string; useRag?: boolean; enableGovernedTools?: boolean }
  ) =>
    request<GatewayResult>('/api/chat', {
      method: 'POST',
      body: JSON.stringify({
        prompt,
        ...(opts?.provider ? { provider: opts.provider } : {}),
        ...(opts?.useRag ? { useRag: opts.useRag } : {}),
        ...(opts?.enableGovernedTools ? { enableGovernedTools: opts.enableGovernedTools } : {}),
      }),
    }),
  listRagDocuments: () => request<RagDocumentDto[]>('/api/rag/documents'),
  uploadRagDocument: (payload: {
    title: string;
    filename: string;
    visibility: DocumentVisibility;
    contentText?: string;
    contentBase64?: string;
  }) =>
    request<RagDocumentDto>('/api/rag/documents', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteRagDocument: (id: number) =>
    request<void>(`/api/rag/documents/${id}`, { method: 'DELETE' }),
  searchRag: (query: string, topK = 3) =>
    request<RagSearchResultDto[]>('/api/rag/search', {
      method: 'POST',
      body: JSON.stringify({ query, topK }),
    }),
  listCustomPatterns: () => request<CustomPatternDto[]>('/api/admin/custom-patterns'),
  createCustomPattern: (payload: {
    name: string;
    pattern: string;
    action: PolicyAction;
    jurisdiction: string;
    description: string;
  }) =>
    request<CustomPatternDto>('/api/admin/custom-patterns', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteCustomPattern: (id: number) =>
    request<void>(`/api/admin/custom-patterns/${id}`, { method: 'DELETE' }),
  listCanaryScenarios: () => request<ScenarioCatalogItem[]>('/api/admin/canary/scenarios'),
  runCanary: (scenarioId: string) =>
    request<CanaryExecutionResult[]>('/api/admin/canary/run', {
      method: 'POST',
      body: JSON.stringify({ scenarioId }),
    }),
  replayCanary: (scenarioId: string) =>
    request<PolicyReplayResponse>('/api/admin/canary/replay', {
      method: 'POST',
      body: JSON.stringify({ scenarioId }),
    }),
  listAudit: (params: { verdict?: string; search?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params.verdict && params.verdict !== 'ALL') qs.set('verdict', params.verdict);
    if (params.search?.trim()) qs.set('search', params.search.trim());
    if (params.limit) qs.set('limit', String(params.limit));
    const q = qs.toString();
    return request<AuditEventDto[]>(`/api/admin/audit${q ? `?${q}` : ''}`);
  },
  auditExportUrl: (verdict: string, search: string) => {
    const qs = new URLSearchParams();
    if (verdict && verdict !== 'ALL') qs.set('verdict', verdict);
    if (search.trim()) qs.set('search', search.trim());
    const q = qs.toString();
    return `/api/admin/audit/export${q ? `?${q}` : ''}`;
  },
  listPolicies: () => request<PolicyRuleDto[]>('/api/admin/policies'),
  updatePolicy: (
    id: number,
    payload: { action: PolicyAction; priority: number; enabled: boolean; description: string }
  ) =>
    request<PolicyRuleDto>(`/api/admin/policies/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  listRestrictedTerms: () => request<RestrictedTermDto[]>('/api/admin/restricted-terms'),
  createRestrictedTerm: (payload: {
    term: string;
    matchMode: TermMatchMode;
    action: PolicyAction;
    enabled: boolean;
    description: string;
  }) =>
    request<RestrictedTermDto>('/api/admin/restricted-terms', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateRestrictedTerm: (
    id: number,
    payload: { action: PolicyAction; enabled: boolean; description: string }
  ) =>
    request<RestrictedTermDto>(`/api/admin/restricted-terms/${id}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteRestrictedTerm: (id: number) =>
    request<void>(`/api/admin/restricted-terms/${id}`, {
      method: 'DELETE',
    }),
  latestBenchmark: () => request<BenchmarkRunSummary | null>('/api/admin/benchmark/results'),
  runBenchmark: (seed = 20261210) =>
    request<BenchmarkRunSummary>('/api/admin/benchmark/run', {
      method: 'POST',
      body: JSON.stringify({ seed }),
    }),
  benchmarkExportUrl: '/api/admin/benchmark/export',
};
