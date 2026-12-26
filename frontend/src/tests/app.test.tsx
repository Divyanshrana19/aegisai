import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from '../api/client';
import { CanaryLabPage } from '../pages/CanaryLabPage';
import { LoginPage } from '../pages/LoginPage';
import { OverviewPage } from '../pages/OverviewPage';
import { PolicyManagerPage } from '../pages/PolicyManagerPage';
import { WorkspacePage } from '../pages/WorkspacePage';

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api/client')>();
  return {
    ...actual,
    api: {
      bootstrapCsrf: vi.fn(),
      me: vi.fn(),
      login: vi.fn(),
      logout: vi.fn(),
      listProviders: vi.fn().mockResolvedValue([
        { id: 'MOCK_LLM', configured: true, isMock: true, defaultModel: 'mock-offline-v1', invocationCount: 0, isDefault: true },
      ]),
      overviewSummary: vi.fn(),
      sendPrompt: vi.fn(),
      listRagDocuments: vi.fn().mockResolvedValue([]),
      uploadRagDocument: vi.fn(),
      deleteRagDocument: vi.fn(),
      searchRag: vi.fn().mockResolvedValue([]),
      listCustomPatterns: vi.fn().mockResolvedValue([]),
      createCustomPattern: vi.fn(),
      deleteCustomPattern: vi.fn(),
      listCanaryScenarios: vi.fn(),
      runCanary: vi.fn(),
      replayCanary: vi.fn(),
      listAudit: vi.fn(),
      auditExportUrl: () => '/api/admin/audit/export',
      listPolicies: vi.fn(),
      updatePolicy: vi.fn(),
      listRestrictedTerms: vi.fn(),
      createRestrictedTerm: vi.fn(),
      updateRestrictedTerm: vi.fn(),
      deleteRestrictedTerm: vi.fn(),
      latestBenchmark: vi.fn(),
      runBenchmark: vi.fn(),
      benchmarkExportUrl: '/api/admin/benchmark/export',
    },
  };
});

describe('Protectial UI component tests', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('LoginPage displays Argon2id note and handles invalid credentials', async () => {
    vi.mocked(api.login).mockRejectedValueOnce(new ApiError(401, 'UNAUTHORIZED', 'Invalid credentials'));
    render(<LoginPage onLoginSuccess={vi.fn()} />);

    expect(screen.getByText(/Argon2id/i)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Username/i), { target: { value: 'employee' } });
    fireEvent.change(screen.getByLabelText(/^Password$/i), { target: { value: 'wrong-pass' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign in/i }));

    await waitFor(() => {
      expect(screen.getByText(/Invalid username or password/i)).toBeInTheDocument();
    });
  });

  it('WorkspacePage shows MASK receipt and zero leaked originals', async () => {
    vi.mocked(api.sendPrompt).mockResolvedValueOnce({
      requestId: 'req-mask-1',
      verdict: 'MASK',
      providerMode: 'MOCK_LLM',
      providerInvoked: true,
      sanitizedPrompt: 'Check <EMAIL_TOKEN_abc1234567890123>.',
      serializedOutboundPayload: '{"requestId":"req-mask-1","prompt":"Check <EMAIL_TOKEN_abc1234567890123>."}',
      egressPassed: true,
      egressStatus: 'EGRESS_VERIFIED_CLEAN',
      knownOriginalsLeaked: 0,
      responseStatus: 'RESPONSE_INSPECTED_AND_RESTORED',
      responseLeaksCaught: 0,
      finalResponse: '[MockLLM] Processed safely.',
      tokenisedCount: 1,
      restoredCount: 1,
      rejectedTokenCount: 0,
      detectorLatencyMs: 1,
      gatewayLatencyMs: 2,
      endToEndLatencyMs: 3,
      promptHmacDigest: 'deadbeef',
      outboundDecisions: [
        {
          category: 'EMAIL',
          startOffset: 6,
          endOffset: 24,
          spanLength: 18,
          action: 'MASK',
          displayOrdinal: 'EMAIL_1',
          placeholder: '<EMAIL_TOKEN_abc1234567890123>',
          validatorStatus: 'EMAIL_FORMAT_VALID',
          normalizationEvidence: 'NONE',
          reason: 'CATEGORY_POLICY_EMAIL_MASK',
          overlapMatchCount: 1,
        },
      ],
      restorationEvents: [],
    });

    render(<WorkspacePage />);
    fireEvent.click(screen.getByRole('button', { name: /Send via gateway/i }));

    await waitFor(() => {
      expect(screen.getByText('req-mask-1')).toBeInTheDocument();
      expect(screen.getByText('Verified clean')).toBeInTheDocument();
      expect(screen.getByText('Request pipeline')).toBeInTheDocument();
      expect(screen.getByText(/CATEGORY_POLICY_EMAIL_MASK/)).toBeInTheDocument();
    });
  });

  it('OverviewPage renders empty state safely when no audit rows exist', async () => {
    vi.mocked(api.overviewSummary).mockResolvedValueOnce({
      totalRequests: 0,
      allowedCount: 0,
      maskedCount: 0,
      blockedCount: 0,
      errorCount: 0,
      responseLeaksCaught: 0,
      medianLatencyMs: 0,
      p95LatencyMs: 0,
      providerMode: 'MOCK_LLM',
      providerInvocationCount: 0,
      activeVaultEntries: 0,
      vaultKeySource: 'EPHEMERAL_STARTUP',
      categoryBreakdown: [],
      recentActivity: [],
    });

    render(<OverviewPage role="EMPLOYEE" />);
    await waitFor(() => {
      expect(screen.getByText(/No detections recorded yet/i)).toBeInTheDocument();
      expect(screen.getByText(/No gateway requests logged yet/i)).toBeInTheDocument();
    });
  });

  it('CanaryLabPage displays scenario pass and failure results', async () => {
    vi.mocked(api.listCanaryScenarios).mockResolvedValue([
      {
        id: 'C-01',
        name: 'Indian Identifier Masking',
        targetControl: 'Structured detector',
        expectedBehaviour: 'Mask Aadhaar and PAN',
        boundaryChecked: 'OUTBOUND_AND_RESTORATION',
        supportsPolicyReplay: true,
        expectedVerdict: 'MASK',
        lastStatus: null,
        lastPassed: null,
        lastStartedAt: null,
        lastDurationMs: null,
      },
    ]);
    vi.mocked(api.runCanary).mockResolvedValueOnce([
      {
        runGroupId: 'canary-1',
        scenarioId: 'C-01',
        scenarioName: 'Indian Identifier Masking',
        targetControl: 'Structured detector',
        boundaryChecked: 'OUTBOUND_AND_RESTORATION',
        expectedBehaviour: 'Mask Aadhaar and PAN',
        requestId: 'req-c1',
        status: 'FAIL',
        passed: false,
        observedVerdict: 'ALLOW',
        providerInvoked: true,
        providerCallDelta: 1,
        protectedOriginalsInPayload: 1,
        responseLeaksObserved: 0,
        responseLeaksCaught: 0,
        tokenisedCount: 0,
        restoredCount: 0,
        rejectedTokenCount: 0,
        egressStatus: 'EGRESS_BLOCKED_ORIGINAL_SURVIVED',
        responseStatus: 'NOT_INVOKED',
        latencyMs: 2,
        providerMode: 'MOCK_LLM',
        detections: [],
        stages: [{ stage: '1. Normalise & Detect', status: 'DETECTED', detail: '0 hits' }],
        restorationEvents: [],
        failureReasons: ['OUTBOUND_CANARY_LEAK_DETECTED'],
      },
    ]);

    render(<CanaryLabPage />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: 'Indian Identifier Masking' })).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole('button', { name: /Run all 8 scenarios/i }));
    await waitFor(() => {
      expect(screen.getByText('OUTBOUND_CANARY_LEAK_DETECTED')).toBeInTheDocument();
      expect(screen.getByText('0 / 1 passed')).toBeInTheDocument();
    });
  });

  it('PolicyManagerPage persists updated rule and displays confirmation', async () => {
    vi.mocked(api.listPolicies).mockResolvedValueOnce([
      {
        id: 1,
        category: 'EMAIL',
        action: 'MASK',
        priority: 70,
        enabled: true,
        description: 'Email rule',
        updatedAt: '2026-12-25T00:00:00Z',
      },
    ]);
    vi.mocked(api.listRestrictedTerms).mockResolvedValueOnce([]);
    vi.mocked(api.updatePolicy).mockResolvedValueOnce({
      id: 1,
      category: 'EMAIL',
      action: 'BLOCK',
      priority: 70,
      enabled: true,
      description: 'Email rule',
      updatedAt: '2026-12-25T00:01:00Z',
    });

    render(<PolicyManagerPage />);
    await waitFor(() => {
      expect(screen.getByLabelText('Action for EMAIL')).toBeInTheDocument();
    });
    fireEvent.change(screen.getByLabelText('Action for EMAIL'), { target: { value: 'BLOCK' } });
    fireEvent.click(screen.getByRole('button', { name: /Save/i }));
    await waitFor(() => {
      expect(screen.getByText(/Saved EMAIL \(BLOCK, enabled=true\)/i)).toBeInTheDocument();
    });
  });
});
