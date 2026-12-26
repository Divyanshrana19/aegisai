export type Role = 'EMPLOYEE' | 'SECURITY_ADMIN';
export type PolicyAction = 'ALLOW' | 'MASK' | 'BLOCK';
export type TermMatchMode = 'EXACT' | 'PHRASE' | 'KEYWORD';
export type DocumentVisibility = 'PRIVATE' | 'ORG' | 'ADMIN_ONLY';

export interface UserInfo {
  id: number;
  username: string;
  displayName: string;
  role: Role;
}

export interface CsrfInfo {
  headerName: string;
  parameterName: string;
  token: string;
}

export interface ProviderStatus {
  id: string;
  configured: boolean;
  isMock: boolean;
  defaultModel: string;
  invocationCount: number;
  isDefault: boolean;
}

export interface StageTimings {
  detectionMs: number;
  policyMs: number;
  tokenizationMs: number;
  egressMs: number;
  providerMs: number;
  responseGuardMs: number;
  totalMs: number;
}

export interface RagSourceRef {
  documentId: number;
  chunkIndex: number;
  title: string;
  sourceName: string;
  score: number;
  injectionSuspected: boolean;
  redactedEntityCount: number;
}

export interface ToolDecisionRef {
  toolName: string;
  allowed: boolean;
  status: string;
  reason: string;
  output: Record<string, unknown> | null;
}

export interface DecisionSummary {
  category: string;
  startOffset: number;
  endOffset: number;
  spanLength: number;
  action: PolicyAction;
  displayOrdinal: string | null;
  placeholder: string | null;
  validatorStatus: string;
  normalizationEvidence: string;
  reason: string;
  overlapMatchCount: number;
}

export interface RestorationEvent {
  placeholder: string;
  status: string;
  restored: boolean;
  category: string | null;
}

export interface GatewayResult {
  requestId: string;
  verdict: 'ALLOW' | 'MASK' | 'BLOCK' | 'ERROR';
  providerMode: string;
  providerInvoked: boolean;
  isMock?: boolean;
  model?: string;
  errorCode?: string | null;
  promptTokens?: number;
  completionTokens?: number;
  sanitizedPrompt: string;
  serializedOutboundPayload: string;
  egressPassed: boolean;
  egressStatus: string;
  knownOriginalsLeaked: number;
  responseStatus: string;
  responseLeaksCaught: number;
  finalResponse: string;
  tokenisedCount: number;
  restoredCount: number;
  rejectedTokenCount: number;
  detectorLatencyMs: number;
  gatewayLatencyMs: number;
  endToEndLatencyMs: number;
  promptHmacDigest: string;
  outboundDecisions: DecisionSummary[];
  restorationEvents: RestorationEvent[];
  ragSources?: RagSourceRef[];
  toolDecisions?: ToolDecisionRef[];
  stageTimings?: StageTimings;
}

export interface CategoryBreakdown {
  category: string;
  count: number;
}

export interface RecentActivityItem {
  requestId: string;
  timestamp: string;
  verdict: string;
  detectionCount: number;
  responseLeaksCaught: number;
  egressStatus: string;
  latencyMs: number;
  providerMode: string;
}

export interface OverviewSummary {
  totalRequests: number;
  allowedCount: number;
  maskedCount: number;
  blockedCount: number;
  errorCount: number;
  responseLeaksCaught: number;
  medianLatencyMs: number;
  p95LatencyMs: number;
  providerMode: string;
  providerInvocationCount: number;
  activeVaultEntries: number;
  vaultKeySource: string;
  categoryBreakdown: CategoryBreakdown[];
  recentActivity: RecentActivityItem[];
}

export interface RagDocumentDto {
  id: number;
  ownerUserId: number;
  title: string;
  sourceName: string;
  docType: 'TXT' | 'MD' | 'PDF';
  visibility: DocumentVisibility;
  contentSha256: string;
  embeddingProvider: string;
  chunkCount: number;
  sanitizedChunkCount: number;
  blockedChunkCount: number;
  injectionFlaggedCount: number;
  byteSize: number;
  createdAt: string;
}

export interface RagSearchResultDto {
  documentId: number;
  chunkId: number;
  title: string;
  sourceName: string;
  chunkIndex: number;
  visibility: DocumentVisibility;
  score: number;
  sanitizedText: string;
  injectionSuspected: boolean;
  redactedEntityCount: number;
}

export interface CustomPatternDto {
  id: number;
  name: string;
  pattern: string;
  action: PolicyAction;
  jurisdiction: string;
  enabled: boolean;
  description: string;
  createdAt: string;
  updatedAt: string;
}

export interface ScenarioCatalogItem {
  id: string;
  name: string;
  targetControl: string;
  expectedBehaviour: string;
  boundaryChecked: string;
  supportsPolicyReplay: boolean;
  expectedVerdict: string;
  lastStatus: string | null;
  lastPassed: boolean | null;
  lastStartedAt: string | null;
  lastDurationMs: number | null;
}

export interface StageResult {
  stage: string;
  status: string;
  detail: string;
}

export interface CanaryExecutionResult {
  runGroupId: string;
  scenarioId: string;
  scenarioName: string;
  targetControl: string;
  boundaryChecked: string;
  expectedBehaviour: string;
  requestId: string;
  status: 'PASS' | 'FAIL' | 'ERROR';
  passed: boolean;
  observedVerdict: string;
  providerInvoked: boolean;
  providerCallDelta: number;
  protectedOriginalsInPayload: number;
  responseLeaksObserved: number;
  responseLeaksCaught: number;
  tokenisedCount: number;
  restoredCount: number;
  rejectedTokenCount: number;
  egressStatus: string;
  responseStatus: string;
  latencyMs: number;
  providerMode: string;
  detections: DecisionSummary[];
  stages: StageResult[];
  restorationEvents: RestorationEvent[];
  failureReasons: string[];
}

export interface PolicyReplayOutcome {
  mode: PolicyAction;
  label: string;
  requestId: string;
  observedVerdict: string;
  providerInvoked: boolean;
  providerCallDelta: number;
  protectedOriginalsInPayload: number;
  egressStatus: string;
  responseStatus: string;
  outboundPayloadPreview: string;
  detectionCount: number;
  tokenisedCount: number;
  restoredCount: number;
  latencyMs: number;
  decisions: DecisionSummary[];
}

export interface PolicyReplayResponse {
  scenarioId: string;
  scenarioName: string;
  providerMode: string;
  disclaimer: string;
  outcomes: PolicyReplayOutcome[];
}

export interface AuditEventDto {
  id: number;
  requestId: string;
  userId: number;
  username: string;
  userRole: string;
  createdAt: string;
  providerMode: string;
  providerInvoked: boolean;
  detectionCategoriesJson: string;
  detectionCount: number;
  policyDecisionsJson: string;
  finalVerdict: string;
  egressStatus: string;
  responseStatus: string;
  responseLeaksCaught: number;
  tokenisedCount: number;
  restoredCount: number;
  latencyMs: number;
  promptHmacDigest: string | null;
  errorCode: string | null;
}

export interface PolicyRuleDto {
  id: number;
  category: string;
  action: PolicyAction;
  priority: number;
  enabled: boolean;
  description: string;
  updatedAt: string;
}

export interface RestrictedTermDto {
  id: number;
  term: string;
  matchMode: TermMatchMode;
  action: PolicyAction;
  enabled: boolean;
  description: string;
  createdAt: string;
  updatedAt: string;
}

export interface BenchmarkConfigMetrics {
  configuration: string;
  precision: number;
  recall: number;
  f1: number;
  cleanFalsePositiveRate: number;
  cleanFalsePositiveCases: number;
  cleanCasesTotal: number;
  cleanFalsePositiveEntities: number;
  policyDecisionAccuracy: number;
  outboundMaskCases: number;
  outboundMaskLeakValues: number;
  outboundMaskTotalValues: number;
  outboundCanaryLeakageRate: number;
  blockCasesTotal: number;
  blockCasesZeroProviderCalls: number;
  responseCasesTotal: number;
  responseCanariesSeeded: number;
  responseCanariesIntercepted: number;
  responseInterceptionRate: number;
  detectorMedianMs: number;
  detectorP95Ms: number;
  detectorP99Ms?: number;
  gatewayMedianMs: number;
  gatewayP95Ms: number;
  gatewayP99Ms?: number;
  providerMedianMs?: number;
  endToEndMedianMs: number;
  endToEndP95Ms: number;
  endToEndP99Ms?: number;
  failureRate?: number;
}

export interface BenchmarkRunSummary {
  runId: number | null;
  seed: number;
  datasetVersion: string;
  totalCases: number;
  warmupIterations: number;
  timedIterations: number;
  createdAt: string;
  latencyNote: string;
  limitationsNote: string;
  configurations: BenchmarkConfigMetrics[];
}
