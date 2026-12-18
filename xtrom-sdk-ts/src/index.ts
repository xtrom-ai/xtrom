// Xtrom SDK (TypeScript) — public API.
export { Session, BlockedError, StepUpRequired } from "./session.ts";
export { steerFor, STEER, type Steer } from "./steer.ts";
export type { Detector, GuardOpts, Reporter, SessionOpts } from "./session.ts";
export {
  decide, defaultPolicy, looksLikeSecret, matchesSecretPattern, sensitivity, sinkClass, originTag, isDestinationArg,
  isKnownSecret, hostOf, trusted, untrusted, secret, Ingress, decisionSignals,
  ReasonCode, Sensitivity, DEFAULT_SENSITIVITY, DEFAULT_DESTINATION_ARGS, EGRESS_ACTIONS,
  DESTRUCTIVE_ACTIONS, SINK_ACTIONS, FINANCIAL_ACTIONS, CREDENTIAL_ACTIONS, SIGNALS_SCHEMA_VERSION,
  planMatches, planSlotOk, planChoiceOk, extractChoices, extractLinks, isContentArg, isCredentialArg, lineageOf,
  LINEAGES, DEFAULT_CONTENT_ARGS, PLAN_TEXT_MAX, PLAN_CHOICES_MAX, type PlanChoices, type PlanStep,
  type Decision, type DecideOpts, type Policy, type Value, type Label, type Trust, type Verdict, type SinkClass,
} from "./enforce.ts";
export { DecisionReporter, attribution, decisionEvent, INGEST_PATH } from "./reporter.ts";
export { credentials, CredentialsError } from "./credentials.ts";
export type { AwsCredentials } from "./credentials.ts";
export { inspectResult, RESULT_FLAGS, RESULT_SCAN_BUDGET } from "./inspect.ts";
export { MemoryProvenance, FileMemoryProvenance, memoryChunks, memoryFingerprints, memoryReadTrust, DEFAULT_MEMORY_WRITE_ACTIONS, DEFAULT_MEMORY_READ_ACTIONS } from "./memory.ts";
export { matchAllowance, dataCondition, COVERABLE, APPROVAL_LAYER, APPROVAL_REASON_CODE } from "./allowances.ts";
export type { Allowance, Hold, Scope, DataCondition } from "./allowances.ts";
export type { ResultFlag, ResultInspection } from "./inspect.ts";
export type { Attribution, EventOpts, ReporterOpts, WireEvent } from "./reporter.ts";
import { API_VERSION, SDK_VERSION } from "./version.ts";
export { API_VERSION, SDK_VERSION };

// Version headers for HTTP integrations — same handshake as the control plane's X-Xtrom-API-Version.
export function xtromHeaders(): Record<string, string> {
  return {
    "X-Xtrom-API-Version": API_VERSION,
    "X-Xtrom-SDK-Version": SDK_VERSION,
    "X-Xtrom-SDK-Lang": "typescript",
  };
}
