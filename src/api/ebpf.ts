import { clone, toJsonString } from "@bufbuild/protobuf";

import type {
  EBPFCounters,
  EBPFBackendSelection,
  EBPFInboundDiagnostics,
  EBPFKernelRuntimeDiagnostics,
} from "../gen/daemon/ebpf_diagnostics_pb";
import {
  EBPFDiagnosticsResponseSchema,
  type EBPFDiagnosticsResponse,
} from "../gen/daemon/ebpf_diagnostics_pb";
import type { DelayTone } from "./format";

export const SUPPORTED_EBPF_SCHEMA_VERSION = 40;

/** A successful feature probe alone never identifies a running backend. */
export function ebpfSelectedBackend(selection: EBPFBackendSelection | undefined): string | null {
  return selection?.verified && selection.selected !== "" ? selection.selected : null;
}

export function comparableEBPFSample(current: EBPFInboundDiagnostics, previous?: EBPFInboundDiagnostics): EBPFInboundDiagnostics | undefined {
  return current.instanceID !== "" && current.instanceID === previous?.instanceID ? previous : undefined;
}

export function ebpfCounterSourceAvailable(inbound: EBPFInboundDiagnostics | undefined, source: string): boolean {
  return inbound !== undefined && !(inbound.counterSamples ?? []).some((sample) => sample.source === source && !sample.available);
}

function counterSource(key: keyof EBPFCounters): string {
  return key.startsWith("tc") ? "tc"
    : key.startsWith("process") ? "process"
    : key.startsWith("fakeIPICMP") ? "fakeip_icmp"
    : ["rewriteFailures", "tokenReservationFailures", "sharedIngressFragmentPasses", "sharedEgressFragmentPasses"].includes(key) ? "shared_rewrite" : "";
}

export function comparableEBPFSource(current: EBPFInboundDiagnostics, previous: EBPFInboundDiagnostics | undefined, source: string): EBPFInboundDiagnostics | undefined {
  previous = comparableEBPFSample(current, previous);
  if (!ebpfCounterSourceAvailable(current, source) || !ebpfCounterSourceAvailable(previous, source)) return undefined;
  const currentSource = current.counterSamples.find((sample) => sample.source === source);
  const previousSource = previous?.counterSamples.find((sample) => sample.source === source);
  return currentSource?.instanceID === previousSource?.instanceID ? previous : undefined;
}

export function ebpfCounterAvailable(inbound: EBPFInboundDiagnostics | undefined, key: keyof EBPFCounters): boolean {
  return ebpfCounterSourceAvailable(inbound, counterSource(key));
}

export function ebpfPreviousCounter(current: EBPFInboundDiagnostics, previous: EBPFInboundDiagnostics | undefined, key: keyof EBPFCounters): bigint | undefined {
  return comparableEBPFSource(current, previous, counterSource(key))?.counters?.[key] as bigint | undefined;
}

export function ebpfCounterObservedAt(current: EBPFInboundDiagnostics, key: keyof EBPFCounters): bigint {
  return current.counterSamples.find((sample) => sample.source === counterSource(key))?.observedAt ?? current.observedAt;
}

export function ebpfDiagnosticsSchemaVersion(diagnostics: EBPFDiagnosticsResponse): number {
  return diagnostics.schemaVersion;
}

export function ebpfDiagnosticsJson(diagnostics: EBPFDiagnosticsResponse): string {
  const exported = clone(EBPFDiagnosticsResponseSchema, diagnostics);
  if (exported.inbounds.length === 1 && exported.kernelRuntime !== undefined) {
    exported.inbounds[0].kernelRuntime = undefined;
  }
  return toJsonString(EBPFDiagnosticsResponseSchema, exported, {
    alwaysEmitImplicit: true,
    prettySpaces: 2,
  });
}

const STATE_RANK: Record<string, number> = {
  normal: 0,
  waiting_for_interface: 1,
  recovering: 2,
  needs_attention: 3,
};

export function ebpfStateTone(state: string): DelayTone {
  switch (state) {
    case "normal":
      return "good";
    case "recovering":
      return "medium";
    case "needs_attention":
      return "bad";
    default:
      return "neutral";
  }
}

export function worstEBPFState(inbounds: readonly EBPFInboundDiagnostics[]): string | null {
  let worst: string | null = null;
  let worstRank = -1;
  for (const inbound of inbounds) {
    const rank = STATE_RANK[inbound.state] ?? 1;
    if (rank > worstRank) {
      worst = inbound.state;
      worstRank = rank;
    }
  }
  return worst;
}

export function positiveCounterDelta(current: bigint, previous: bigint | undefined): bigint {
  if (previous === undefined || current < previous) {
    return 0n;
  }
  return current - previous;
}

const TC_DEGRADATION_COUNTERS: (keyof EBPFCounters)[] = [
  "tcSocketLookupFailures",
  "tcSKAssignFailures",
  "tcAssignmentUpdateFailures",
  "tcReturnUpdateFailures",
  "tcReturnConflicts",
  "tcReturnLookupFailures",
  "rewriteFailures",
  "sharedReconcileFailures",
  "recoveryFailures",
  "processOwnerUpdateFailures",
  "processMetadataUpdateFailures",
];

export interface EBPFTCDegradation {
  failures: bigint;
  recentFailures: bigint;
  active: boolean;
  available: boolean;
}

/** Summarize TC/kernel degradation without treating lifetime counters as a new event. */
export function ebpfTCDegradation(
  inbound: EBPFInboundDiagnostics,
  previous?: EBPFInboundDiagnostics,
): EBPFTCDegradation {
  const counters = inbound.counters;
  previous = comparableEBPFSample(inbound, previous);
  let failures = 0n;
  let recentFailures = 0n;
  for (const key of TC_DEGRADATION_COUNTERS) {
    if (!ebpfCounterAvailable(inbound, key)) continue;
    const current = (counters?.[key] as bigint | undefined) ?? 0n;
    failures += current;
    recentFailures += positiveCounterDelta(current, ebpfPreviousCounter(inbound, previous, key));
  }
  return {
    failures,
    recentFailures,
    available: !(inbound.counterSamples ?? []).some((sample) => !sample.available),
    active:
      recentFailures > 0n ||
      inbound.tc?.requiresRebuild ||
      inbound.state === "recovering" ||
      inbound.state === "needs_attention",
  };
}

export function occupancyPercent(entries: number, maxEntries: number): number | null {
  if (maxEntries <= 0 || entries < 0) {
    return null;
  }
  return Math.min(100, (entries / maxEntries) * 100);
}

export interface EBPFMapHealth {
  total: number;
  supported: number;
  configured: number;
  notApplicable: number;
  unavailable: number;
  high: number;
}

export function ebpfMapHealth(runtime: EBPFKernelRuntimeDiagnostics | undefined): EBPFMapHealth {
  const maps = runtime?.mapOccupancy?.maps ?? [];
  let supported = 0;
  let configured = 0;
  let notApplicable = 0;
  let unavailable = 0;
  let high = 0;
  for (const map of maps) {
    if (map.error !== "" || map.occupancyMode === "partial_scan" || map.pressure === "recovery_failed" || map.pressure === "unavailable" || map.pressure === "unknown") {
      unavailable++;
      continue;
    }
    if (map.pressure === "not_applicable" || map.metadata?.observation === "non_observable") {
      notApplicable++;
      continue;
    }
    if (!map.supported || map.maxEntries === 0) {
      // Unsupported maps with any status other than not_applicable represent
      // an actual inability to collect occupancy and remain actionable.
      unavailable++;
      continue;
    }
    if (map.category === "configured_policy") {
      configured++;
      continue;
    }
    if (map.category === "unknown" || map.pressure === "") {
      unavailable++;
      continue;
    }
    supported++;
    // Only the owner interprets pressure; occupancy alone cannot distinguish
    // a managed cache from admission-critical flow state.
    if (map.pressure === "warning" || map.pressure === "degraded") {
      high++;
    }
  }
  return { total: maps.length, supported, configured, notApplicable, unavailable, high };
}

export type EBPFMapPressure = "high" | "clear" | "not_collected" | "unavailable";

/** Missing or failed measurements never prove that a previous pressure cleared. */
export function ebpfMapPressure(runtime: EBPFKernelRuntimeDiagnostics | undefined): EBPFMapPressure {
  const occupancy = runtime?.mapOccupancy;
  if (occupancy === undefined) return "not_collected";
  const health = ebpfMapHealth(runtime);
  if (health.high > 0) return "high";
  if (occupancy.error !== "" || health.total === 0 || health.unavailable > 0 ||
      !["pass", "warning", "degraded"].includes(occupancy.status)) return "unavailable";
  return "clear";
}

export type EBPFHealthKind =
  | "healthy"
  | "unverified"
  | "waiting"
  | "degraded"
  | "recovering"
  | "policy_pending"
  | "attachment_lost"
  | "map_pressure"
  | "udp_recovery_failed";

export function ebpfInboundHealth(inbound: EBPFInboundDiagnostics): EBPFHealthKind {
  if (inbound.recovery?.unrecoverable || inbound.udp?.state === "recovery_degraded") {
    return inbound.udp?.state === "recovery_degraded" ? "udp_recovery_failed" : "attachment_lost";
  }
  if (inbound.tc?.requiresRebuild || inbound.tc?.healthStatus === "lost") return "attachment_lost";
  if (inbound.recovery?.pending || inbound.state === "recovering") return "recovering";
  if (inbound.local?.bypassRuleSet?.pending || inbound.shared?.bypassRuleSet?.pending ||
      (inbound.policy?.epoch !== undefined && !inbound.policy?.epoch.converged)) return "policy_pending";
  const pressure = ebpfMapPressure(inbound.kernelRuntime);
  if (pressure === "high" || inbound.tc?.assignment?.pressure || inbound.udp?.state === "map_pressure") return "map_pressure";
  // release_notification is the full socket-release path; only the timeout
  // path is a fallback. A missing interface is expected for optional
  // downstream/hotspot attachments and is shown as waiting below.
  if (inbound.udp?.state === "timeout_fallback") return "degraded";
  if (inbound.state === "waiting_for_interface") return "waiting";
  if (inbound.state !== "normal") return "degraded";
  if (inbound.recovery?.currentIssue) return "degraded";
  if (!ebpfRuntimeGroupsAvailable(inbound)) return "unverified";
  if ((inbound.counterSamples ?? []).some((sample) => !sample.available)) return "unverified";
  return pressure === "clear" ? "healthy" : "unverified";
}

function ebpfRuntimeGroupsAvailable(inbound: EBPFInboundDiagnostics): boolean {
  return !!(inbound.local && inbound.shared && inbound.selfBypass && inbound.tc &&
    inbound.udp && inbound.recovery && inbound.policy);
}

/** Changing collection depth is not evidence of a runtime transition. Keep
 * the last confirmed map result until another comparable observation exists. */
export function ebpfTimelineHealth(inbound: EBPFInboundDiagnostics, previous?: EBPFHealthKind): EBPFHealthKind {
  const current = ebpfInboundHealth(inbound);
  if (current === "unverified" && (previous === "map_pressure" ||
      (previous === "healthy" && ebpfRuntimeGroupsAvailable(inbound) &&
        !(inbound.counterSamples ?? []).some((sample) => !sample.available)))) return previous;
  return current;
}

export function ebpfHealthChanged(previous: EBPFHealthKind | undefined, current: EBPFHealthKind): boolean {
  if ((previous === "healthy" && current === "unverified") ||
      (previous === "unverified" && current === "healthy")) return false;
  return previous !== current;
}

export function counterRate(delta: bigint, observedAt: bigint, previousAt: bigint | undefined): number | null {
  if (previousAt === undefined || observedAt <= previousAt || delta > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(delta) * 1000 / Number(observedAt - previousAt);
}

export function unixMillis(value: bigint | undefined): number | null {
  if (value === undefined || value <= 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
    return null;
  }
  return Number(value);
}
