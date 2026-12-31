import { create, type MessageInitShape } from "@bufbuild/protobuf";
import { describe, expect, it } from "vitest";

import {
  EBPFDiagnosticsResponseSchema,
  EBPFBackendSelectionSchema,
  EBPFInboundDiagnosticsSchema,
  type EBPFInboundDiagnostics,
} from "../gen/daemon/ebpf_diagnostics_pb";
import {
  ebpfDiagnosticsJson,
  ebpfSelectedBackend,
  comparableEBPFSample,
  comparableEBPFSource,
  ebpfCounterAvailable,
  ebpfMapHealth,
  ebpfMapPressure,
  ebpfInboundHealth,
  ebpfTimelineHealth,
  ebpfHealthChanged,
  counterRate,
  ebpfTCDegradation,
  ebpfDiagnosticsSchemaVersion,
  SUPPORTED_EBPF_SCHEMA_VERSION,
  ebpfStateTone,
  occupancyPercent,
  positiveCounterDelta,
  unixMillis,
  worstEBPFState,
} from "./ebpf";

function inbound(state: string): EBPFInboundDiagnostics {
  return { state } as EBPFInboundDiagnostics;
}

function inboundSample(fields: MessageInitShape<typeof EBPFInboundDiagnosticsSchema>): EBPFInboundDiagnostics {
  const defaults = create(EBPFInboundDiagnosticsSchema, {
    local: {}, shared: {}, selfBypass: {}, tc: {}, udp: {}, recovery: {}, policy: {},
  });
  const result = create(EBPFInboundDiagnosticsSchema, fields);
  return {
    ...result,
    local: result.local ?? defaults.local,
    shared: result.shared ?? defaults.shared,
    selfBypass: result.selfBypass ?? defaults.selfBypass,
    tc: result.tc ?? defaults.tc,
    udp: result.udp ?? defaults.udp,
    recovery: result.recovery ?? defaults.recovery,
    policy: result.policy ?? defaults.policy,
  };
}

describe("eBPF diagnostics helpers", () => {
  it("requires runtime verification before displaying a selected backend", () => {
    const candidate = create(EBPFBackendSelectionSchema, { requested: "sockmap", probed: "pass", selected: "sockmap" });
    expect(ebpfSelectedBackend(candidate)).toBeNull();
    candidate.verified = true;
    candidate.selected = "direct";
    expect(ebpfSelectedBackend(candidate)).toBe("direct");
    expect(ebpfSelectedBackend(undefined)).toBeNull();
  });

  it("uses owner observability and never guesses pressure from occupancy", () => {
    const runtime = create(EBPFDiagnosticsResponseSchema, { kernelRuntime: { mapOccupancy: { status: "pass", maps: [
      { name: "renamed_storage", metadata: { observation: "non_observable", lifecycle: "socket" } },
      { name: "full_cache", entries: 100, maxEntries: 100, supported: true, pressure: "managed" },
      { name: "missing_state", entries: 100, maxEntries: 100, supported: true },
    ] } } }).kernelRuntime;
    expect(ebpfMapHealth(runtime)).toEqual({ total: 3, supported: 1, configured: 0, notApplicable: 1, unavailable: 1, high: 0 });
    expect(ebpfMapPressure(runtime)).toBe("unavailable");
  });

  it("round-trips selection evidence, map metadata and independent recovery losses", () => {
    const fixture = create(EBPFDiagnosticsResponseSchema, { schemaVersion: 40, inbounds: [{
      selections: { "tc.udp_listener": { requested: "sockmap", probed: "pass", verified: true, selected: "direct", stage: "registration",
        fallbackAttempts: [{ candidate: "sockmap", stage: "registration", reason: "rejected" }] } },
      recovery: { cgroupRingbufDropsKnown: true, cgroupRingbufDrops: 2n, cgroupQueueOverflows: 3n, cgroupDeadlineOverflows: 4n, cgroupReaderFailures: 5n,
        cgroupReclaim: { scans: 6n, scannedEntries: 7n, candidateDuplicates: 8n, reclaimedSockets: 9n,
          skippedScans: 10n, lastSkipReason: "namespace_unverified", failures: 11n, pressure: true, pressureActivations: 12n,
          namespaceChecks: 100n, socketDumps: 2n, dumpCookies: 3n, namespaceTimeNS: 5000000n, dumpTimeNS: 1000000n,
          backend: "sock_diag_destroy", fallbackReason: "test fallback", reconcileIntervalNS: 30000000000n,
          destroyEvents: 8n, destroyReclaimed: 7n, destroyLossIncidents: 1n, destroyQueueOverflows: 2n, destroyReaderFailures: 3n } },
    }], kernelRuntime: { mapOccupancy: { maps: [{ observationFallback: "kernel_count_unavailable", metadata: { purpose: "socket_metadata", lifecycle: "socket", observation: "non_observable" } }] } } });
    const exported = JSON.parse(ebpfDiagnosticsJson(fixture));
    expect(exported.inbounds[0].selections["tc.udp_listener"]).toMatchObject({ verified: true, selected: "direct", fallbackAttempts: [{ reason: "rejected" }] });
    expect(exported.inbounds[0].recovery).toMatchObject({ cgroupRingbufDropsKnown: true, cgroupRingbufDrops: "2", cgroupQueueOverflows: "3", cgroupDeadlineOverflows: "4", cgroupReaderFailures: "5" });
    expect(exported.inbounds[0].recovery.cgroupReclaim).toEqual({ scans: "6", scannedEntries: "7", candidateDuplicates: "8", reclaimedSockets: "9",
      skippedScans: "10", lastSkipReason: "namespace_unverified", failures: "11", pressure: true, pressureActivations: "12",
      namespaceChecks: "100", socketDumps: "2", dumpCookies: "3", namespaceTimeNS: "5000000", dumpTimeNS: "1000000",
      backend: "sock_diag_destroy", fallbackReason: "test fallback", reconcileIntervalNS: "30000000000",
      destroyEvents: "8", destroyReclaimed: "7", destroyLossIncidents: "1", destroyQueueOverflows: "2", destroyReaderFailures: "3" });
    expect(exported.kernelRuntime.mapOccupancy.maps[0].metadata.observation).toBe("non_observable");
    expect(exported.kernelRuntime.mapOccupancy.maps[0].observationFallback).toBe("kernel_count_unavailable");
  });
  it("distinguishes missing reclaim diagnostics from measured zeroes", () => {
    const absent = inboundSample({ recovery: {} });
    const measured = inboundSample({ recovery: { cgroupReclaim: {} } });
    expect(absent.recovery?.cgroupReclaim).toBeUndefined();
    expect(measured.recovery?.cgroupReclaim?.scans).toBe(0n);
    const history = inboundSample({ state: "normal", recovery: { cgroupReclaim: {
      skippedScans: 3n, lastSkipReason: "not_required", backend: "socket_diag", fallbackReason: "reader failed",
      destroyLossIncidents: 2n, destroyQueueOverflows: 3n, destroyReaderFailures: 1n,
    } } });
    expect(ebpfInboundHealth(history)).toBe(ebpfInboundHealth(inboundSample({ state: "normal" })));
  });
  it("does not infer health or recovery from missing runtime groups", () => {
    const current = create(EBPFInboundDiagnosticsSchema, { state: "normal", kernelRuntime: {
      mapOccupancy: { status: "pass", maps: [{ supported: true, pressure: "healthy", entries: 1, maxEntries: 10 }] },
    } });
    expect(ebpfInboundHealth(current)).toBe("unverified");
    expect(ebpfTimelineHealth(current, "healthy")).toBe("unverified");
    expect(ebpfTimelineHealth(current, "map_pressure")).toBe("map_pressure");
  });
  it("resets deltas when a runtime restarts, even if the new counters are higher", () => {
    const before = inboundSample({ instanceID: "one", counters: { tcReturnConflicts: 4n } });
    const after = inboundSample({ instanceID: "two", counters: { tcReturnConflicts: 40n } });
    expect(comparableEBPFSample(after, before)).toBeUndefined();
    expect(ebpfTCDegradation(after, before).recentFailures).toBe(0n);
  });

  it("resets kernel counter deltas when only the backend is replaced", () => {
    const before = inboundSample({ instanceID: "inbound", counters: { tcReturnConflicts: 4n },
      counterSamples: [{ source: "tc", available: true, instanceID: "old" }] });
    const after = inboundSample({ instanceID: "inbound", counters: { tcReturnConflicts: 40n },
      counterSamples: [{ source: "tc", available: true, instanceID: "new" }] });
    expect(comparableEBPFSource(after, before, "tc")).toBeUndefined();
    expect(ebpfTCDegradation(after, before).recentFailures).toBe(0n);
  });

  it("does not treat failed counter reads as healthy zeroes or derive deltas across a gap", () => {
    const before = inboundSample({ instanceID: "one", counters: { tcReturnConflicts: 4n },
      counterSamples: [{ source: "tc", available: false, error: "closed", observedAt: 1000n }] });
    const after = inboundSample({ instanceID: "one", counters: { tcReturnConflicts: 40n },
      counterSamples: [{ source: "tc", available: true, observedAt: 2000n }] });
    expect(ebpfCounterAvailable(before, "tcReturnConflicts")).toBe(false);
    expect(ebpfCounterAvailable(before, "recoveryFailures")).toBe(true);
    expect(ebpfTCDegradation(before).available).toBe(false);
    expect(ebpfTCDegradation(before).failures).toBe(0n);
    expect(ebpfTCDegradation(after, before).recentFailures).toBe(0n);
    before.state = "normal";
    before.kernelRuntime = create(EBPFDiagnosticsResponseSchema, { kernelRuntime: { mapOccupancy: { status: "pass",
      maps: [{ supported: true, maxEntries: 10, entries: 1, pressure: "healthy" }] } } }).kernelRuntime;
    expect(ebpfInboundHealth(before)).toBe("unverified");
    expect(ebpfTimelineHealth(before, "healthy")).toBe("unverified");
  });

  it("keeps a partial scan unavailable even when its error text is absent", () => {
    const current = inboundSample({ state: "normal", kernelRuntime: { mapOccupancy: {
      status: "pass", maps: [{ entries: 1, maxEntries: 10, supported: true, occupancyMode: "partial_scan" }],
    } } });
    expect(ebpfInboundHealth(current)).toBe("unverified");
  });
  it("exports a single inbound runtime once without mutating the live snapshot", () => {
    const diagnostics = create(EBPFDiagnosticsResponseSchema, {
      inbounds: [{ tag: "ebpf-in", kernelRuntime: { observedAt: 1n } }],
      kernelRuntime: { observedAt: 1n },
    });
    const exported = JSON.parse(ebpfDiagnosticsJson(diagnostics));
    expect(exported.kernelRuntime.observedAt).toBe("1");
    expect(exported.inbounds[0].kernelRuntime).toBeUndefined();
    expect(diagnostics.inbounds[0].kernelRuntime).toBeDefined();
  });

  it("does not turn depth changes into timeline failures or recovery", () => {
    const light = inboundSample({ state: "normal" });
    expect(ebpfTimelineHealth(light, "healthy")).toBe("healthy");
    expect(ebpfTimelineHealth(light, "map_pressure")).toBe("map_pressure");
    expect(ebpfHealthChanged("unverified", "healthy")).toBe(false);
    expect(ebpfHealthChanged("map_pressure", "healthy")).toBe(true);
    expect(ebpfTimelineHealth(inboundSample({ state: "recovering" }), "map_pressure")).toBe("recovering");
  });

  it("keeps historical warnings and lifetime counters out of current health", () => {
    const current = inboundSample({ state: "normal", recovery: { lastError: "old warning" },
      counters: { processMetadataUpdateFailures: 10n } });
    expect(ebpfInboundHealth(current)).toBe("unverified");
    expect(ebpfTCDegradation(current, current).active).toBe(false);
    current.recovery!.currentIssue = "tc_maintenance_failed";
    expect(ebpfInboundHealth(current)).toBe("degraded");
  });

  it("calculates rates only over comparable samples", () => {
    expect(counterRate(5n, 2000n, 1000n)).toBe(5);
    expect(counterRate(5n, 1000n, 1000n)).toBeNull();
    expect(counterRate(5n, 2000n, undefined)).toBeNull();
    expect(counterRate(BigInt(Number.MAX_SAFE_INTEGER) + 1n, 2000n, 1000n)).toBeNull();
  });

  it("does not report recovery when a deep pressure snapshot is followed by lightweight data", () => {
    const pressure = inboundSample({
      state: "normal",
      kernelRuntime: { mapOccupancy: { status: "warning", maps: [{ entries: 9, maxEntries: 10, supported: true, pressure: "warning" }] } },
    });
    const lightweight = inboundSample({ state: "normal" });
    const recovered = inboundSample({
      state: "normal",
      kernelRuntime: { mapOccupancy: { status: "pass", maps: [{ entries: 2, maxEntries: 10, supported: true, pressure: "healthy" }] } },
    });
    expect(ebpfMapPressure(pressure.kernelRuntime)).toBe("high");
    expect(ebpfMapPressure(lightweight.kernelRuntime)).toBe("not_collected");
    expect([pressure, lightweight, recovered].map(ebpfInboundHealth)).toEqual(["map_pressure", "unverified", "healthy"]);
  });

  it("keeps failed, partial and unknown occupancy unverified", () => {
    for (const mapOccupancy of [
      { status: "unknown", maps: [] },
      { status: "pass", maps: [] },
      { status: "pass", maps: [{ supported: true, maxEntries: 0 }] },
      { status: "pass", error: "enumeration failed", maps: [] },
      { status: "pass", maps: [{ entries: 0, maxEntries: 10, supported: true, error: "lookup failed" }] },
      { status: "pass", maps: [{ supported: false, pressure: "unavailable" }] },
    ]) {
      const current = inboundSample({ state: "normal", kernelRuntime: { mapOccupancy } });
      expect(ebpfMapPressure(current.kernelRuntime)).toBe("unavailable");
      expect(ebpfInboundHealth(current)).toBe("unverified");
    }
  });

  it("retains lightweight pressure and real failures without requiring a deep scan", () => {
    expect(ebpfInboundHealth(inboundSample({ state: "normal", tc: { assignment: { pressure: true } } }))).toBe("map_pressure");
    expect(ebpfInboundHealth(inboundSample({ state: "normal", tc: { requiresRebuild: true } }))).toBe("attachment_lost");
    expect(ebpfInboundHealth(inboundSample({ state: "recovering" }))).toBe("recovering");
  });

  it("does not classify configured or inapplicable maps as missing measurements", () => {
    const current = inboundSample({ state: "normal", kernelRuntime: { mapOccupancy: { status: "pass", maps: [
      { category: "configured_policy", supported: true, pressure: "configured", entries: 10, maxEntries: 10 },
      { supported: false, pressure: "not_applicable" },
    ] } } });
    expect(ebpfInboundHealth(current)).toBe("healthy");
  });
  it("keeps waiting interfaces neutral and surfaces recovery severity", () => {
    expect(ebpfStateTone("normal")).toBe("good");
    expect(ebpfStateTone("waiting_for_interface")).toBe("neutral");
    expect(ebpfStateTone("recovering")).toBe("medium");
    expect(ebpfStateTone("needs_attention")).toBe("bad");
    expect(ebpfStateTone("future_state")).toBe("neutral");
  });

  it("distinguishes healthy UDP release and waiting interfaces from fallback", () => {
    const pass = { mapOccupancy: { status: "pass", maps: [{ supported: true, pressure: "healthy", entries: 1, maxEntries: 10 }] } };
    const health = (fields: object) => ebpfInboundHealth(inboundSample({ kernelRuntime: pass, ...fields }));
    expect(health({ state: "normal", udp: { state: "release_notification" } })).toBe("healthy");
    expect(health({ state: "normal", udp: { state: "socket_release" } })).toBe("healthy");
    expect(health({ state: "normal", udp: { state: "timeout_fallback" } })).toBe("degraded");
    expect(health({ state: "waiting_for_interface" })).toBe("waiting");
    expect(health({ state: "waiting_for_interface", udp: { state: "timeout_fallback" } })).toBe("degraded");
    expect(health({ state: "needs_attention" })).toBe("degraded");
  });

  it("selects the worst state without treating unknown values as healthy", () => {
    expect(worstEBPFState([])).toBeNull();
    expect(worstEBPFState([inbound("normal"), inbound("recovering")])).toBe("recovering");
    expect(worstEBPFState([inbound("normal"), inbound("future_state")])).toBe("future_state");
    expect(worstEBPFState([inbound("future_state"), inbound("needs_attention")])).toBe(
      "needs_attention",
    );
  });

  it("computes bigint deltas without losing precision and resets on counter rollback", () => {
    const large = BigInt(Number.MAX_SAFE_INTEGER) + 100n;
    expect(positiveCounterDelta(large + 7n, large)).toBe(7n);
    expect(positiveCounterDelta(4n, 10n)).toBe(0n);
    expect(positiveCounterDelta(4n, undefined)).toBe(0n);
  });

  it("handles unsupported occupancy ratios and timestamps safely", () => {
    expect(occupancyPercent(1, 0)).toBeNull();
    expect(occupancyPercent(5, 10)).toBe(50);
    expect(occupancyPercent(20, 10)).toBe(100);
    expect(unixMillis(undefined)).toBeNull();
    expect(unixMillis(0n)).toBeNull();
    expect(unixMillis(1_700_000_000_000n)).toBe(1_700_000_000_000);
    expect(unixMillis(BigInt(Number.MAX_SAFE_INTEGER) + 1n)).toBeNull();
  });

  it("summarizes kernel map health without treating unsupported maps as full", () => {
    const runtime = create(EBPFDiagnosticsResponseSchema, {
      kernelRuntime: {
        mapOccupancy: {
          maps: [
            { entries: 9, maxEntries: 10, supported: true, pressure: "warning" },
            { entries: 1, maxEntries: 10, supported: true, pressure: "healthy" },
            {
              entries: 10, maxEntries: 10, supported: true, category: "runtime",
              pressure: "managed", evictionMode: "lru_safe_cache",
            },
            { entries: 10, maxEntries: 10, supported: true, category: "configured_policy", pressure: "configured" },
            { entries: 0, maxEntries: 0, supported: true, category: "runtime", pressure: "not_applicable" },
            { entries: 0, maxEntries: 0, supported: false, pressure: "recovery_failed" },
            { entries: 0, maxEntries: 10, supported: true, category: "configured_policy", pressure: "recovery_failed" },
            { entries: 0, maxEntries: 0, supported: false, category: "configured_policy", pressure: "not_applicable" },
          ],
        },
      },
    }).kernelRuntime;
    expect(ebpfMapHealth(runtime)).toEqual({
      total: 8,
      supported: 3,
      configured: 1,
      notApplicable: 2,
      unavailable: 2,
      high: 1,
    });
    expect(ebpfMapHealth(undefined)).toEqual({
      total: 0,
      supported: 0,
      configured: 0,
      notApplicable: 0,
      unavailable: 0,
      high: 0,
    });
  });

  it("reports TC degradation from deltas while retaining lifetime totals", () => {
    const previous = inboundSample({
      instanceID: "first",
      state: "normal",
      counters: { tcAssignmentUpdateFailures: 4n },
    });
    const current = inboundSample({
      instanceID: "first",
      state: "recovering",
      counters: { tcAssignmentUpdateFailures: 7n, rewriteFailures: 2n },
    });
    expect(ebpfTCDegradation(current, previous)).toEqual({
      failures: 9n,
      recentFailures: 5n,
      active: true,
      available: true,
    });
  });

  it("keeps return failures historical until their counters increase", () => {
    const previous = inboundSample({ instanceID: "first", state: "normal", counters: { tcReturnConflicts: 4n } });
    expect(ebpfTCDegradation(previous, previous)).toEqual({ failures: 4n, recentFailures: 0n, active: false, available: true });
    const current = inboundSample({ instanceID: "first", state: "normal", counters: { tcReturnConflicts: 5n, tcReturnLookupFailures: 1n } });
    expect(ebpfTCDegradation(current, previous)).toEqual({ failures: 6n, recentFailures: 2n, active: true, available: true });
  });

  it("uses the response diagnostics schema version", () => {
    const current = create(EBPFDiagnosticsResponseSchema, {
      schemaVersion: 14,
    });
    expect(ebpfDiagnosticsSchemaVersion(current)).toBe(14);

    expect(ebpfDiagnosticsSchemaVersion(create(EBPFDiagnosticsResponseSchema))).toBe(0);
    expect(SUPPORTED_EBPF_SCHEMA_VERSION).toBe(40);
  });

  it("exports reply congestion and oversized losses independently", () => {
    const diagnostics = create(EBPFDiagnosticsResponseSchema, {
      schemaVersion: 32,
      inbounds: [inboundSample({ udp: {
        receive: [{ listener: "socket_assign/udp4", groEnabled: true, readBuffer: 8_388_608n, kernelDrops: 2n, groSegments: 7n }],
        nat: { sendBusyDrops: 7n, sendTooLargeDrops: 9n, queueDrops: 3n },
      } })],
    });
    expect(JSON.parse(ebpfDiagnosticsJson(diagnostics)).inbounds[0].udp.nat).toMatchObject({
      sendBusyDrops: "7", sendTooLargeDrops: "9", queueDrops: "3",
    });
    expect(JSON.parse(ebpfDiagnosticsJson(diagnostics)).inbounds[0].udp.receive[0]).toMatchObject({
      listener: "socket_assign/udp4", groEnabled: true, readBuffer: "8388608", kernelDrops: "2", groSegments: "7",
    });
  });

  it("preserves independent self-bypass lifecycle diagnostics", () => {
    const diagnostics = create(EBPFDiagnosticsResponseSchema, {
      inbounds: [inboundSample({
      selfBypass: {
        decision: "direct_tgid", producer: "none", visibility: "direct_tgid",
        cleanup: "none", reclaim: "none", attachment: "none",
        reclaimAttempts: 3n, reclaimedSockets: 2n, reclaimFailures: 1n,
        reclaimLastAt: 1_700_000_000_000n, storageFailures: 4n, cookieFallbacks: 5n,
      },
      })],
    });
    expect(JSON.parse(ebpfDiagnosticsJson(diagnostics)).inbounds[0]).toMatchObject({
    selfBypass: {
      decision: "direct_tgid", producer: "none", visibility: "direct_tgid",
      cleanup: "none", reclaim: "none", attachment: "none",
      reclaimAttempts: "3", reclaimedSockets: "2", reclaimFailures: "1",
      reclaimLastAt: "1700000000000", storageFailures: "4", cookieFallbacks: "5",
    },
    });
  });

  it("exports bigint counters using protobuf JSON without precision loss", () => {
    const large = BigInt(Number.MAX_SAFE_INTEGER) + 123n;
    const diagnostics = create(EBPFDiagnosticsResponseSchema, {
      inbounds: [
        inboundSample({
          tag: "ebpf-in",
      local: { bypassRuleSet: { policyVersion: large } },
        }),
      ],
    });
    const json = ebpfDiagnosticsJson(diagnostics);
    expect(JSON.parse(json)).toMatchObject({
      inbounds: [
        {
          tag: "ebpf-in",
      local: { bypassRuleSet: { policyVersion: large.toString() } },
        },
      ],
    });
  });
});
