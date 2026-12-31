import { useEffect, useRef, useState, type ReactNode } from "react";

import {
  ebpfDiagnosticsJson,
  ebpfSelectedBackend,
  SUPPORTED_EBPF_SCHEMA_VERSION,
  comparableEBPFSample,
  comparableEBPFSource,
  ebpfCounterAvailable,
  ebpfCounterObservedAt,
  ebpfCounterSourceAvailable,
  ebpfPreviousCounter,
  ebpfInboundHealth,
  ebpfTimelineHealth,
  ebpfHealthChanged,
  counterRate,
  ebpfMapHealth,
  ebpfTCDegradation,
  ebpfStateTone,
  occupancyPercent,
  positiveCounterDelta,
  unixMillis,
  worstEBPFState,
  type EBPFHealthKind as HealthKind,
} from "../api/ebpf";
import { formatDateTime, formatDurationMs, formatMemoryBytes } from "../api/format";
import { useQuery } from "../api/query";
import { useApi } from "../app/context";
import { showError } from "../app/errorStore";
import { useI18n, type Translate } from "../app/i18n";
import { Icon } from "../components/Icon";
import {
  Badge,
  Button,
  Card,
  DataLine,
  EmptyState,
  IconButton,
  Spinner,
  StateDot,
} from "../components/ui";
import type {
  EBPFCounters,
  EBPFBypassRuleSetDiagnostics,
  EBPFDiagnosticsResponse,
  EBPFInboundDiagnostics,
  EBPFKernelRuntimeDiagnostics,
  EBPFMapDiagnostics,
} from "../gen/daemon/ebpf_diagnostics_pb";
import { ToolsPageHeader } from "./ToolsView";
import styles from "./EBPFView.module.css";

type CounterKey = keyof Omit<EBPFCounters, "$typeName" | "$unknown">;

interface DiagnosticEvent {
  id: string;
  tag: string;
  at: number;
  kind: HealthKind;
  message: string;
}

const FAILURE_COUNTERS: CounterKey[] = [
  "assignmentLookupFailures",
  "assignmentLookupMissing",
  "assignmentLookupStale",
  "tcSocketLookupFailures",
  "tcSKAssignFailures",
  "tcAssignmentUpdateFailures",
  "tcReturnUpdateFailures",
  "tcReturnConflicts",
  "tcReturnLookupFailures",
  "tcReturnFlowMissing",
  "tcReturnGenerationMismatch",
  "tcReturnFragmentMissing",
  "tcReturnFragmentExpired",
  "processOwnerUpdateFailures",
  "processMetadataUpdateFailures",
  "tokenReservationFailures",
  "rewriteFailures",
  "sharedReconcileFailures",
  "recoveryFailures",
  "fakeIPICMPRewriteFailureDrops",
];

const ACTIVITY_COUNTERS: CounterKey[] = [
  "tcLocalFragmentPasses",
  "tcSharedFragmentPasses",
  "sharedIngressFragmentPasses",
  "sharedEgressFragmentPasses",
  "recoveryAttempts",
  "recoverySuccesses",
  "fakeIPICMPReplies",
  "fakeIPICMPPassThrough",
];

export function EBPFView() {
  const api = useApi();
  const { t, language } = useI18n();
  const [deep, setDeep] = useState(false);
  const diagnosticQuery = deep ? api.ebpfDeepDiagnostics : api.ebpfDiagnostics;
  const diagnostics = useQuery(diagnosticQuery);
  const previousInbounds = useRef(new Map<string, EBPFInboundDiagnostics>());
  const previousHealth = useRef(new Map<string, HealthKind>());
  const [events, setEvents] = useState<DiagnosticEvent[]>([]);

  useEffect(() => {
    void diagnosticQuery.refresh();
    return () => diagnosticQuery.invalidate();
  }, [diagnosticQuery]);

  const data = diagnostics.data;
  const previous = previousInbounds.current;
  useEffect(() => {
    if (diagnostics.phase === "loaded" && data !== null && data.schemaVersion === SUPPORTED_EBPF_SCHEMA_VERSION) {
      const additions: DiagnosticEvent[] = [];
      const observedAt = diagnostics.fetchedAt ?? Number(data.inbounds[0]?.observedAt ?? 0n);
      for (const inbound of data.inbounds) {
        const before = comparableEBPFSample(inbound, previousInbounds.current.get(inbound.tag))
          ? previousHealth.current.get(inbound.tag) : undefined;
        const currentHealth = ebpfTimelineHealth(inbound, before);
        if (ebpfHealthChanged(before, currentHealth)) {
          additions.push({
            id: `${inbound.tag}/${observedAt}/${currentHealth}`,
            tag: inbound.tag,
            at: observedAt,
            kind: currentHealth,
            message: healthDescription(inbound, currentHealth),
          });
        }
        previousHealth.current.set(inbound.tag, currentHealth);
      }
      for (const tag of previousHealth.current.keys()) {
        if (!data.inbounds.some((inbound) => inbound.tag === tag)) previousHealth.current.delete(tag);
      }
      if (additions.length > 0) {
        setEvents((current) => [...additions.reverse(), ...current].slice(0, 40));
      }
      previousInbounds.current = new Map(data.inbounds.map((inbound) => [inbound.tag, inbound]));
    }
  }, [data, diagnostics.fetchedAt, diagnostics.phase]);

  return (
    <div className="page">
      <ToolsPageHeader
        title={t("eBPF Diagnostics")}
        actions={
          <div className={styles.headerActions}>
            <Button onClick={() => setDeep((value) => !value)}>
              {deep ? t("Lightweight status") : t("Inspect owned maps")}
            </Button>
            {data !== null && (
              <IconButton
                title={t("Copy diagnostics JSON")}
                aria-label={t("Copy diagnostics JSON")}
                onClick={() => {
                  void navigator.clipboard
                    .writeText(ebpfDiagnosticsJson(data))
                    .catch(showError);
                }}
              >
                <Icon name="content_copy" />
              </IconButton>
            )}
            <IconButton
              title={t("Refresh eBPF diagnostics")}
              aria-label={t("Refresh eBPF diagnostics")}
              disabled={diagnostics.phase === "loading"}
              onClick={() => void diagnosticQuery.refresh()}
            >
              <Icon name="sync" />
            </IconButton>
          </div>
        }
      />

      {diagnostics.fetchedAt !== null && (
        <div className={styles.observedAt}>
          {t("Collected at {time}", {
            time: formatDateTime(diagnostics.fetchedAt, language),
          })}
        </div>
      )}
      {diagnostics.phase === "error" && data !== null && (
        <div className={styles.warning}>
          {t("Cached data; refresh failed: {error}", { error: diagnostics.error ?? "" })}
        </div>
      )}
      {data === null ? (
        diagnostics.phase === "error" ? (
          <EmptyState icon="memory">
            <span>
              {t("Unable to load eBPF diagnostics: {error}", {
                error: diagnostics.error ?? "",
              })}
            </span>
            <Button onClick={() => void diagnosticQuery.refresh()}>{t("Retry")}</Button>
          </EmptyState>
        ) : (
          <div className={styles.loading}>
            <Spinner />
          </div>
        )
      ) : data.schemaVersion !== SUPPORTED_EBPF_SCHEMA_VERSION ? (
        <EmptyState icon="memory">
          {t("Unsupported eBPF diagnostics schema: {version} (expected {expected})", {
            version: data.schemaVersion,
            expected: SUPPORTED_EBPF_SCHEMA_VERSION,
          })}
        </EmptyState>
      ) : data.inbounds.length === 0 ? (
        <EmptyState icon="memory">{t("No eBPF inbound is running")}</EmptyState>
      ) : (
        <div className="settings-stack">
          <Summary diagnostics={data} />
          <RecentEvents events={events} />
          {data.inbounds.map((inbound) => (
            <InboundSection
              key={inbound.tag}
              inbound={inbound}
              previous={comparableEBPFSample(inbound, previous.get(inbound.tag))}
              events={events.filter((event) => event.tag === inbound.tag)}
              showKernelRuntime={data.inbounds.length > 1 || data.kernelRuntime === undefined}
            />
          ))}
          {data.kernelRuntime && <KernelRuntimeSection runtime={data.kernelRuntime} />}
        </div>
      )}
    </div>
  );
}

function Summary(props: { diagnostics: EBPFDiagnosticsResponse }) {
  const { t } = useI18n();
  const diagnostics = props.diagnostics;
  const worst = worstEBPFState(diagnostics.inbounds);
  const counts = new Map<string, number>();
  for (const inbound of diagnostics.inbounds) {
    counts.set(inbound.state, (counts.get(inbound.state) ?? 0) + 1);
  }
  const runtime = diagnostics.kernelRuntime;
  const mapHealth = ebpfMapHealth(runtime);
  const attention = diagnostics.inbounds.filter(
    (inbound) => inbound.state === "needs_attention" || inbound.recovery?.unrecoverable,
  ).length;
  const pending = diagnostics.inbounds.filter(
    (inbound) => inbound.recovery?.pending || inbound.recovery?.nextRetryAt !== undefined,
  ).length;
  return (
    <div>
      <div className="list-section-title">{t("Overall status")}</div>
      <Card className={styles.summary}>
        <div className={styles.summaryHeadline}>
          {worst !== null && <StateDot tone={ebpfStateTone(worst)} />}
          <span>{t("{count} eBPF inbound", { count: diagnostics.inbounds.length })}</span>
        </div>
        <div className={styles.badges}>
          {[...counts.entries()].map(([state, count]) => (
            <Badge key={state} tone={ebpfStateTone(state)}>
              {stateLabel(state, t)} · {count}
            </Badge>
          ))}
        </div>
        {runtime && (
          <div className={styles.summaryMetrics}>
            <DataLine label={t("Kernel programs")} value={runtime.programs.length} />
            <DataLine
              label={t("Kernel maps")}
              value={runtime.mapOccupancy?.maps.length ?? 0}
            />
            <DataLine
              label={t("Attention")}
              value={<Badge tone={attention > 0 ? "bad" : "good"}>{attention}</Badge>}
            />
            <DataLine
              label={t("Pending retries")}
              value={<Badge tone={pending > 0 ? "medium" : "good"}>{pending}</Badge>}
            />
            <DataLine
              label={t("Map health")}
              value={
                <Badge
                  tone={
                    mapHealth.total === 0 || mapHealth.high > 0 || mapHealth.unavailable > 0
                      ? "medium"
                      : "good"
                  }
                >
                  {mapHealth.total === 0
                    ? t("Unknown")
                    : mapHealth.high > 0 || mapHealth.unavailable > 0
                      ? t("Needs attention")
                      : t("Normal")}
                </Badge>
              }
            />
          </div>
        )}
      </Card>
    </div>
  );
}

function InboundSection(props: {
  inbound: EBPFInboundDiagnostics;
  previous?: EBPFInboundDiagnostics;
  events: DiagnosticEvent[];
  showKernelRuntime: boolean;
}) {
  const { t, language } = useI18n();
  const inbound = props.inbound;
  const showNotice = inbound.state !== "normal" || !!inbound.recovery?.currentIssue;
  const showSelfBypassReclaimActivity =
    (inbound.selfBypass?.reclaimAttempts ?? 0n) > 0n ||
    (inbound.selfBypass?.reclaimedSockets ?? 0n) > 0n ||
    (inbound.selfBypass?.reclaimFailures ?? 0n) > 0n;
  const showSelfBypassStorageFallbacks =
    (inbound.selfBypass?.storageFailures ?? 0n) > 0n ||
    (inbound.selfBypass?.cookieFallbacks ?? 0n) > 0n;
  return (
    <div>
      <div className="list-section-title">{inbound.tag || "eBPF"}</div>
      {showNotice && (
        <div className={styles.runtimeNotice}>
          <div className={styles.noticeHeadline}>
            <StateDot tone={ebpfStateTone(inbound.state)} />
            <strong>{stateLabel(inbound.state, t)}</strong>
            {inbound.recovery?.unrecoverable && <Badge tone="bad">{t("Rebuild required")}</Badge>}
            {inbound.recovery?.pending && <Badge tone="medium">{t("Recovery pending")}</Badge>}
          </div>
          {inbound.recovery?.currentIssue && <div className={styles.noticeError}>{inbound.recovery.currentIssue}</div>}
          {inbound.recovery?.nextRetryAt !== undefined && (
            <OptionalTime label={t("Next retry")} value={inbound.recovery?.nextRetryAt} />
          )}
        </div>
      )}
      {props.showKernelRuntime && inbound.kernelRuntime && <KernelRuntimeSection runtime={inbound.kernelRuntime} />}
      <HealthCard inbound={inbound} events={props.events} />
      <div className={styles.cardGrid}>
        <Card
          title={t("Data planes")}
          actions={
            <Badge tone={ebpfStateTone(inbound.state)}>
              <span className={styles.stateBadge}>
                <StateDot tone={ebpfStateTone(inbound.state)} />
                {stateLabel(inbound.state, t)}
              </span>
            </Badge>
          }
        >
          <DataLine
            label={t("Local data plane")}
            value={!inbound.local ? t("Unknown") : inbound.local.enabled ? inbound.local.dataPlane : t("Disabled")}
            mono={inbound.local?.enabled}
          />
          <DataLine
            label={t("Shared data plane")}
            value={!inbound.shared ? t("Unknown") : inbound.shared.enabled ? inbound.shared.dataPlane : t("Disabled")}
            mono={inbound.shared?.enabled}
          />
          <DataLine
            label={t("Effective paths")}
            value={<PathBadges inbound={inbound} />}
          />
          {inbound.waitingRoles.length > 0 && (
            <DataLine
              label={t("Waiting paths")}
              value={inbound.waitingRoles.join(", ")}
              mono
            />
          )}
          {inbound.waitingInterfaces.length > 0 && (
            <DataLine
              label={t("Waiting interfaces")}
              value={inbound.waitingInterfaces.join(", ")}
              mono
            />
          )}
          {inbound.policy?.epoch && (
            <>
              <DataLine
                label={t("Policy epoch")}
                value={`local ${formatCount(inbound.policy?.epoch.localConfirmed, language)}/${formatCount(inbound.policy?.epoch.localExpected, language)} · shared ${formatCount(inbound.policy?.epoch.sharedConfirmed, language)}/${formatCount(inbound.policy?.epoch.sharedExpected, language)}`}
                mono
              />
              <DataLine
                label={t("Policy convergence")}
                value={
                  <Badge tone={inbound.policy?.epoch.converged ? "good" : "medium"}>
                    {inbound.policy?.epoch.converged ? t("Converged") : t("Pending")}
                  </Badge>
                }
              />
            </>
          )}
          <DataLine
            label={t("FakeIP ICMP reply")}
            value={inbound.fakeIPICMPReply ? t("Enabled") : t("Disabled")}
          />
          {inbound.selfBypass?.decision && (
            <>
              <DataLine
                label={t("Self-bypass decision")}
                value={ebpfSelectedBackend(inbound.selections["self.self_bypass"]) ?? t("Unverified")}
                mono
              />
              <DataLine
                label={t("Self-bypass producer")}
                value={inbound.selfBypass?.producer || "-"}
                mono
              />
              <DataLine
                label={t("Self-bypass visibility")}
                value={inbound.selfBypass?.visibility || "-"}
                mono
              />
              <DataLine
                label={t("Self-bypass cleanup")}
                value={inbound.selfBypass?.cleanup || "-"}
                mono
              />
              <DataLine
                label={t("Self-bypass reclaim")}
                value={inbound.selfBypass?.reclaim || "-"}
                mono
              />
              <DataLine
                label={t("Self-bypass attachment")}
                value={inbound.selfBypass?.attachment || "-"}
                mono
              />
              {inbound.selfBypass?.fallbackReason && (
                <DataLine
                  label={t("Self-bypass fallback")}
                  value={inbound.selfBypass?.fallbackReason}
                  mono
                />
              )}
              {(inbound.selfBypass?.fallbackAttempts.length ?? 0) > 0 && (
                <details className={styles.counterDetails}>
                  <summary>{t("Self-bypass fallback attempts")}</summary>
                  <div className={styles.counterBody}>
                    {inbound.selfBypass?.fallbackAttempts.map((attempt, index) => (
                      <DataLine key={index} label={`${attempt.candidate} · ${attempt.stage}`}
                        value={`${attempt.reason}${attempt.detail ? `: ${attempt.detail}` : ""}`} mono />
                    ))}
                  </div>
                </details>
              )}
              {showSelfBypassReclaimActivity && (
                <>
                  <DataLine
                    label={t("Self-bypass reclaim activity")}
                    value={t("attempts {attempts} · reclaimed {reclaimed} · failures {failures}", {
                      attempts: formatCount(inbound.selfBypass?.reclaimAttempts ?? 0n, language),
                      reclaimed: formatCount(inbound.selfBypass?.reclaimedSockets ?? 0n, language),
                      failures: formatCount(inbound.selfBypass?.reclaimFailures ?? 0n, language),
                    })}
                    mono
                  />
                  <OptionalTime
                    label={t("Last self-bypass reclaim")}
                    value={inbound.selfBypass?.reclaimLastAt}
                  />
                </>
              )}
              {showSelfBypassStorageFallbacks && (
                <DataLine
                  label={t("Self-bypass storage fallback")}
                  value={t("write failures {failures} · cookie fallbacks {fallbacks}", {
                    failures: formatCount(inbound.selfBypass?.storageFailures ?? 0n, language),
                    fallbacks: formatCount(inbound.selfBypass?.cookieFallbacks ?? 0n, language),
                  })}
                  mono
                />
              )}
            </>
          )}
          {Object.keys(inbound.selections).length > 0 && (
            <details className={styles.counterDetails}>
              <summary>{t("Backend selection")}</summary>
              <div className={styles.counterBody}>
                {Object.entries(inbound.selections).sort(([a], [b]) => a.localeCompare(b)).map(([name, selection]) => (
                  <div className={styles.item} key={name}>
                    <DataLine label={name} value={ebpfSelectedBackend(selection) ?? t("Unverified")} mono />
                    <DataLine label={t("Requested backend")} value={selection.requested || "-"} mono />
                    <DataLine label={t("Capability probe")} value={selection.probed || "unknown"} mono />
                    <DataLine label={t("Verification stage")} value={selection.stage || "-"} mono />
                    {selection.fallbackReason && <DataLine label={t("Fallback reason")} value={selection.fallbackReason} mono />}
                    {selection.fallbackAttempts.map((attempt, index) => (
                      <DataLine key={index} label={`${attempt.candidate} · ${attempt.stage}`}
                        value={`${attempt.reason}${attempt.detail ? `: ${attempt.detail}` : ""}`} mono />
                    ))}
                  </div>
                ))}
              </div>
            </details>
          )}
          {inbound.local?.cgroupAttachMode && inbound.udp && (
            <>
              <DataLine
                label={t("Cgroup attach")}
                value={inbound.local?.cgroupAttachMode}
                mono
              />
              <DataLine
                label={t("UDP cleanup")}
                value={inbound.udp?.cleanupMode || "-"}
                mono
              />
              <DataLine
                label={t("Userspace cleanup")}
                value={inbound.udp?.userspaceCleanupMode || "-"}
                mono
              />
              <DataLine
                label={t("Socket storage")}
                value={inbound.udp?.storageMode || "-"}
                mono
              />
              <DataLine
                label={t("Time source")}
                value={inbound.udp?.timeMode || "-"}
                mono
              />
              <DataLine label={t("UDP state")} value={inbound.udp?.state || "-"} mono />
              <DataLine
                label={t("UDP map pressure")}
                value={inbound.udp?.mapPressure || t("Unknown")}
                mono
              />
              <DataLine
                label={t("UDP recovery")}
                value={inbound.udp?.recoveryMode || "-"}
                mono
              />
              <DataLine
                label={t("UDP generation")}
                value={formatCount(BigInt(inbound.udp.networkGeneration), language)}
                mono
              />
              <DataLine
                label={t("Release observer")}
                value={inbound.udp?.releaseObserver ? t("Enabled") : t("Disabled")}
                mono
              />
              <DataLine
                label={t("Release program")}
                value={inbound.udp?.releaseProgram || "-"}
                mono
              />
              {inbound.udp?.releaseFallbackReason && (
                <DataLine
                  label={t("Release fallback")}
                  value={inbound.udp?.releaseFallbackReason}
                  mono
                />
              )}
            </>
          )}
        </Card>

        {inbound.tc?.backendMode && (
          <Card title={t("TC runtime")}>
            <DataLine label={t("Backend")} value={inbound.tc?.backendMode} mono />
            <DataLine label={t("Listener lookup")} value={inbound.tc?.listenerLookupMode || "-"} mono />
            <DataLine label={t("UDP listener lookup")} value={inbound.tc?.udpListenerLookupMode || "-"} mono />
            {inbound.tc?.udpListenerLookupFallback && (
              <DataLine label={t("UDP listener fallback")} value={inbound.tc.udpListenerLookupFallback} mono />
            )}
            <DataLine label={t("Attachment mechanism")} value={inbound.tc?.attachmentMode || "-"} mono />
            <DataLine
              label={t("Delivery interface")}
              value={
                inbound.tc?.deliveryInterface === ""
                  ? "-"
                  : `${inbound.tc?.deliveryInterface} (#${inbound.tc?.deliveryInterfaceIndex})`
              }
              mono
            />
            <DataLine
              label={t("Policy routing")}
              value={`mark=${inbound.tc?.routingMark} table=${inbound.tc?.routingTable} priority=${inbound.tc?.routingPriority} slot=${inbound.tc?.routingSlot}`}
              mono
            />
            <DataLine
              label={t("Attachments")}
              value={`${inbound.tc?.attachmentCount} · ${t("retired {attachments} / {deliveries}", {
                attachments: inbound.tc.retiredAttachmentCount,
                deliveries: inbound.tc.retiredDeliveryCount,
              })}`}
              mono
            />
            <DataLine
              label={t("Health")}
              value={inbound.tc?.healthStatus || "-"}
              mono
            />
            <TCDegradation inbound={inbound} previous={props.previous} />
            <DataLine
              label={t("Network generation")}
              value={formatCount(inbound.tc.networkGeneration, language)}
              mono
            />
            <DataLine
              label={t("Assignment map")}
              value={inbound.tc.assignment?.usageKnown ? `${formatCount(inbound.tc.assignment.entries, language)} / ${formatCount(inbound.tc.assignment.capacity, language)}` : t("Unknown")}
              mono
            />
            <DataLine label={t("Network namespace")} value={inbound.tc?.networkNamespace || "-"} mono />
            <DataLine label={t("Assignment sampled peak")} value={inbound.tc.assignment ? formatCount(inbound.tc.assignment.sampledPeak, language) : t("Unknown")} mono />
            <DataLine label={t("Return route sampled peak")} value={inbound.tc.returns ? formatCount(inbound.tc.returns.sampledPeak, language) : t("Unknown")} mono />
            <div className={styles.quiet}>{t("Sampled during maintenance; brief peaks may be missed.")}</div>
            <DataLine
              label={t("Return route map")}
              value={inbound.tc.returns?.usageKnown ? `${formatCount(inbound.tc.returns.entries, language)} / ${formatCount(inbound.tc.returns.capacity, language)}` : t("Unknown")}
              mono
            />
            <DataLine
              label={t("Assignment pressure")}
              value={!inbound.tc.assignment ? t("Unknown") : inbound.tc.assignment.pressure ? t("Active") : t("Normal")}
              mono
            />
            <DataLine
              label={t("Assignment sweeps")}
              value={inbound.tc.assignment ? `${formatCount(inbound.tc.assignment.runs, language)} · ${formatCount(inbound.tc.assignment.partial, language)} ${t("partial")}` : t("Unknown")}
              mono
            />
            <DataLine
              label={t("Assignment retirement")}
              value={inbound.tc.assignment ? `${formatCount(inbound.tc.assignment.missing, language)} ${t("missing")} · ${formatCount(inbound.tc.assignment.superseded, language)} ${t("superseded")} · ${formatCount(inbound.tc.assignment.inFlight, language)} ${t("in flight")}` : t("Unknown")}
              mono
            />
            {inbound.tc?.assignment?.failure && (
              <DataLine
                label={t("Assignment sweep failure")}
                value={`${inbound.tc?.assignment?.failureMap}: ${inbound.tc?.assignment?.failure}`}
                mono
              />
            )}
            <OptionalTime label={t("Last health check")} value={inbound.tc?.lastHealthCheckAt} />
            <OptionalTime label={t("Last reconcile")} value={inbound.tc?.lastReconcileAt} />
            {inbound.tc?.requiresRebuild && (
              <Badge tone="bad">{t("Rebuild required")}</Badge>
            )}
          </Card>
        )}

        <Card title={t("Recovery and policy")}>
          <DataLine
            label={t("Recovery pending")}
            value={!inbound.recovery ? t("Unknown") : inbound.recovery.pending ? t("Enabled") : t("Disabled")}
          />
          <DataLine
            label={t("Unrecoverable")}
            value={!inbound.recovery ? t("Unknown") : inbound.recovery.unrecoverable ? t("Enabled") : t("Disabled")}
          />
          {inbound.local?.enabled && inbound.local?.bypassRuleSet && (
            <RuleSetPolicy
              label={t("Local rule-set policy")}
              policy={inbound.local?.bypassRuleSet}
            />
          )}
          {inbound.shared?.enabled && inbound.shared?.bypassRuleSet && (
            <RuleSetPolicy
              label={t("Shared rule-set policy")}
              policy={inbound.shared?.bypassRuleSet}
            />
          )}
          {inbound.recovery?.lastError && (
            <DataLine label={t("Last warning (history)")} value={inbound.recovery?.lastError} mono />
          )}
          <OptionalTime label={t("Last warning time")} value={inbound.recovery?.lastErrorAt} />
          <OptionalTime label={t("Last recovery")} value={inbound.recovery?.lastRecoveryAt} />
          <OptionalTime label={t("Next retry")} value={inbound.recovery?.nextRetryAt} />
        </Card>

        {inbound.attachments.length > 0 && (
          <Card title={t("Attachments")} wide>
            <div className={styles.itemList}>
              {inbound.attachments.map((attachment, index) => (
                <div
                  className={styles.item}
                  key={`${attachment.interfaceIndex}/${attachment.role}/${index}`}
                >
                  <div className={styles.itemTitle}>
                    <span className="mono">{attachment.interfaceName || "?"}</span>
                    <Badge>#{attachment.interfaceIndex}</Badge>
                  </div>
                  <div className={styles.itemDetails}>
                    <DataLine label={t("Role")} value={attachment.role || "-"} mono />
                    <DataLine label={t("Instance slot")} value={attachment.slot} mono />
                    <DataLine label={t("Framing")} value={attachment.framing || "-"} mono />
                    <DataLine label={t("Mechanism")} value={attachment.mechanism || "-"} mono />
                    {Object.entries(attachment.selections).map(([name, selection]) => (
                      <div key={name}>
                        <DataLine label={name} value={ebpfSelectedBackend(selection) ?? t("Unverified")} mono />
                        {selection.fallbackAttempts.map((attempt, n) => (
                          <DataLine key={n} label={`${attempt.candidate} · ${attempt.stage}`}
                            value={`${attempt.reason}${attempt.detail ? `: ${attempt.detail}` : ""}`} mono />
                        ))}
                      </div>
                    ))}
                    <DataLine
                      label={t("ICMP echo reply")}
                      value={attachment.icmpEchoReply ? t("Enabled") : t("Disabled")}
                    />
                  </div>
                </div>
              ))}
            </div>
          </Card>
        )}

        <UDPRuntime inbound={inbound} previous={props.previous} />
        <DataPlaneCounterCard inbound={inbound} previous={props.previous} />
        <CounterCard inbound={inbound} previous={props.previous} />
      </div>
    </div>
  );
}

function healthDescription(inbound: EBPFInboundDiagnostics, kind: HealthKind): string {
  switch (kind) {
    case "healthy":
      return "All configured data planes report healthy and the collected maps are below their pressure thresholds.";
    case "unverified":
      return "Data planes report healthy, but map occupancy was not collected or could not be verified. This is not evidence that an earlier map pressure cleared.";
    case "waiting":
      return "A configured data plane has no interface to attach to yet; it attaches automatically when the interface appears.";
    case "degraded":
      if (inbound.state === "needs_attention") {
        return "A component cannot recover on its own; restart the inbound.";
      }
      return inbound.udp?.state === "timeout_fallback"
        ? "Socket release is unavailable; connected UDP uses reverse-index and timeout fallback."
        : "A configured data plane is operating on a fallback path.";
    case "recovering":
      return "A data-plane recovery attempt is pending.";
    case "policy_pending":
      return "The latest policy epoch has not converged on every backend.";
    case "attachment_lost":
      return "A TC attachment was lost or requires an inbound rebuild.";
    case "map_pressure":
      return "At least one eBPF map is above its pressure threshold.";
    case "udp_recovery_failed":
      return "Connected UDP recovery is degraded and may lose original destinations.";
  }
}

function healthLabel(kind: HealthKind, t: Translate): string {
  switch (kind) {
    case "healthy": return t("Healthy");
    case "unverified": return t("Map health unverified");
    case "waiting": return t("Waiting for interface");
    case "degraded": return t("Degraded");
    case "recovering": return t("Recovering");
    case "policy_pending": return t("Policy pending");
    case "attachment_lost": return t("Attachment lost");
    case "map_pressure": return t("Map pressure");
    case "udp_recovery_failed": return t("UDP recovery failed");
  }
}

function healthTone(kind: HealthKind): "good" | "medium" | "bad" | "neutral" {
  switch (kind) {
    case "healthy": return "good";
    case "unverified":
    case "waiting": return "neutral";
    case "recovering":
    case "policy_pending":
    case "degraded": return "medium";
    case "attachment_lost":
    case "map_pressure":
    case "udp_recovery_failed": return "bad";
  }
}

function HealthCard(props: {
  inbound: EBPFInboundDiagnostics;
  events: DiagnosticEvent[];
}) {
  const { t, language } = useI18n();
  const kind = ebpfInboundHealth(props.inbound);
  const matching = props.events.filter((event) => event.kind === kind);
  const first = matching.at(-1)?.at;
  const last = matching[0]?.at;
  const action = kind === "unverified"
    ? t("Inspect owned maps")
    : kind === "healthy" || kind === "degraded" || kind === "waiting"
    ? t("No immediate action required")
    : kind === "policy_pending" || kind === "recovering"
      ? t("Wait for the next reconcile")
      : t("Refresh diagnostics and restart the inbound if the condition persists");
  return (
    <Card className={styles.healthCard}>
      <div className={styles.healthHeadline}>
        <StateDot tone={healthTone(kind)} />
        <strong>{healthLabel(kind, t)}</strong>
        <Badge tone={healthTone(kind)}>{props.inbound.tag || "eBPF"}</Badge>
      </div>
      <div className={styles.healthDescription}>{healthDescription(props.inbound, kind)}</div>
      <div className={styles.healthTimes}>
        <DataLine
          label={t("First observed")}
          value={first === undefined ? "-" : formatDateTime(first, language)}
        />
        <DataLine
          label={t("Last observed")}
          value={last === undefined ? "-" : formatDateTime(last, language)}
        />
        <DataLine label={t("Recommended action")} value={action} />
      </div>
    </Card>
  );
}

function RecentEvents(props: { events: DiagnosticEvent[] }) {
  const { t, language } = useI18n();
  return (
    <div>
      <div className="list-section-title">{t("Recent eBPF events")}</div>
      <Card>
        <div className={styles.timelineHint}>{t("Events observed since this page was opened")}</div>
        {props.events.length === 0 ? (
          <div className={styles.quiet}>{t("No state changes observed")}</div>
        ) : (
          <div className={styles.timeline}>
            {props.events.map((event) => (
              <div className={styles.timelineItem} key={event.id}>
                <StateDot tone={healthTone(event.kind)} />
                <time>{formatDateTime(event.at, language)}</time>
                <strong>{event.tag || "eBPF"}</strong>
                <span>{healthLabel(event.kind, t)}</span>
                <small>{event.message}</small>
              </div>
            ))}
          </div>
        )}
      </Card>
    </div>
  );
}

function DataPlaneCounterCard(props: {
  inbound: EBPFInboundDiagnostics;
  previous?: EBPFInboundDiagnostics;
}) {
  const { t, language } = useI18n();
  const counters = props.inbound.counters;
  if (!counters) return null;
  const sharedRewrite = counters.sharedIngressFragmentPasses + counters.sharedEgressFragmentPasses;
  const previousTC = comparableEBPFSource(props.inbound, props.previous, "tc");
  const previousRewrite = comparableEBPFSource(props.inbound, props.previous, "shared_rewrite");
  const previousShared = previousRewrite?.counters
    ? previousRewrite.counters.sharedIngressFragmentPasses + previousRewrite.counters.sharedEgressFragmentPasses
    : undefined;
  const recovery = counters.recoveryAttempts + counters.recoverySuccesses + counters.recoveryFailures;
  const fakeIP = counters.fakeIPICMPReplies + counters.fakeIPICMPPassThrough;
  return (
    <Card title={t("Data-plane counters")}>
      <CounterLine label={t("Local TC fragment passes")} value={counters.tcLocalFragmentPasses} available={ebpfCounterSourceAvailable(props.inbound, "tc")} previous={previousTC?.counters?.tcLocalFragmentPasses} />
      <CounterLine label={t("Shared socket-assignment fragment passes")} value={counters.tcSharedFragmentPasses} available={ebpfCounterSourceAvailable(props.inbound, "tc")} previous={previousTC?.counters?.tcSharedFragmentPasses} />
      <CounterLine label={t("Shared packet-rewrite fragment passes")} value={sharedRewrite} available={ebpfCounterSourceAvailable(props.inbound, "shared_rewrite")} previous={ebpfCounterSourceAvailable(props.previous, "shared_rewrite") ? previousShared : undefined} />
      <DataLine label={t("UDP active sessions")} value={props.inbound.udp?.nat ? formatCount(props.inbound.udp.nat.activeSessions, language) : t("Unknown")} mono />
      <DataLine label={t("Recovery activity")} value={formatCount(recovery, language)} mono />
      <DataLine label={t("FakeIP ICMP activity")} value={ebpfCounterSourceAvailable(props.inbound, "fakeip_icmp") ? formatCount(fakeIP, language) : t("Unavailable")} mono />
      <div className={styles.timelineHint}>{t("Only counters exported by the active backend are shown")}</div>
    </Card>
  );
}

function TCDegradation(props: { inbound: EBPFInboundDiagnostics; previous?: EBPFInboundDiagnostics }) {
  const { t, language } = useI18n();
  const degradation = ebpfTCDegradation(props.inbound, props.previous);
  return (
    <DataLine
      label={t("TC degradation")}
      value={
        <span className={styles.counterValue}>
          <Badge tone={degradation.active ? "medium" : degradation.available ? "good" : undefined}>
            {degradation.active ? t("Attention") : degradation.available ? t("Normal") : t("Unavailable")}
          </Badge>
          <span>{formatCount(degradation.failures, language)}</span>
          {degradation.recentFailures > 0n && (
            <Badge tone="bad">+{formatCount(degradation.recentFailures, language)}</Badge>
          )}
        </span>
      }
      mono
    />
  );
}

function RuleSetPolicy(props: { label: string; policy: EBPFBypassRuleSetDiagnostics }) {
  const { t, language } = useI18n();
  const policy = props.policy;
  return (
    <div className={styles.policy}>
      <div className={styles.policyHeading}>{props.label}</div>
      <DataLine
        label={t("Status")}
        value={
          policy.pending
            ? t("Synchronizing")
            : policy.consistent
              ? t("Consistent")
              : t("Inconsistent")
        }
      />
      <DataLine
        label={t("Policy version")}
        value={formatCount(policy.policyVersion, language)}
        mono
      />
      <DataLine
        label={t("Expected version")}
        value={formatCount(policy.expectedPolicyVersion, language)}
        mono
      />
      <DataLine
        label={t("Retry count")}
        value={formatCount(policy.retryCount, language)}
        mono
      />
      {Object.entries(policy.backendState).map(([name, state]) => (
        <DataLine
          key={name}
          label={name}
          value={state.known ? formatCount(state.version, language) : t("Unknown")}
          mono
        />
      ))}
    </div>
  );
}

function PathBadges(props: { inbound: EBPFInboundDiagnostics }) {
  const { inbound } = props;
  const paths: string[] = [];
  if (inbound.local?.enabled) {
    const detail = inbound.local?.dataPlane === "cgroup"
      ? inbound.local?.cgroupAttachMode
      : inbound.tc?.attachmentMode;
    paths.push(`local:${inbound.local?.dataPlane || "?"}${detail ? `/${detail}` : ""}`);
  }
  if (inbound.shared?.enabled) {
    const detail = inbound.shared?.dataPlane === "socket_assign" || inbound.shared?.dataPlane === "packet_rewrite"
      ? inbound.tc?.attachmentMode
      : "";
    paths.push(`shared:${inbound.shared?.dataPlane || "?"}${detail ? `/${detail}` : ""}`);
  }
  return (
    <span className={styles.pathBadges}>
      {paths.length === 0 ? "-" : paths.map((path) => <Badge key={path}>{path}</Badge>)}
    </span>
  );
}

function UDPRuntime(props: {
  inbound: EBPFInboundDiagnostics;
  previous?: EBPFInboundDiagnostics;
}) {
  const { t, language } = useI18n();
  const inbound = props.inbound;
  const reply = inbound.udp?.replySockets;
  const nat = inbound.udp?.nat;
  const receive = inbound.udp?.receive ?? [];
  const previousCgroup = comparableEBPFSource(inbound, props.previous, "cgroup");
  const reclaim = inbound.recovery?.cgroupReclaim;
  const previousReclaim = previousCgroup?.recovery?.cgroupReclaim;
  return (
    <Card title={t("UDP runtime")}>
      <DataLine label={t("Sessions")} value={inbound.udp ? formatCount(inbound.udp.sessionCount, language) : t("Unknown")} mono />
      {receive.length > 0 && (
        <div className={styles.itemList}>
          {receive.map((item) => {
            const previous = props.previous?.udp?.receive.find((candidate) => candidate.listener === item.listener);
            return (
              <div className={styles.item} key={item.listener}>
                <div className={styles.itemTitle}>
                  <span className="mono">{item.listener}</span>
                  <Badge tone={item.groEnabled ? "good" : undefined}>GRO {item.groEnabled ? t("Enabled") : t("Unavailable")}</Badge>
                </div>
                <DataLine label={t("Socket receive buffer")} value={formatMemoryBytes(item.readBuffer)} mono />
                <CounterLine label={t("Kernel receive drops")} value={item.kernelDrops} previous={previous?.kernelDrops} failure />
                <DataLine label={t("Receive batches")} value={`${formatCount(item.readBatches, language)} · ${formatCount(item.fullBatches, language)} ${t("full")}`} mono />
                <DataLine label={t("Batch size / maximum")} value={`${item.batchSize} / ${item.maxBatch}`} mono />
                <DataLine label={t("Partial batches")} value={formatCount(item.partialBatches, language)} mono />
                <DataLine label={t("Received messages")} value={formatCount(item.receivedMessages, language)} mono />
                <DataLine label={t("Delivered datagrams")} value={formatCount(item.datagrams, language)} mono />
                <DataLine label={t("GRO packets / segments")} value={`${formatCount(item.groPackets, language)} / ${formatCount(item.groSegments, language)}`} mono />
                <CounterLine label={t("Truncated receives")} value={item.truncated} previous={previous?.truncated} failure />
              </div>
            );
          })}
        </div>
      )}
      {inbound.local?.enabled && inbound.local?.dataPlane === "cgroup" && inbound.recovery && (
        <>
          <CounterLine
            label={t("Kernel ring-buffer drops")}
            available={inbound.recovery.cgroupRingbufDropsKnown}
            value={inbound.recovery.cgroupRingbufDrops}
            previous={previousCgroup?.recovery?.cgroupRingbufDrops}
          />
          <CounterLine
            label={t("Userspace recovery-queue overflows")}
            value={inbound.recovery.cgroupQueueOverflows}
            previous={props.previous?.recovery?.cgroupQueueOverflows}
          />
          <CounterLine label={t("Recovery deadline overflows")} value={inbound.recovery.cgroupDeadlineOverflows}
            previous={previousCgroup?.recovery?.cgroupDeadlineOverflows} />
          <CounterLine label={t("Recovery reader failures")} value={inbound.recovery.cgroupReaderFailures}
            previous={previousCgroup?.recovery?.cgroupReaderFailures} />
          <DataLine label={t("Recovery sweeps / partial / failed")}
            value={`${formatCount(inbound.recovery.cgroupSweeps, language)} / ${formatCount(inbound.recovery.cgroupPartialSweeps, language)} / ${formatCount(inbound.recovery.cgroupSweepFailures, language)}`} mono />
          {reclaim && (
            <>
              <DataLine label={t("Reclaim backend")} value={reclaim.backend || t("Unverified")} mono />
              <DataLine label={t("Reconciliation interval")}
                value={reclaim.reconcileIntervalNS > 0n ? formatDurationMs(Number(reclaim.reconcileIntervalNS) / 1e6) : t("Unknown")} mono />
              <DataLine label={t("Namespace checks / socket dumps / cookies")}
                value={`${formatCount(reclaim.namespaceChecks, language)} / ${formatCount(reclaim.socketDumps, language)} / ${formatCount(reclaim.dumpCookies, language)}`} mono />
              <DataLine label={t("Cumulative namespace / dump time")}
                value={`${formatDurationMs(Number(reclaim.namespaceTimeNS) / 1e6)} / ${formatDurationMs(Number(reclaim.dumpTimeNS) / 1e6)}`} mono />
              {reclaim.fallbackReason !== "" && (
                <DataLine label={t("Fallback reason")} value={reclaim.fallbackReason} mono />
              )}
              {(reclaim.backend === "sock_diag_destroy" || reclaim.fallbackReason !== "") && (
                <>
                  <DataLine label={t("Destroy events / targeted reclaims")}
                    value={`${formatCount(reclaim.destroyEvents, language)} / ${formatCount(reclaim.destroyReclaimed, language)}`} mono />
                  <CounterLine label={t("Destroy notification loss incidents")} value={reclaim.destroyLossIncidents}
                    previous={previousReclaim?.destroyLossIncidents} />
                  <CounterLine label={t("Destroy notification queue overflows")} value={reclaim.destroyQueueOverflows}
                    previous={previousReclaim?.destroyQueueOverflows} />
                  <CounterLine label={t("Destroy notification reader failures")} value={reclaim.destroyReaderFailures}
                    previous={previousReclaim?.destroyReaderFailures} />
                </>
              )}
              <DataLine label={t("Released-socket reclaim pressure")}
                value={reclaim.pressure ? t("Active") : t("Normal")} />
              <DataLine label={t("Reclaim scans / entries / duplicates")}
                value={`${formatCount(reclaim.scans, language)} / ${formatCount(reclaim.scannedEntries, language)} / ${formatCount(reclaim.candidateDuplicates, language)}`} mono />
              <CounterLine label={t("Released sockets reclaimed")} value={reclaim.reclaimedSockets}
                previous={previousReclaim?.reclaimedSockets} />
              <CounterLine label={t("Released-socket reclaim failures")} value={reclaim.failures}
                previous={previousReclaim?.failures} failure />
              <DataLine label={t("Skipped reclaim scans")}
                value={formatCount(reclaim.skippedScans, language)} mono />
              {reclaim.lastSkipReason !== "" && (
                <DataLine label={t("Last reclaim skip reason")} value={reclaim.lastSkipReason} mono />
              )}
              <DataLine label={t("Reclaim pressure activations")}
                value={formatCount(reclaim.pressureActivations, language)} mono />
            </>
          )}
        </>
      )}
      {reply && (
        <>
          <DataLine label={t("Reply sockets")} value={formatCount(reply.count, language)} mono />
          <DataLine label={t("Peak")} value={formatCount(reply.peak, language)} mono />
          <CounterLine
            label={t("Evicted")}
            value={reply.evicted}
            previous={props.previous?.udp?.replySockets?.evicted}
          />
          <CounterLine
            label={t("Capacity rejected")}
            value={reply.capacityRejected}
            previous={props.previous?.udp?.replySockets?.capacityRejected}
          />
        </>
      )}
      {nat && (
        <>
          <DataLine
            label={t("Active NAT sessions")}
            value={formatCount(nat.activeSessions, language)}
            mono
          />
          <DataLine
            label={t("Created sessions")}
            value={formatCount(nat.createdSessions, language)}
            mono
          />
          <CounterLine
            label={t("Queue drops")}
            value={nat.queueDrops}
            previous={props.previous?.udp?.nat?.queueDrops}
          />
          <DataLine
            label={t("NAT queue depth")}
            value={nat.queueCapacity > 0n ? `${nat.queueDepth} / ${nat.queueCapacity}` : formatCount(nat.queueDepth, language)}
            mono
          />
          <DataLine
            label={t("NAT queued bytes")}
            value={formatMemoryBytes(nat.queueBytes)}
            mono
          />
          <DataLine
            label={t("NAT backlog threshold")}
            value={formatMemoryBytes(nat.queueByteCapacity)}
            mono
          />
          <CounterLine
            label={t("UDP send congestion drops")}
            value={nat.sendBusyDrops}
            previous={props.previous?.udp?.nat?.sendBusyDrops}
          />
          <CounterLine
            label={t("UDP oversized drops")}
            value={nat.sendTooLargeDrops}
            previous={props.previous?.udp?.nat?.sendTooLargeDrops}
          />
          <CounterLine
            label={t("UDP reply rejected")}
            value={nat.replyRejectedDrops}
            previous={props.previous?.udp?.nat?.replyRejectedDrops}
          />
          <DataLine
            label={t("Socket release events")}
            value={formatCount(nat.socketReleaseEvents, language)}
            mono
          />
          <DataLine
            label={t("Socket release matched")}
            value={formatCount(nat.socketReleaseMatched, language)}
            mono
          />
          <CounterLine
            label={t("Pending release rejected")}
            value={nat.pendingReleaseCapacityRejected}
            previous={props.previous?.udp?.nat?.pendingReleaseCapacityRejected}
          />
          <CounterLine
            label={t("Redirect admission failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.redirectAdmissionFailures}
            previous={previousCgroup?.udp?.nat?.redirectAdmissionFailures}
          />
          <CounterLine
            label={t("UDP token admission failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.udpTokenAdmissionFailures}
            previous={previousCgroup?.udp?.nat?.udpTokenAdmissionFailures}
          />
          <CounterLine
            label={t("UDP token reverse failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.udpTokenReverseFailures}
            previous={previousCgroup?.udp?.nat?.udpTokenReverseFailures}
          />
          <CounterLine
            label={t("UDP peer admission failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.udpPeerAdmissionFailures}
            previous={previousCgroup?.udp?.nat?.udpPeerAdmissionFailures}
          />
          <CounterLine
            label={t("TCP peer admission failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.tcpPeerAdmissionFailures}
            previous={previousCgroup?.udp?.nat?.tcpPeerAdmissionFailures}
          />
          <CounterLine
            label={t("UDP recovery admission failures")}
            available={ebpfCounterSourceAvailable(props.inbound, "cgroup")}
            value={nat.udpRecoveryAdmissionFailures}
            previous={previousCgroup?.udp?.nat?.udpRecoveryAdmissionFailures}
          />
        </>
      )}
    </Card>
  );
}

function CounterCard(props: { inbound: EBPFInboundDiagnostics; previous?: EBPFInboundDiagnostics }) {
  const { t, language } = useI18n();
  const counters = props.inbound.counters;
  if (!counters) {
    return null;
  }
  const failures = FAILURE_COUNTERS.filter((key) => ebpfCounterAvailable(props.inbound, key) && counters[key] > 0n);
  const unavailable = props.inbound.counterSamples.filter((sample) => !sample.available);
  const previous = comparableEBPFSample(props.inbound, props.previous);
  return (
    <Card title={t("Failure counters")}>
      <div className={styles.quiet}>{t("Lifetime totals; only increases since the previous sample indicate recent activity.")}</div>
      {props.inbound.counterSamples.map((sample) => (
        <DataLine key={sample.source} label={<code>{sample.source}</code>}
          value={<span title={sample.error || undefined}>{sample.available ? t("Available") : t("Unavailable")} · {formatDateTime(Number(sample.observedAt), language)}{sample.error && ` · ${sample.error}`}</span>} />
      ))}
      {failures.length === 0 && unavailable.length === 0 ? (
        <div className={styles.quiet}>{t("No failures recorded")}</div>
      ) : (
        failures.map((key) => {
          const previousValue = ebpfPreviousCounter(props.inbound, previous, key);
          const previousAt = previous && previousValue !== undefined ? ebpfCounterObservedAt(previous, key) : undefined;
          return <CounterLine
            key={key}
            label={<code>{key}</code>}
            value={counters[key]}
            previous={previousValue}
            failure
            rate={counterRate(positiveCounterDelta(counters[key], previousValue), ebpfCounterObservedAt(props.inbound, key), previousAt)}
          />;
        })
      )}
      <details className={styles.counterDetails}>
        <summary>{t("Traffic and recovery counters")}</summary>
        <div className={styles.counterBody}>
          {ACTIVITY_COUNTERS.map((key) => (
            <CounterLine
              key={key}
              label={<code>{key}</code>}
              value={counters[key]}
              available={ebpfCounterAvailable(props.inbound, key)}
              previous={ebpfPreviousCounter(props.inbound, previous, key)}
            />
          ))}
        </div>
      </details>
    </Card>
  );
}

function CounterLine(props: {
  label: ReactNode;
  value: bigint;
  previous?: bigint;
  rate?: number | null;
  failure?: boolean;
  available?: boolean;
}) {
  const { language, t } = useI18n();
  if (props.available === false) return <DataLine label={props.label} value={t("Unavailable")} />;
  const delta = positiveCounterDelta(props.value, props.previous);
  return (
    <DataLine
      label={props.label}
      value={
        <span className={styles.counterValue}>
          <span>{formatCount(props.value, language)}</span>
          {delta > 0n && <Badge tone={props.failure ? "bad" : "neutral"}>+{formatCount(delta, language)}</Badge>}
          {delta > 0n && props.rate != null && <span>{props.rate.toLocaleString(language, { maximumFractionDigits: 2 })}/s</span>}
        </span>
      }
      mono
    />
  );
}

function KernelRuntimeSection(props: { runtime: EBPFKernelRuntimeDiagnostics }) {
  const { t, language } = useI18n();
  const runtime = props.runtime;
  const mapHealth = ebpfMapHealth(runtime);
  return (
    <div>
      <div className="list-section-title">{t("Kernel runtime")}</div>
      <Card>
        <details className={styles.kernelDetails}>
          <summary>
            {t("Kernel programs")} · {runtime.programs.length}
            {runtime.mapOccupancy && (
              <Badge tone={runtime.mapOccupancy.status === "degraded" ? "bad" : runtime.mapOccupancy.status === "warning" || runtime.mapOccupancy.status === "unknown" ? "medium" : "good"}>
                {mapHealth.total === 0 ? t("Unknown") : `${mapHealth.supported}/${mapHealth.total}`}
              </Badge>
            )}
          </summary>
          <div className={styles.kernelBody}>
            {runtime.programsError !== "" && (
              <div className={styles.warningInline}>
                {t("Program enumeration failed: {error}", { error: runtime.programsError })}
              </div>
            )}
            <div className={styles.itemList}>
              {runtime.programs.map((program) => (
                <div className={styles.item} key={program.id}>
                  <div className={styles.itemTitle}>
                    <span className="mono">{program.name || `#${program.id}`}</span>
                    <Badge>{program.type}</Badge>
                  </div>
                  <DataLine label="ID" value={program.id} mono />
                  <DataLine label={t("Program maps")} value={program.mapCount} />
                  {program.mapIDs.length > 0 && (
                    <DataLine label="map IDs" value={program.mapIDs.join(", ")} mono />
                  )}
                </div>
              ))}
            </div>
            {runtime.mapOccupancy && (
              <>
                <div className={styles.subheading}>
                  {t("Map occupancy")}
                  <Badge>{runtime.mapOccupancy.status || t("Unknown")}</Badge>
                </div>
                {runtime.mapOccupancy.error !== "" && (
                  <div className={styles.warningInline}>{runtime.mapOccupancy.error}</div>
                )}
                <div className={styles.itemList}>
                  {runtime.mapOccupancy.maps.map((map) => (
                    <MapItem key={map.id} map={map} language={language} />
                  ))}
                </div>
              </>
            )}
          </div>
        </details>
      </Card>
    </div>
  );
}

function MapItem(props: { map: EBPFMapDiagnostics; language: string }) {
  const { t } = useI18n();
  const map = props.map;
  const occupancyRecoveryFailed = map.pressure === "recovery_failed";
  const occupancyNotApplicable = map.pressure === "not_applicable" || map.metadata?.observation === "non_observable";
  const collected = !occupancyNotApplicable && map.supported && map.error === "" && map.occupancyMode !== "partial_scan";
  const occupancyConfigured =
    map.category === "configured_policy" && collected && !occupancyRecoveryFailed && !occupancyNotApplicable;
  const percent = collected && !occupancyConfigured ? occupancyPercent(map.entries, map.maxEntries) : null;
  return (
    <div className={styles.item}>
      <div className={styles.itemTitle}>
        <span className="mono">{map.name || `#${map.id}`}</span>
        <span className={styles.badges}>
          <Badge>{map.type}</Badge>
          {map.pressure !== "" && (
            <Badge
              tone={
                map.pressure === "healthy" || map.pressure === "managed"
                  ? "good"
                  : map.pressure === "warning"
                    ? "medium"
                      : map.pressure === "not_applicable" || occupancyConfigured
                      ? undefined
                      : "bad"
              }
            >
              {occupancyConfigured ? t("Configured") : occupancyNotApplicable ? t("Not applicable") : map.pressure}
            </Badge>
          )}
        </span>
      </div>
      <DataLine label="ID" value={map.id} mono />
      {map.metadata && <>
        <DataLine label={t("Map purpose")} value={map.metadata.purpose || "-"} mono />
        <DataLine label={t("Map lifecycle")} value={map.metadata.lifecycle || "-"} mono />
        <DataLine label={t("Occupancy observation")} value={map.metadata.observation || "-"} mono />
        {map.metadata.warningPercent > 0 && <DataLine label={t("Pressure thresholds")}
          value={`${map.metadata.warningPercent}% / ${map.metadata.criticalPercent}%`} mono />}
      </>}
      {map.occupancyMode !== "" && <DataLine label={t("Occupancy mode")} value={map.occupancyMode} mono />}
      {map.observationFallback !== "" && <DataLine label={t("Occupancy fallback")} value={map.observationFallback} mono />}
      {map.evictionMode !== "" && <DataLine label={t("Eviction mode")} value={map.evictionMode} mono />}
      {map.allocationMode !== "" && <DataLine label={t("Allocation mode")} value={map.allocationMode} mono />}
      {map.occupancyReason !== "" && <DataLine label={t("Occupancy reason")} value={map.occupancyReason} mono />}
      {map.admissionCritical && <DataLine label={t("Admission critical")} value={t("Yes")} />}
      <DataLine
        label={t("Entries")}
        value={
          collected
            ? `${map.entries.toLocaleString(props.language)} / ${map.maxEntries.toLocaleString(props.language)}`
            : occupancyNotApplicable
              ? t("Not applicable")
              : t("Occupancy unavailable")
        }
        mono={map.supported}
      />
      {percent !== null && (
        <div className={styles.occupancy}>
          <div className={styles.occupancyBar} style={{ width: `${percent}%` }} />
          <span>{percent.toFixed(percent < 10 ? 1 : 0)}%</span>
        </div>
      )}
      {map.occupancyReason === "socket_lifetime_managed" && (
        <div className={styles.quiet}>{t("Socket-local storage is released with its socket; entry count cannot be enumerated.")}</div>
      )}
      {collected && map.entryBreakdown.length > 0 && (
        <details className={styles.counterDetails}>
          <summary>{t("Entry breakdown")}</summary>
          {map.entryBreakdown.map((count) => (
            <DataLine key={count.kind} label={count.kind} value={count.entries.toLocaleString(props.language)} mono />
          ))}
        </details>
      )}
      {map.error !== "" && !occupancyNotApplicable && (
        <div className={styles.warningInline}>{map.error}</div>
      )}
    </div>
  );
}

function OptionalTime(props: { label: string; value?: bigint }) {
  const { language } = useI18n();
  const milliseconds = unixMillis(props.value);
  return milliseconds === null ? null : (
    <DataLine label={props.label} value={formatDateTime(milliseconds, language)} />
  );
}

function stateLabel(state: string, t: Translate): string {
  switch (state) {
    case "normal":
      return t("Normal");
    case "waiting_for_interface":
      return t("Waiting for interface");
    case "recovering":
      return t("Recovering");
    case "needs_attention":
      return t("Needs attention");
    default:
      return t("Unknown state: {state}", { state });
  }
}

function formatCount(value: bigint, language: string): string {
  return value.toLocaleString(language);
}
