# eBPF diagnostics

The dashboard consumes sing-box diagnostics schema 40. The vendored
`proto/daemon/started_service.proto` imports `daemon/ebpf_diagnostics.proto`.
Run `pnpm generate:dev` with a sibling sing-box checkout on ebpf-inbound.
It copies the diagnostics file and compares both compiled descriptors for the
eBPF RPC and messages, leaving unrelated dashboard RPCs on the local baseline.
Update the service declaration explicitly if the RPC changes. CI checks the
same contract and version against one checkout of the producer branch.
Ordinary `pnpm generate` uses the two committed files offline.

## Backend selection

Only a selection with `verified: true` and a nonempty `selected` identifies a
working backend. Display the requested mechanism, preliminary probe, runtime
stage and fallback history separately. A successful helper probe is not a
successful object load or attachment. Per-interface selections describe the
installed TCX/clsact and raw-IP/Ethernet path. Do not infer a backend from
configuration, a kernel version, map names or log text.

## Map health

Map metadata comes from sing-ebpf through sing-box. It describes purpose,
lifecycle, occupancy observation and pressure thresholds. `non_observable` is
neutral; missing pressure is unavailable. A full managed cache or fixed policy
map must not be classified by raw occupancy percentage. Use the owner's
`pressure` result for health and retain deep-snapshot collection errors.
`kernel_count` is approximate during concurrent churn. When that optional
observation is unavailable or omitted, display `observationFallback` and the
bounded enumeration result instead of treating a missing count as an empty map.

## Recovery

Kernel event loss, userspace queue overflow, pending-deadline overflow, reader
failure and scan outcomes are independent counters. The kernel loss counter
requires `cgroupRingbufDropsKnown`. The daemon samples it on demand when the
release observer is active. Display an unavailable reading as unknown. Historical losses do not by themselves mean
that recovery is currently failing. Compare only samples from the same inbound
instance and source, preserving the existing lightweight/deep distinction.

## Verification

`src/api/ebpf.test.ts` includes protobuf fixtures for selection evidence, map
metadata, recovery loss distinctions and missing measurements. Run `pnpm test`,
`pnpm lint`, `pnpm lint:css` and `pnpm build` after changing the schema or view.
Generated TypeScript bindings remain build outputs rather than checked-in
sources.

## UDP queue pressure

`queueCapacity` is zero for byte-based queues. Show only the packet count in
that case. `queueByteCapacity` reports the current backlog threshold. It may
fall below queued bytes during memory pressure because existing packets are
retained and an empty session may still receive a packet within hard limits.
