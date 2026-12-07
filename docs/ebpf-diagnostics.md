# eBPF diagnostics

The dashboard consumes sing-box diagnostics schema 38. Keep the source protobuf
in `proto/daemon/started_service.proto` synchronized with `sing-box/ebpf-inbound`.
Run `pnpm generate:dev` when developing both repositories locally. CI checks the
source contract against that branch and regenerates bindings before testing.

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
requires `cgroupRingbufDropsKnown`; before a watchdog sample or after a failed
read, display it as unavailable. Historical losses do not by themselves mean
that recovery is currently failing. Compare only samples from the same inbound
instance and source, preserving the existing lightweight/deep distinction.

## Verification

`src/api/ebpf.test.ts` includes protobuf fixtures for selection evidence, map
metadata, recovery loss distinctions and missing measurements. Run `pnpm test`,
`pnpm lint`, `pnpm lint:css` and `pnpm build` after changing the schema or view.
Generated TypeScript bindings remain build outputs rather than checked-in
sources.
