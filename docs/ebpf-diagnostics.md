# eBPF diagnostics

## Connect to sing-box

Use the `dev` branch of this dashboard with the `ebpf-inbound` branch of
sing-box. This revision expects **diagnostics schema 41**.

1. Clone with submodules or run `git submodule update --init --recursive`
   in a fresh checkout. Use the Node and pnpm versions in the CI workflow
   and `package.json`. Run the following from the dashboard root.

   ```sh
   pnpm install --frozen-lockfile
   pnpm generate
   pnpm build
   ```

2. Set `dashboard.enabled` to `true` on the sing-box API service. Set
   `dashboard.path` to the absolute path of the built `dist` directory
   containing `index.html`. The default archive points to upstream.
3. Open `/dashboard/` on that API listener, for example
   `http://127.0.0.1:9090/dashboard/`. Connect to the configured API
   address and use its secret if authentication is enabled. Keep secrets
   out of screenshots, logs and issue reports.

Check the same listener using `sing-box api ebpf --url http://127.0.0.1:9090`
with `BOX_API_SECRET` set when required. A supported schema with an empty
inbound list means no eBPF inbound was reported. A schema mismatch requires
matching server and dashboard revisions. Check the loaded assets and API
endpoint before interpreting diagnostics. Request deep inspection only
when investigating owned kernel resources. An ordinary snapshot may omit
occupancy.

## Updating the wire contract

From the dashboard root, compare with a sibling sing-box checkout without
modifying the vendored files:

```sh
pnpm exec python3 scripts/check-ebpf.py ../sing-box
```

The vendored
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
release observer is active. Display an unavailable reading as unknown.
Historical losses do not by themselves mean
that recovery is currently failing. Compare only samples from the same inbound
instance and source, preserving the existing lightweight/deep distinction.

## Verification

`src/api/ebpf.test.ts` includes protobuf fixtures for selection evidence, map
metadata, recovery loss distinctions and missing measurements. Run `pnpm test`,
`pnpm lint`, `pnpm lint:css`, `pnpm check:locales` and `pnpm build` after changing the schema or view.
Generated TypeScript bindings remain build outputs rather than checked-in
sources.

Self-bypass fallback history is recorded once in `selections["self.self_bypass"]`.
The TC health summary counts each missing flow, generation mismatch, missing
fragment and expired fragment once.

## UDP queue pressure

`queueDepth` counts packets. `queueByteCapacity` reports the current backlog threshold. It may
fall below queued bytes during memory pressure because existing packets are
retained and an empty session may still receive a packet within hard limits.

The hard limits remain 208 KiB per session and 32 MiB per service. The
backlog threshold per service is normally 32 MiB, 16 MiB under warning
pressure and zero under critical pressure. Sum independent services when
comparing the display with one service's threshold.

Before merging a change, exercise an empty response, an incompatible schema,
a failed release-loss sample, a changed source ID and an uncollected deep
snapshot. Compare the producer and benchmark fixtures using the
[shared integration checklist](https://github.com/CHIZI-0618/sing-ebpf/blob/dev/docs/integrations/sing-box.md#diagnostics).
