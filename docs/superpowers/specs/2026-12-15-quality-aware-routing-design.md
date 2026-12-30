# Quality-aware routing with a quadratic loss penalty

**Status:** Draft for review · **Date:** 2026-12-15 · **Baseline:** `main` at `bee71e36`

**Selected approach:** penalize sustained probe loss quadratically on each link. The opt-in mode, defaults, timing and compatibility rules below are proposals, not existing EasyTier settings.

## What should change

A direct link can deliver successful pongs in 10 ms while failing 10% of its probes. Today it beats a healthy two-hop route of 20 ms per hop under both routing policies. With quality-first routing enabled, traffic should use the relay, return to the direct link after recovery, and still use the direct link if the relay disappears. A high score is not a disconnection request.

The same rule should choose between parallel connections to a single neighbor. A fast but unreliable tunnel should not attract new flows or make the neighbor look cheaper than the tunnel actually selected.

This feature ranks eligible paths. It does not change peer discovery, relay permissions, topology advertisements, liveness or disconnect rules. It does not estimate application throughput, measure one-way loss, migrate healthy active flow bindings, or introduce a new probing protocol.

## Approaches considered

| Approach | Result for 10 ms RTT and 10% failed probes, before any hop charge | Trade-off |
| --- | ---: | --- |
| Linear, 10 points per percentage point | 110 | Simple, but the first percentage point costs as much as the tenth. |
| **Quadratic, 2 points times percentage points squared** | **210** | Small penalty for occasional misses; strong preference for alternatives under sustained loss. Chosen for this fork. |
| RTT divided by probe success probability | 11.1 | Models repeated attempts under simplifying assumptions but still prefers this link over a clean 40 ms alternative. |

Dijkstra can sum all three metrics. The quadratic score intentionally penalizes one bad link more than several mildly lossy links. It is not a probability or a prediction of end-to-end delay.

## Operator contract

Proposed instance configuration, with equivalent CLI flags `--quality-first`, `--quality-loss-weight` and `--quality-hop-penalty`:

```toml
[flags]
quality_first = true
quality_loss_weight = 2
quality_hop_penalty = 5
```

- `quality_first` defaults to `false`. With it off, retain current hop-first routing, latency-first routing, connection selection, reporting frequency and probe cadence. Do not silently change existing `latency_first` deployments.
- When enabled, quality-first takes precedence over `latency_first` for traffic that can use weighted forwarding. If quality routing is unavailable, use latency-first, even if `latency_first` was not set. Disabling quality-first restores the configured legacy policy.
- `p2p_only` takes precedence: no new relay paths. Local ranking of parallel direct connections can still use quality. Preserve all existing relay restrictions, including avoidance, suppression and credential checks.
- Weight is an integer from 1 to 100; hop penalty is an integer from 0 to 1,000. Reject invalid settings rather than wrapping. Zero hop penalty gives the pure quadratic approach. Use the existing flag schema and config round-trip paths; no new GUI controls are required.
- Quality-first peers may use different weights and hop penalties and still relay for each other. A peer's settings price only its **own outgoing links**, and they do so for everybody: every peer scores the edge `src -> dst` with the profile `src` publishes. Consequences for the operator:
  - A peer cannot impose its strictness on links further along a path. A high loss weight makes it avoid its own lossy links, not a relay's lossy next link.
  - A high hop penalty makes other peers avoid relaying through this peer. It does not change this peer's own choice of first hop, because it is added to all of its links equally. The relative checks on its own links (switching between parallel tunnels, early quality reports) count at most 5 points of it, the default, so a high value does not slow down its reaction to a bad link.
  - A low weight and hop penalty make this peer's links look cheap and attract relay traffic.
- Peers without quality-first can stay in the network as endpoints. Expose whether quality routing is active or falling back, and why.

## Scoring and measurement

For each directed edge, use the measured round-trip latency and failed-probe fraction of **one connection**. Express loss on the wire in basis points (`100` = 1%, `10,000` = 100%). For weight `W` and hop penalty `H` published by the edge's source, and loss `b`:

```text
loss_penalty = round_half_up(W × b² / 10,000)
edge_score   = H + RTT_ms + loss_penalty
path_score   = sum(edge_score for each edge)
```

Use integer arithmetic with wide intermediates and checked or saturating path sums on all targets. Use the existing whole-millisecond RTT conversion with a minimum of 1 ms for measured links. Keep sub-millisecond RTT as a local tie-breaker. Never turn an unmeasured zero RTT into a competitive 1 ms quality sample. Reject out-of-range loss and nonpositive advertised RTT as unavailable measurements. Keep the existing avoid-relay priority separate from ordinary scores; a long path or an extreme report must not manufacture or cancel that priority.

Example with `W = 2`, `H = 5` on every peer. The clean relay costs `25 + 25 = 50` throughout:

| Direct RTT | Direct probe loss | Loss penalty | Direct score | Preferred path after convergence |
| ---: | ---: | ---: | ---: | --- |
| 10 ms | 0% | 0 | 15 | Direct |
| 10 ms | 1% | 2 | 17 | Direct |
| 10 ms | 4% | 32 | 47 | Direct |
| 10 ms | 5% | 50 | 65 | Relay |
| 10 ms | 10% | 200 | 215 | Relay |

### What counts as loss

Reuse `peers/conn/peer_conn_ping.rs` under `easytier-core/src/`. Count each completed ping-pong attempt once, using the existing success/failure classification. A qualifying liveness echo proves reachability but supplies no RTT. Only a matching pong updates RTT. Five consecutive failures still trigger the existing closure behavior independently of scoring.

Use the most recent 100 completed attempts on that connection. Derive basis points from failure and sample counts before truncation to the existing whole-percent display statistic. Reset on a new connection. Require a measured RTT and at least 20 attempts before applying a loss penalty. Until then use RTT-only scoring for measured connections and report loss as unknown, not zero. Preserve existing startup ordering for connections without an RTT. This warm-up favors a newly measured tunnel temporarily; test it explicitly.

The window smooths individual samples. Keep outstanding probes bounded as today. In quality mode, use the existing fast-ping mechanism for active peers even with one connection, and continue fast sampling on a penalized, displaced link until its loss window clears. Return healthy idle links to normal adaptive probing. No fixed wall-clock detection guarantee follows from a sample window: probe timeouts, backoff and an idle link all affect it. A reliable transport may mask underlay loss through retransmission. Diagnostics must say **probe loss**, not application packet loss.

## Selecting and advertising a connection

`peers/conn/peer.rs` currently caches a default connection and separately binds flows to connections. `peers/conn/peer_map.rs::direct_peer_info` independently reports minimum RTT. In quality mode:

1. Rank open, measured candidates by the edge score. On equal score prefer lower raw RTT, then a stable connection ID. Use the existing unmeasured fallback only when no measured candidate exists.
2. Reevaluate at the existing five-second maintenance interval. Keep a live incumbent unless the same challenger is at least 10% cheaper at two consecutive evaluations, counting at most 5 points of the hop penalty. A measured candidate supersedes an unmeasured incumbent immediately. Closure bypasses the hold and triggers immediate reselection. Do not clear the incumbent before comparing it.
3. Use the selected default for new bindings and unbound traffic. Preserve active flow buckets until idle expiry or closure; a change of network next hop is independent of this local binding. Continuous flows may therefore stay on a degraded parallel tunnel. Forced migration and its reordering cost are deferred.
4. Publish one coherent snapshot of the selected default's RTT and loss, including for an idle peer with no recent send. Never combine one tunnel's minimum RTT with another's loss. Reuse this selection rather than running a second, independent election during reporting.

## Distributing quality without changing legacy latency

Extend `easytier-proto/proto/peer_rpc.proto` additively. Keep `DirectConnectedPeerInfo.latency_ms` as the legacy minimum latency. Add optional `quality_rtt_ms` and `loss_rate_bps` for the selected connection. Add an optional profile to `PeerInfoForGlobalMap` containing the scoring version, weight and hop penalty. Publish the profile only when enabled. Absent fields must decode successfully; absent loss differs from measured zero. A missing quality RTT means no usable quality sample for that edge.

- In `peers/peer_center/server.rs`, include field presence, profile and both quality metrics in the global digest. Preserve deterministic ordering. A loss-only change must invalidate a matching client digest. Keep existing report expiry.
- In `peers/peer_center/instance.rs`, retain topology and center-change reports and the normal 60-second refresh. At the existing five-second report check, also compare against the **last successfully reported** quality snapshot. Report changes of profile or measurement availability, or an edge score change of at least `max(2 points, 10% of the last reported score)`, again counting at most 5 points of the hop penalty, sustained for two checks in the same direction. Coalesce all changed edges into one report. A failed RPC must not advance the baseline. The periodic refresh carries smaller changes.
- Keep the existing 15-second global map fetch interval. With successful RPCs, a sustained material change should reach a fetching peer within about 25 seconds **after the local score has changed**, plus RPC and rebuild time. This excludes probe sampling and any connection-switch hold. Confirm under controlled time; do not promise 25-second impairment detection.
- A successful unchanged-digest response confirms freshness. After 180 seconds without a successful map response, stop using cached quality, expose a stale-map reason and request a full refresh. Rebuild on entering or leaving fallback, not just on a new topology version.

## Routing and compatibility

Use the existing weighted forwarding path rather than allocating another packet flag. `packet/mod.rs` already uses all flag bits and the reserved byte carries liveness tokens. The existing latency-first bit requests weighted forwarding; it is not a per-packet choice between two different weighted metrics.

**Quality-capable transit subgraph:** Quality routing runs in a partially upgraded network. For a given topology and quality map, classify every peer contributing outgoing edges:

| Peer's published profile | Role |
| --- | --- |
| Current version, valid weight and hop penalty (any values) | Capable: may relay quality traffic. Its outgoing edges are priced with this profile. |
| None, or no row at all (old version, or quality-first off) | Legacy: may be the destination of a quality path, never transit. |
| Unsupported version, or weight or hop penalty out of range | Same as legacy, but reported as `unsupported-profile`. |

The local peer must itself have a supported row in the map, otherwise its whole table falls back: other peers do not treat it as a relay, so it must not act as one. This also covers a missing or stale map. Local flags only switch quality routing on or off; after a weight change the peer keeps routing by its previously published profile until the new one is in the map. The quality graph contains only edges leaving capable peers. The last hop to a legacy peer is measured by the capable peer before it, so new-to-old paths are loss-aware end to end.

Two kinds of destination keep legacy latency routing while the rest of the table uses quality: those reachable only through a legacy relay, and those where every quality path crosses more avoided relays than some legacy path (avoidance outranks quality). Each reports the first legacy relay on its path as the blocking peer, with `missing-profile` or `unsupported-profile` depending on that relay.

**Loop freedom with different weights:** The cost of an edge depends only on the shared map, never on who evaluates it. All peers therefore agree on every path's cost, and each next hop's remaining cost is exactly its predecessor's minus the edge just used. If peers priced whole paths with their own weights instead, two relays could each consider the other the cheaper way and bounce packets between them.

**Loop freedom in a mixed network:** Under a common snapshot, if a peer has a quality path to a destination, so does its next hop, with a strictly lower remaining cost; both exclusions above preserve this. A packet that reaches a quality path therefore stays on one until delivery. Before that, all peers, old and new, follow the same strictly decreasing legacy latency cost.

**Profile version:** Per-source pricing is profile version 2. Version 1 builds require uniform weights and use latency-first for every destination on a mismatch. A version 2 peer that counted such a peer as a quality relay could exchange packets with it in a loop. With the new version number both sides see the other's profile as unsupported: version 2 peers never use version 1 peers as transit, and version 1 peers route latency-first throughout, like legacy peers. This supersedes the earlier decision to stay at version 1 for partial rollouts.

**Trade-offs:** A quality path wins even if a legacy relay offers a faster route, because deviating per destination would break the argument above. A new peer whose neighbors are all old therefore uses its direct links, however slow or lossy. Upgrade well-connected relays first; while versions 1 and 2 are mixed, the remaining version 1 peers lose quality routing altogether. Preferences are not end-to-end: a peer that wants to avoid a relay's lossy next link depends on that relay's own weights to make the link expensive. Published weights are trusted like published RTT and loss, so a peer can attract traffic by advertising low values.

**Old-origin traffic:** It is not rewritten. Old peers choose their own first hop by legacy policy. A packet they mark latency-first uses the quality table once it reaches a capable peer; an unmarked one stays least-hop throughout.

**Peer center:** The elected center is the lowest peer id, which may be an old peer that strips quality fields. Quality-first peers advertise `quality_peer_center` in their feature flags, which old peers relay unchanged. When the elected center does not advertise it, quality-first peers additionally report to and fetch from the lowest-id peer that does. Legacy latency still comes from the common center, so fallback costs stay identical on old and new peers. No extra center is used once the elected one is capable, or with quality-first off.

**Edge lookup:** Use the source's directed quality sample. If that entry exists but loss is unknown, apply no loss penalty; never borrow just the reverse loss. If the forward entry is absent, use the complete reverse sample when available. Without a usable quality RTT, use a provisional 500 ms plus the hop charge, not a fabricated healthy 1 ms sample. Do not create edges from peer-center data. Eligibility comes solely from the existing OSPF topology.

**Path selection:** In `peers/route/peer_ospf_route.rs`, leave the shortest-hop table and its latency tie-break unchanged. Build the weighted table from one immutable snapshot using the existing shortest-path algorithm. Among equal quality scores prefer fewer hops, then a stable next-hop peer ID. Apply stability controls to the published metrics, not independent per-destination holds at each router. Under a common snapshot, each selected next hop must strictly reduce the remaining positive path cost. During convergence snapshots can differ; retain the existing forwarding counter, downgrade and drop safeguards.

**Forwarding:** Apply the effective weighted policy consistently to locally originated data, gateway/proxy traffic and relay session setup and replies. `peers/peer_manager.rs::send_msg_internal` must consult the weighted next hop before taking the direct shortcut, even when a live direct connection exists. Preserve direct fallback when an elected gateway is unavailable and direct delivery is permitted. Do not relax existing forwarding limits or force control traffic that explicitly requests least-hop onto a weighted route.

**Observability:** Keep hop counts and `path_latency` fields in their existing units. Accumulate unpenalized RTT along the selected path separately from score; mark estimates or missing RTT as such. Expose the effective policy, fallback reason, selected next hop, weighted score and link RTT/probe-loss inputs through route and peer diagnostics. The CLI must let an operator explain why a 40 ms relay beat a 10 ms direct link. Do not label cost points as milliseconds or display unknown loss as measured zero.

## Acceptance criteria

- **Arithmetic:** Reproduce the table above, fractional basis-point conversion, half-up rounding, zero hop charge, maximum valid settings and 100% loss without overflow. Invalid remote values cannot produce a negative or artificially cheap edge. A high score alone never removes the only eligible route.
- **Probe lifecycle:** Exercise 19 versus 20 samples, window rollover, liveness echoes, failed probes, reconnection, recovery while displaced and unchanged five-failure closure. Verify idle healthy peers return to adaptive probing.
- **Three-peer forwarding:** With both direct and relayed paths open, inject the example measurements. Verify actual data and relay handshakes traverse the relay at 10% loss, direct delivery resumes after recovery, and removing the relay restores direct delivery even while loss remains. Verify both legacy policies with quality disabled.
- **Remote bottleneck:** In a diamond topology change only the remote second edge's loss. Verify digest, fetch, route rebuild and delivered next hop change without a peer membership or RTT change. Reverse asymmetry must not corrupt a known forward observation.
- **Parallel tunnels:** Verify selection and reporting use the same connection. A single better evaluation must not switch the default; sustained improvement must. Check active bindings, new flows, closure and startup with no measured RTT.
- **Stability and timing:** With controlled time, exercise alternating small changes, coalescing, RPC failure/retry, unchanged digests, stale-map fallback and recovery. Confirm no extra quality reports or probe increases with the feature off.
- **Interoperability and safety:** Exercise an old center, legacy destinations and relays, randomized mixed meshes with different weights and without loops, absent fields, unsupported profiles, weight changes not yet in the map, `p2p_only`, avoided and suppressed relays, direct fallback, existing forwarding limits, and unchanged liveness tokens. Verify consistent next hops after convergence and truthful latency/score diagnostics.

Before changing defaults, compare controlled loss and recovery runs against legacy latency-first using delivered traffic, path changes, probe overhead and convergence time. The coefficients and thresholds above are starting values, not measured optima.
