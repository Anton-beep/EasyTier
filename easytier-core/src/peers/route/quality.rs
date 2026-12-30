//! Quality-weighted edge observations and path costs.
//!
//! A quality edge score is `hop_penalty + tail_RTT_ms + loss_penalty` (see
//! `QualityProfile::score`), where tail_RTT is the slowest-decile average of
//! recent pongs and loss combines probe and round-trip transport estimates;
//! points are not milliseconds or hops. Every edge is priced with the
//! profile its source peer publishes in the shared peer-center map, never
//! with the evaluating peer's own settings, so all peers holding that map
//! compute the same cost for the same path. Path costs are ordered
//! by `(avoid_count, total_points, hops, first_hop_id)` with saturating
//! sums, and ordinary points are never encoded into the legacy avoidance
//! sentinel.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Add,
};

use crate::{
    config::PeerId,
    peers::{peer_center::quality_updates::MapSnapshot, quality::QualityProfile},
    proto::peer_rpc::DirectConnectedPeerInfo,
};

/// Provisional RTT charged when no usable quality observation exists.
/// Marked estimated; never a fabricated healthy sample.
pub(crate) const ESTIMATED_RTT_MS: u64 = 500;

/// Freshness of the cost calculator's frozen map snapshot, captured at
/// `begin_update` so graph building never re-reads the clock. Separates
/// a stale snapshot from one that was never received.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum QualitySnapshotStatus {
    #[default]
    Missing,
    Stale,
    Fresh,
}

/// Effective quality-routing mode for one weighted rebuild, or for one
/// destination: in an active domain, a destination reachable only
/// through a legacy relay reports why that relay cannot carry quality
/// traffic (`MissingProfile` or `UnsupportedProfile`) and names it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QualityMode {
    Disabled,
    Active,
    MissingMap,
    StaleMap,
    MissingProfile { blocking_peer_id: PeerId },
    UnsupportedProfile { blocking_peer_id: PeerId },
}

impl QualityMode {
    pub(crate) fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    pub(crate) fn blocking_peer_id(self) -> Option<PeerId> {
        match self {
            Self::MissingProfile { blocking_peer_id }
            | Self::UnsupportedProfile { blocking_peer_id } => Some(blocking_peer_id),
            _ => None,
        }
    }
}

/// Quality-capable transit subgraph for one frozen snapshot.
///
/// A quality path may transit only `capable` peers: those whose row in
/// the shared map carries a supported profile. Weights may differ from
/// peer to peer. Legacy peers (no row, no profile or an unsupported one)
/// can still terminate a quality path, because the last hop is measured
/// and priced by the capable peer before them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct QualityDomain {
    pub mode: QualityMode,
    /// Peers whose outgoing edges belong to the quality graph, with the
    /// published profile that prices those edges. Always contains the
    /// local peer when `mode` is active, empty otherwise.
    pub capable: BTreeMap<PeerId, QualityProfile>,
    /// Topology sources without a supported profile: destinations only,
    /// never transit for a quality path. The value is the mode reported
    /// by destinations that fall back because of that peer. Empty unless
    /// `mode` is active.
    pub legacy: BTreeMap<PeerId, QualityMode>,
}

impl QualityDomain {
    pub(crate) fn inactive(mode: QualityMode) -> Self {
        Self {
            mode,
            capable: BTreeMap::new(),
            legacy: BTreeMap::new(),
        }
    }
}

/// Classifies every topology source of one frozen snapshot.
///
/// A source publishing a supported profile relays quality traffic under
/// its own weights. One without a profile runs legacy code (or has
/// quality routing off), and one with an unsupported profile routes by
/// rules this build does not know, so both are excluded from transit.
/// The local peer is held to the same published row as everyone else
/// sees, not to its flags: without a supported row the others do not
/// treat it as a quality relay, so it must not act as one and the whole
/// domain is disabled.
pub(crate) fn evaluate_quality_domain(
    quality_first: bool,
    snapshot: Option<&MapSnapshot>,
    snapshot_status: QualitySnapshotStatus,
    my_peer_id: PeerId,
    source_ids: &BTreeSet<PeerId>,
) -> QualityDomain {
    if !quality_first {
        return QualityDomain::inactive(QualityMode::Disabled);
    }
    let Some(snapshot) = snapshot else {
        return QualityDomain::inactive(match snapshot_status {
            QualitySnapshotStatus::Stale => QualityMode::StaleMap,
            _ => QualityMode::MissingMap,
        });
    };
    let mut sources = source_ids.clone();
    sources.insert(my_peer_id);
    let (mut capable, mut legacy) = (BTreeMap::new(), BTreeMap::new());
    for src in sources {
        let wire = snapshot
            .map()
            .get(&src)
            .and_then(|row| row.quality_profile.as_ref());
        let reason = match wire.map(QualityProfile::from_wire_profile) {
            Some(Some(profile)) => {
                capable.insert(src, profile);
                continue;
            }
            Some(None) => QualityMode::UnsupportedProfile {
                blocking_peer_id: src,
            },
            None => QualityMode::MissingProfile {
                blocking_peer_id: src,
            },
        };
        if src == my_peer_id {
            return QualityDomain::inactive(reason);
        }
        legacy.insert(src, reason);
    }
    QualityDomain {
        mode: QualityMode::Active,
        capable,
        legacy,
    }
}

/// One directed edge's quality observation: points to charge, the RTT
/// (milliseconds) to accumulate along the path separately from points,
/// and whether that RTT is an estimate rather than measured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualityEdgeObservation {
    pub points: u64,
    pub rtt_ms: u64,
    pub avg_rtt_ms: u64,
    pub estimated_rtt: bool,
}

fn estimated_observation(profile: QualityProfile) -> QualityEdgeObservation {
    QualityEdgeObservation {
        points: u64::from(profile.hop_penalty).saturating_add(ESTIMATED_RTT_MS),
        rtt_ms: ESTIMATED_RTT_MS,
        avg_rtt_ms: ESTIMATED_RTT_MS,
        estimated_rtt: true,
    }
}

/// A usable directed sample: positive RTT that fits the legacy `i32`
/// millisecond export, and loss absent or within `0..=10_000` bps.
/// Out-of-range values make the whole observation unavailable so a
/// malformed remote report cannot manufacture a cheap route.
fn usable_sample(info: &DirectConnectedPeerInfo) -> Option<(u32, u32, Option<u32>)> {
    let rtt_ms = u32::try_from(info.quality_rtt_ms?)
        .ok()
        .filter(|rtt| *rtt > 0)?;
    let avg_rtt_ms = info
        .quality_avg_rtt_ms
        .and_then(|avg| u32::try_from(avg).ok())
        .filter(|avg| *avg > 0)
        .unwrap_or(rtt_ms);
    let loss_bps = match info.loss_rate_bps {
        Some(loss) if loss <= 10_000 => Some(loss),
        Some(_) => return None,
        None => None,
    };
    Some((rtt_ms, avg_rtt_ms, loss_bps))
}

/// Edge lookup from the frozen snapshot: the source's directed sample
/// wins; its unknown loss is charged as RTT + H and never borrows the
/// reverse loss alone. Only when the forward entry is absent is the
/// complete reverse sample (valid RTT and known loss) used. Without a
/// usable observation the edge costs `500 ms + H` and is estimated.
/// `profile` is the source's published profile in every case, including
/// when the sample comes from the destination's row.
pub(crate) fn quality_edge_observation(
    profile: QualityProfile,
    snapshot: &MapSnapshot,
    src: PeerId,
    dst: PeerId,
) -> QualityEdgeObservation {
    let map = snapshot.map();
    let forward = map.get(&src).and_then(|row| row.direct_peers.get(&dst));
    if let Some(info) = forward {
        return match usable_sample(info) {
            Some((rtt_ms, avg_rtt_ms, loss_bps)) => QualityEdgeObservation {
                points: profile.score(rtt_ms, loss_bps),
                rtt_ms: u64::from(rtt_ms),
                avg_rtt_ms: u64::from(avg_rtt_ms),
                estimated_rtt: false,
            },
            None => estimated_observation(profile),
        };
    }
    let reverse = map.get(&dst).and_then(|row| row.direct_peers.get(&src));
    match reverse.and_then(usable_sample) {
        Some((rtt_ms, avg_rtt_ms, Some(loss_bps))) => QualityEdgeObservation {
            points: profile.score(rtt_ms, Some(loss_bps)),
            rtt_ms: u64::from(rtt_ms),
            avg_rtt_ms: u64::from(avg_rtt_ms),
            estimated_rtt: false,
        },
        _ => estimated_observation(profile),
    }
}

/// Weight of one quality-graph edge.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QualityEdge {
    pub points: u64,
    pub avg_rtt_ms: u64,
    pub estimated_rtt: bool,
    pub avoid_relay: bool,
    pub dst_peer_id: PeerId,
}

/// Additive quality path cost ordered by
/// `(avoid_count, total_points, hops, first_hop_id)`. The first-hop
/// component is carried only by the edge leaving the start node, so a
/// path total names its first hop; avoidance stays a separate leading
/// term independent of accumulated points.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct QualityPathCost {
    pub avoid_count: u64,
    pub points: u64,
    pub hops: u64,
    pub first_hop_id: u64,
}

impl QualityPathCost {
    pub(crate) fn for_edge(edge: &QualityEdge, is_first_hop: bool) -> Self {
        Self {
            avoid_count: u64::from(edge.avoid_relay),
            points: edge.points,
            hops: 1,
            first_hop_id: if is_first_hop {
                u64::from(edge.dst_peer_id)
            } else {
                0
            },
        }
    }
}

impl Add for QualityPathCost {
    type Output = Self;

    fn add(self, rhs: Self) -> Self {
        Self {
            avoid_count: self.avoid_count.saturating_add(rhs.avoid_count),
            points: self.points.saturating_add(rhs.points),
            hops: self.hops.saturating_add(rhs.hops),
            first_hop_id: self.first_hop_id.saturating_add(rhs.first_hop_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::peer_center::quality_updates::MapSnapshot;
    use crate::config::PeerId;
    use crate::peers::quality::QualityProfile;
    use crate::proto::peer_rpc::{
        DirectConnectedPeerInfo, GetGlobalPeerMapResponse, PeerInfoForGlobalMap,
        RoutingQualityProfile,
    };
    use std::collections::BTreeMap;
    use std::time::Instant;

    fn profile(wire_version: u32, weight: u32, hop_penalty: u32) -> RoutingQualityProfile {
        RoutingQualityProfile {
            version: wire_version,
            weight,
            hop_penalty,
        }
    }

    fn row(entries: &[(PeerId, Option<i32>, Option<u32>)]) -> PeerInfoForGlobalMap {
        PeerInfoForGlobalMap {
            direct_peers: entries
                .iter()
                .map(|&(peer, rtt, loss)| {
                    (
                        peer,
                        DirectConnectedPeerInfo {
                            latency_ms: rtt.unwrap_or(0),
                            quality_rtt_ms: rtt,
                            quality_avg_rtt_ms: None,
                            loss_rate_bps: loss,
                        },
                    )
                })
                .collect(),
            quality_profile: Some(profile(
                crate::peers::quality::ROUTING_QUALITY_PROFILE_VERSION,
                2,
                5,
            )),
        }
    }

    fn snapshot(rows: &[(PeerId, PeerInfoForGlobalMap)]) -> MapSnapshot {
        let mut snap = MapSnapshot::new();
        let now = Instant::now();
        assert!(snap.observe_center(1, now));
        let resp = GetGlobalPeerMapResponse {
            global_peer_map: rows.iter().cloned().collect::<BTreeMap<_, _>>(),
            digest: Some(42),
        };
        assert!(snap.apply_response(1, &resp, now));
        snap
    }

    #[test]
    fn quality_direction() {
        let local = QualityProfile {
            weight: 2,
            hop_penalty: 5,
        };
        let obs = |snap: &MapSnapshot, src: PeerId, dst: PeerId| {
            super::quality_edge_observation(local, snap, src, dst)
        };

        // Forward entry exists with unknown loss: RTT + H only, never
        // borrow the reverse loss (even a 100% reverse loss).
        let snap = snapshot(&[
            (1, row(&[(2, Some(10), None)])),
            (2, row(&[(1, Some(10), Some(10_000))])),
        ]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (15, 10, false));

        // Forward entry absent: use the complete reverse sample.
        let snap = snapshot(&[(2, row(&[(1, Some(20), Some(0))]))]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (25, 20, false));

        // Forward absent and reverse sample incomplete (loss unknown):
        // provisional 500 ms + H, marked estimated.
        let snap = snapshot(&[(2, row(&[(1, Some(20), None)]))]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (505, 500, true));

        // No usable observation at all: 500 + H, estimated.
        let snap = snapshot(&[]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (505, 500, true));

        // Invalid forward RTT (zero, missing, or oversized) must not
        // become an artificially cheap route.
        for rtt in [Some(0), None, Some(-1)] {
            let snap = snapshot(&[
                (1, row(&[(2, rtt, Some(0))])),
                (2, row(&[(1, Some(20), Some(0))])),
            ]);
            let o = obs(&snap, 1, 2);
            assert_eq!(
                (o.points, o.rtt_ms, o.estimated_rtt),
                (505, 500, true),
                "rtt={rtt:?}"
            );
        }

        // Invalid forward loss makes the whole observation unavailable.
        let snap = snapshot(&[(1, row(&[(2, Some(10), Some(10_001))]))]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (505, 500, true));

        // Measured 100% loss is usable and expensive, not estimated.
        let snap = snapshot(&[(1, row(&[(2, Some(10), Some(10_000))]))]);
        let o = obs(&snap, 1, 2);
        assert_eq!((o.points, o.rtt_ms, o.estimated_rtt), (20_015, 10, false));

        // Path-latency display uses the reported average, while score still
        // uses the tail RTT.
        let mut display_row = row(&[(2, Some(10), Some(0))]);
        display_row
            .direct_peers
            .get_mut(&2)
            .unwrap()
            .quality_avg_rtt_ms = Some(5);
        let snap = snapshot(&[(1, display_row)]);
        let o = obs(&snap, 1, 2);
        assert_eq!(
            (o.points, o.rtt_ms, o.avg_rtt_ms, o.estimated_rtt),
            (15, 10, 5, false)
        );
    }
}
