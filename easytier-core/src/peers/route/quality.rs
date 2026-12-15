//! Quality-weighted edge observations and path costs.
//!
//! A quality edge score is `hop_penalty + RTT_ms + loss_penalty` (see
//! `QualityProfile::score`); points are not milliseconds or hops. Path
//! costs are ordered by `(avoid_count, total_points, hops, first_hop_id)`
//! with saturating sums, and ordinary points are never encoded into the
//! legacy avoidance sentinel.

use std::{collections::BTreeSet, ops::Add};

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

/// Effective quality-routing mode for one weighted rebuild.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum QualityMode {
    Disabled,
    Active,
    MissingMap,
    StaleMap,
    MissingProfile { blocking_peer_id: PeerId },
    UnsupportedProfile { blocking_peer_id: PeerId },
    MismatchedProfile { blocking_peer_id: PeerId },
}

impl QualityMode {
    pub(crate) fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    // Consumed by Task 8 diagnostics projection.
    #[allow(dead_code)]
    pub(crate) fn blocking_peer_id(self) -> Option<PeerId> {
        match self {
            Self::MissingProfile { blocking_peer_id }
            | Self::UnsupportedProfile { blocking_peer_id }
            | Self::MismatchedProfile { blocking_peer_id } => Some(blocking_peer_id),
            _ => None,
        }
    }
}

/// Domain agreement for one frozen snapshot: quality weights are active
/// only when every eligible source peer (plus the local peer) has a
/// current matching profile. The lowest blocking peer id is reported
/// deterministically. The local peer's own profile is the resolved
/// local one; a center row for the local peer that disagrees blocks.
pub(crate) fn evaluate_quality_mode(
    local_profile: Option<QualityProfile>,
    snapshot: Option<&MapSnapshot>,
    snapshot_status: QualitySnapshotStatus,
    my_peer_id: PeerId,
    eligible_source_ids: &BTreeSet<PeerId>,
) -> QualityMode {
    let Some(local_profile) = local_profile else {
        return QualityMode::Disabled;
    };
    let Some(snapshot) = snapshot else {
        return match snapshot_status {
            QualitySnapshotStatus::Stale => QualityMode::StaleMap,
            _ => QualityMode::MissingMap,
        };
    };
    let mut sources = eligible_source_ids.clone();
    sources.insert(my_peer_id);
    for src in sources {
        let row = snapshot.map().get(&src);
        if src == my_peer_id {
            let Some(row) = row else { continue };
            match row.quality_profile.as_ref() {
                None => {
                    return QualityMode::MissingProfile {
                        blocking_peer_id: src,
                    };
                }
                Some(wire) => match QualityProfile::from_wire_profile(wire) {
                    None => {
                        return QualityMode::UnsupportedProfile {
                            blocking_peer_id: src,
                        };
                    }
                    Some(profile) if profile != local_profile => {
                        return QualityMode::MismatchedProfile {
                            blocking_peer_id: src,
                        };
                    }
                    Some(_) => {}
                },
            }
            continue;
        }
        let Some(row) = row else {
            return QualityMode::MissingProfile {
                blocking_peer_id: src,
            };
        };
        let Some(wire) = row.quality_profile.as_ref() else {
            return QualityMode::MissingProfile {
                blocking_peer_id: src,
            };
        };
        match QualityProfile::from_wire_profile(wire) {
            None => {
                return QualityMode::UnsupportedProfile {
                    blocking_peer_id: src,
                };
            }
            Some(profile) if profile != local_profile => {
                return QualityMode::MismatchedProfile {
                    blocking_peer_id: src,
                };
            }
            Some(_) => {}
        }
    }
    QualityMode::Active
}

/// One directed edge's quality observation: points to charge, the RTT
/// (milliseconds) to accumulate along the path separately from points,
/// and whether that RTT is an estimate rather than measured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualityEdgeObservation {
    pub points: u64,
    pub rtt_ms: u64,
    pub estimated_rtt: bool,
}

fn estimated_observation(profile: QualityProfile) -> QualityEdgeObservation {
    QualityEdgeObservation {
        points: u64::from(profile.hop_penalty).saturating_add(ESTIMATED_RTT_MS),
        rtt_ms: ESTIMATED_RTT_MS,
        estimated_rtt: true,
    }
}

/// A usable directed sample: positive RTT that fits the legacy `i32`
/// millisecond export, and loss absent or within `0..=10_000` bps.
/// Out-of-range values make the whole observation unavailable so a
/// malformed remote report cannot manufacture a cheap route.
fn usable_sample(info: &DirectConnectedPeerInfo) -> Option<(u32, Option<u32>)> {
    let rtt_ms = u32::try_from(info.quality_rtt_ms?)
        .ok()
        .filter(|rtt| *rtt > 0)?;
    let loss_bps = match info.loss_rate_bps {
        Some(loss) if loss <= 10_000 => Some(loss),
        Some(_) => return None,
        None => None,
    };
    Some((rtt_ms, loss_bps))
}

/// Edge lookup from the frozen snapshot: the source's directed sample
/// wins; its unknown loss is charged as RTT + H and never borrows the
/// reverse loss alone. Only when the forward entry is absent is the
/// complete reverse sample (valid RTT and known loss) used. Without a
/// usable observation the edge costs `500 ms + H` and is estimated.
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
            Some((rtt_ms, loss_bps)) => QualityEdgeObservation {
                points: profile.score(rtt_ms, loss_bps),
                rtt_ms: u64::from(rtt_ms),
                estimated_rtt: false,
            },
            None => estimated_observation(profile),
        };
    }
    let reverse = map.get(&dst).and_then(|row| row.direct_peers.get(&src));
    match reverse.and_then(usable_sample) {
        Some((rtt_ms, Some(loss_bps))) => QualityEdgeObservation {
            points: profile.score(rtt_ms, Some(loss_bps)),
            rtt_ms: u64::from(rtt_ms),
            estimated_rtt: false,
        },
        _ => estimated_observation(profile),
    }
}

/// Weight of one quality-graph edge.
#[derive(Clone, Copy, Debug)]
pub(crate) struct QualityEdge {
    pub points: u64,
    pub rtt_ms: u64,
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
                            loss_rate_bps: loss,
                        },
                    )
                })
                .collect(),
            quality_profile: Some(profile(1, 2, 5)),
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
    }
}
