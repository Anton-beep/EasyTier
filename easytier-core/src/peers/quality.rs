use easytier_proto::{common::Flags, peer_rpc::RoutingQualityProfile};

/// Wire version of [`RoutingQualityProfile`] published with quality reports.
pub(crate) const ROUTING_QUALITY_PROFILE_VERSION: u32 = 1;

/// Minimum completed attempts before probe loss is reported instead of unknown.
pub(crate) const MIN_PROBE_ATTEMPTS_FOR_LOSS: u32 = 20;

/// Scoring profile for quality-first routing, resolved from instance flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct QualityProfile {
    pub weight: u32,
    pub hop_penalty: u32,
}

impl QualityProfile {
    /// Builds the profile from resolved flags (`Flags::defaults()` patched by
    /// configuration, never raw protobuf zero values). Disabled quality
    /// routing has no profile.
    pub(crate) fn from_flags(flags: &Flags) -> Option<Self> {
        flags.quality_first.then_some(Self {
            weight: flags.quality_loss_weight,
            hop_penalty: flags.quality_hop_penalty,
        })
    }

    /// Wire form of this profile, tagged with the current routing version.
    pub(crate) fn to_wire_profile(self) -> RoutingQualityProfile {
        RoutingQualityProfile {
            version: ROUTING_QUALITY_PROFILE_VERSION,
            weight: self.weight,
            hop_penalty: self.hop_penalty,
        }
    }

    /// Validated profile from a wire form: only the current version and
    /// the configured value ranges (weight 1-100, hop penalty 0-1,000)
    /// are accepted; anything else is not a usable profile.
    #[allow(dead_code)] // Remote profiles are validated by weighted routing.
    pub(crate) fn from_wire_profile(wire: &RoutingQualityProfile) -> Option<Self> {
        (wire.version == ROUTING_QUALITY_PROFILE_VERSION
            && (1..=100).contains(&wire.weight)
            && wire.hop_penalty <= 1000)
            .then_some(Self {
                weight: wire.weight,
                hop_penalty: wire.hop_penalty,
            })
    }

    /// `hop_penalty + rtt_ms + round_half_up(weight * loss_bps^2 / 10000)`.
    /// Absent loss adds no penalty. Wide arithmetic keeps a maximum RTT plus
    /// the maximum penalty from overflowing narrower types.
    pub(crate) fn score(self, rtt_ms: u32, loss_bps: Option<u32>) -> u64 {
        let loss_penalty = loss_bps
            .map(|bps| {
                let bps = u128::from(bps);
                let penalty = (u128::from(self.weight) * bps * bps + 5000) / 10000;
                u64::try_from(penalty).unwrap_or(u64::MAX)
            })
            .unwrap_or(0);
        u64::from(self.hop_penalty)
            .saturating_add(u64::from(rtt_ms))
            .saturating_add(loss_penalty)
    }
}

/// One coherent probe observation for a connection: average measured RTT and
/// probe loss over the most recent completed attempts, when measurable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LinkSample {
    pub rtt_us: u64,
    pub loss_bps: Option<u32>,
}

impl LinkSample {
    /// Builds a sample from window snapshots on the single recording task:
    /// latency `(count, sum_us)` and attempts `(count, failures)`. Without a
    /// measured RTT there is no sample; with fewer than
    /// [`MIN_PROBE_ATTEMPTS_FOR_LOSS`] attempts loss stays unknown.
    pub(crate) fn from_window_snapshots(latency: (u32, u32), attempts: (u32, u32)) -> Option<Self> {
        let (rtt_count, rtt_sum_us) = latency;
        if rtt_count == 0 {
            return None;
        }
        let (attempt_count, failures) = attempts;
        let loss_bps = (attempt_count >= MIN_PROBE_ATTEMPTS_FOR_LOSS).then(|| {
            // Nearest basis point, half up: round(failures * 10000 / attempts).
            let bps = (u64::from(failures) * 10_000 + u64::from(attempt_count) / 2)
                / u64::from(attempt_count);
            u32::try_from(bps).unwrap_or(u32::MAX)
        });
        Some(Self {
            rtt_us: u64::from(rtt_sum_us) / u64::from(rtt_count),
            loss_bps,
        })
    }

    /// Whole milliseconds for scoring, floored at 1 ms for a measured RTT.
    pub(crate) fn rtt_ms(&self) -> u32 {
        let rtt_ms = self.rtt_us / 1000;
        u32::try_from(rtt_ms.clamp(1, u64::from(u32::MAX))).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use easytier_proto::{common::Flags, peer_rpc::RoutingQualityProfile};

    use super::*;
    use crate::tunnel::stats::WindowLatency;

    #[test]
    fn quality_score_examples() {
        let profile = QualityProfile {
            weight: 2,
            hop_penalty: 5,
        };
        let scores: Vec<u64> = [0, 100, 400, 500, 1000]
            .into_iter()
            .map(|loss_bps| profile.score(10, Some(loss_bps)))
            .collect();
        assert_eq!(scores, [15, 17, 47, 65, 215]);

        // No measured loss means no loss penalty.
        assert_eq!(profile.score(10, None), 15);

        // W=2, b=50: 2 * 50^2 / 10000 = 0.5, which rounds half up to 1.
        assert_eq!(profile.score(10, Some(50)), 16);
        assert_eq!(
            QualityProfile {
                weight: 2,
                hop_penalty: 0,
            }
            .score(0, Some(50)),
            1
        );

        // W=100, H=0, b=10000: penalty is 1,000,000 added to i32::MAX ms
        // without overflowing 32-bit arithmetic.
        assert_eq!(
            QualityProfile {
                weight: 100,
                hop_penalty: 0,
            }
            .score(i32::MAX as u32, Some(10000)),
            i32::MAX as u64 + 1_000_000
        );

        // Resolved flags come from Flags::defaults(), not protobuf zeros.
        assert_eq!(QualityProfile::from_flags(&Flags::defaults()), None);
        let mut enabled = Flags::defaults();
        enabled.quality_first = true;
        assert_eq!(
            QualityProfile::from_flags(&enabled),
            Some(QualityProfile {
                weight: 2,
                hop_penalty: 5,
            })
        );
        let mut explicit = Flags::defaults();
        explicit.quality_first = true;
        explicit.quality_loss_weight = 100;
        explicit.quality_hop_penalty = 0;
        assert_eq!(
            QualityProfile::from_flags(&explicit),
            Some(QualityProfile {
                weight: 100,
                hop_penalty: 0,
            })
        );
    }

    #[test]
    fn quality_profile_wire_mapping() {
        let profile = QualityProfile {
            weight: 2,
            hop_penalty: 5,
        };
        let wire = profile.to_wire_profile();
        assert_eq!(
            wire,
            RoutingQualityProfile {
                version: 1,
                weight: 2,
                hop_penalty: 5,
            }
        );
        assert_eq!(QualityProfile::from_wire_profile(&wire), Some(profile));

        // Boundary values of the validated ranges round-trip.
        for wire in [
            RoutingQualityProfile {
                version: 1,
                weight: 1,
                hop_penalty: 0,
            },
            RoutingQualityProfile {
                version: 1,
                weight: 100,
                hop_penalty: 1000,
            },
        ] {
            assert_eq!(
                QualityProfile::from_wire_profile(&wire),
                Some(QualityProfile {
                    weight: wire.weight,
                    hop_penalty: wire.hop_penalty,
                })
            );
        }

        // Unsupported versions and out-of-range values are not profiles.
        for wire in [
            RoutingQualityProfile {
                version: 0,
                weight: 2,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 2,
                weight: 2,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 1,
                weight: 0,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 1,
                weight: 101,
                hop_penalty: 5,
            },
            RoutingQualityProfile {
                version: 1,
                weight: 2,
                hop_penalty: 1001,
            },
        ] {
            assert_eq!(QualityProfile::from_wire_profile(&wire), None);
        }
    }

    #[test]
    fn quality_probe_window() {
        let latency = WindowLatency::new(15);
        let loss_window = WindowLatency::new(100);
        let sample = |latency: &WindowLatency, loss_window: &WindowLatency| {
            LinkSample::from_window_snapshots(latency.snapshot(), loss_window.snapshot())
        };
        let record = |latency: &WindowLatency,
                      loss_window: &WindowLatency,
                      pong_rtt_us: Option<u32>,
                      failed: bool| {
            if let Some(rtt_us) = pong_rtt_us {
                latency.record_latency(rtt_us);
            }
            loss_window.record_latency(u32::from(failed));
        };

        // No measured RTT means no sample at all, however many attempts fail.
        for _ in 0..20 {
            record(&latency, &loss_window, None, true);
        }
        assert_eq!(sample(&latency, &loss_window), None);

        // Warm-up: measured RTT but fewer than 20 completed attempts leaves
        // loss unknown, not zero.
        let latency = WindowLatency::new(15);
        let loss_window = WindowLatency::new(100);
        record(&latency, &loss_window, Some(10_000), false);
        for _ in 0..18 {
            record(&latency, &loss_window, None, false);
        }
        assert_eq!(
            sample(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                loss_bps: None,
            })
        );

        // 1 failure in 20 attempts is 500 bps.
        record(&latency, &loss_window, None, true);
        assert_eq!(
            sample(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                loss_bps: Some(500),
            })
        );

        // 1 failure in 21 attempts rounds to the nearest basis point: 476.
        record(&latency, &loss_window, None, false);
        assert_eq!(
            sample(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                loss_bps: Some(476),
            })
        );

        // 1 failure in 100 attempts is 100 bps.
        for _ in 0..79 {
            record(&latency, &loss_window, None, false);
        }
        assert_eq!(
            sample(&latency, &loss_window),
            Some(LinkSample {
                rtt_us: 10_000,
                loss_bps: Some(100),
            })
        );

        // Once the failure is evicted from the most-recent-100 window, loss
        // is measured zero, which remains distinct from unknown above.
        for _ in 0..100 {
            record(&latency, &loss_window, None, false);
        }
        let recovered = sample(&latency, &loss_window);
        assert_eq!(
            recovered,
            Some(LinkSample {
                rtt_us: 10_000,
                loss_bps: Some(0),
            })
        );
        assert_eq!(recovered.unwrap().rtt_ms(), 10);
    }
}
