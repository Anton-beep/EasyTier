use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    quality::{LinkSample, QualityProfile},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowKey, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

const RECOVERY_HEALTHY_TICKS: u32 = 6;
const FAR_WORSE_RECOVERY_RATIO: u64 = 2;
const FAR_WORSE_RECOVERY_DELTA: u64 = 100;

/// One stalled probe may be a blip; two or more within one probation
/// episode corroborate an ongoing stall and switch scoring to the
/// evidenced worst RTT.
const MIN_STALL_EVENTS_FOR_EVIDENCE_SCORE: u32 = 2;

/// Per-connection recovery probation: completed healthy maintenance
/// ticks since the last stall, and stall events since the episode began.
#[derive(Default)]
struct RecoveryProbation {
    healthy_ticks: u32,
    stall_events: u32,
}

/// Quality hold state guarded by `Peer::default_conn_update_lock`, the
/// existing selection lock.
#[derive(Default)]
struct QualitySelectionState {
    incumbent_id: Option<PeerConnId>,
    pending_challenger_id: Option<PeerConnId>,
    pending_streak: u32,
    recovering: BTreeMap<PeerConnId, RecoveryProbation>,
    stall_epochs: BTreeMap<PeerConnId, u64>,
}

#[derive(Clone)]
struct RankedMeasuredConn {
    conn: ArcPeerConn,
    sample: LinkSample,
    score: u64,
}

fn ranked_key(ranked: &RankedMeasuredConn) -> (u64, u64, PeerConnId) {
    (
        ranked.score,
        ranked.sample.rtt_us,
        ranked.conn.get_conn_id(),
    )
}

/// Rank live connections for quality mode: measured links by
/// `(score, raw RTT, UUID)` first, then the legacy unmeasured startup
/// classes (with the UUID as a stable final tie-break). Recovering links
/// are returned only in the all-measured fallback used when no eligible
/// measured link remains.
fn rank_quality_conns(
    conns: &ConnMap,
    profile: QualityProfile,
    recovering: &BTreeMap<PeerConnId, RecoveryProbation>,
) -> (
    Option<RankedMeasuredConn>,
    Option<RankedMeasuredConn>,
    Option<ArcPeerConn>,
) {
    let mut best_measured: Option<RankedMeasuredConn> = None;
    let mut best_measured_any: Option<RankedMeasuredConn> = None;
    let mut best_unmeasured: Option<(u8, PeerConnId, ArcPeerConn)> = None;
    for entry in conns.iter() {
        let conn = entry.value();
        if conn.is_closed() {
            continue;
        }
        match conn.quality_sample() {
            Some(sample) => {
                let ranked = RankedMeasuredConn {
                    conn: conn.clone(),
                    sample,
                    score: profile.score(sample.rtt_ms(), sample.loss_bps),
                };
                let key = ranked_key(&ranked);
                if best_measured_any
                    .as_ref()
                    .is_none_or(|best| key < ranked_key(best))
                {
                    best_measured_any = Some(ranked.clone());
                }
                if !recovering.contains_key(&conn.get_conn_id())
                    && best_measured
                        .as_ref()
                        .is_none_or(|best| key < ranked_key(best))
                {
                    best_measured = Some(ranked);
                }
            }
            None => {
                let key = (conn_selection_key(conn).0, conn.get_conn_id());
                let better = match &best_unmeasured {
                    None => true,
                    Some(best) => key < (best.0, best.1),
                };
                if better {
                    best_unmeasured = Some((key.0, key.1, conn.clone()));
                }
            }
        }
    }
    (
        best_measured,
        best_measured_any,
        best_unmeasured.map(|(_, _, conn)| conn),
    )
}

fn update_recovery_state(state: &mut QualitySelectionState, conns: &ConnMap) {
    state.recovering.retain(|conn_id, _| {
        conns
            .get(conn_id)
            .is_some_and(|conn| !conn.value().is_closed())
    });
    state.stall_epochs.retain(|conn_id, _| {
        conns
            .get(conn_id)
            .is_some_and(|conn| !conn.value().is_closed())
    });
    let mut cleared = Vec::new();
    for entry in conns.iter() {
        let conn = entry.value();
        if conn.is_closed() {
            continue;
        }
        let conn_id = *entry.key();
        let epoch = conn.stall_epoch();
        let previous = state.stall_epochs.insert(conn_id, epoch);
        // Count every stall since the last tick, not just that one
        // happened: bursts between ticks must corroborate the same way.
        let new_stalls = previous.map_or(epoch, |prev| epoch.wrapping_sub(prev));
        if new_stalls > 0 {
            let probation = state.recovering.entry(conn_id).or_default();
            probation.stall_events = probation
                .stall_events
                .saturating_add(u32::try_from(new_stalls).unwrap_or(u32::MAX));
            probation.healthy_ticks = 0;
            conn.set_on_hold(true);
            continue;
        }
        if conn.quality_sample().is_some()
            && let Some(probation) = state.recovering.get_mut(&conn_id)
        {
            probation.healthy_ticks = probation.healthy_ticks.saturating_add(1);
            if probation.healthy_ticks >= RECOVERY_HEALTHY_TICKS {
                cleared.push(conn_id);
            }
        }
    }
    for conn_id in cleared {
        state.recovering.remove(&conn_id);
        if let Some(conn) = conns.get(&conn_id) {
            conn.value().set_on_hold(false);
            conn.value().clear_stall_evidence();
        }
    }
}

fn is_far_worse(worse_score: u64, better_score: u64) -> bool {
    worse_score >= better_score.saturating_mul(FAR_WORSE_RECOVERY_RATIO)
        && worse_score >= better_score.saturating_add(FAR_WORSE_RECOVERY_DELTA)
}

/// Score for a link on recovery probation. A hard stall times out probes,
/// so the published sample keeps its pre-stall RTT until pongs return; once
/// the episode corroborates an ongoing stall, score the link by the worst
/// RTT its stalled probes evidenced instead of the stale sample. A single
/// blip that recovers keeps the published score.
fn recovering_conn_score(
    conn: &PeerConn,
    sample: &LinkSample,
    probation: &RecoveryProbation,
    profile: QualityProfile,
) -> u64 {
    let evidence_us = u64::from(conn.stall_evidence_us());
    if probation.stall_events < MIN_STALL_EVENTS_FOR_EVIDENCE_SCORE || evidence_us <= sample.rtt_us
    {
        return profile.score(sample.rtt_ms(), sample.loss_bps);
    }
    let evidenced = LinkSample {
        rtt_us: evidence_us,
        avg_rtt_us: sample.avg_rtt_us,
        loss_bps: sample.loss_bps,
    };
    profile.score(evidenced.rtt_ms(), evidenced.loss_bps)
}

fn select_challenger(
    incumbent_id: PeerConnId,
    incumbent_score: u64,
    incumbent_recovering: bool,
    best_eligible: Option<RankedMeasuredConn>,
    best_any: Option<RankedMeasuredConn>,
    recovering: &BTreeMap<PeerConnId, RecoveryProbation>,
    profile: QualityProfile,
) -> Option<RankedMeasuredConn> {
    if let Some(any) = best_any.filter(|best| best.conn.get_conn_id() != incumbent_id) {
        let challenger_probation = recovering.get(&any.conn.get_conn_id());
        // The far-worse escape must judge a recovering challenger by its
        // stall evidence too, or it pulls traffic back onto a link whose
        // probes are still stalling.
        let challenger_score = challenger_probation.map_or(any.score, |probation| {
            recovering_conn_score(&any.conn, &any.sample, probation, profile)
        });
        let far_worse = is_far_worse(incumbent_score, challenger_score);
        if challenger_probation.is_none() || incumbent_recovering || far_worse {
            return Some(any);
        }
    }
    best_eligible.filter(|best| best.conn.get_conn_id() != incumbent_id)
}

fn live_incumbent(
    conns: &ConnMap,
    default_conn: &Arc<ArcSwapOption<PeerConn>>,
    state: &QualitySelectionState,
) -> Option<ArcPeerConn> {
    if let Some(conn) = default_conn.load_full().filter(|conn| !conn.is_closed()) {
        return Some(conn);
    }
    state
        .incumbent_id
        .and_then(|conn_id| conns.get(&conn_id).map(|conn| conn.value().clone()))
        .filter(|conn| !conn.is_closed())
}

fn clear_quality_pending(state: &mut QualitySelectionState) {
    state.pending_challenger_id = None;
    state.pending_streak = 0;
}

/// One quality-mode hold evaluation. The incumbent cache is never cleared
/// before comparing: a challenger must be at least 10% cheaper
/// (`10 * challenger <= 9 * incumbent`) at two consecutive evaluations to
/// displace a measured incumbent. Recovering links are excluded as
/// challengers; a measured candidate supersedes an unmeasured incumbent
/// immediately, and closure of the incumbent triggers immediate
/// reselection. Scores here use the capped hop penalty of
/// [`QualityProfile::for_link_comparison`]. Caller must hold the selection
/// lock (`state`).
fn evaluate_quality_selection(
    state: &mut QualitySelectionState,
    conns: &ConnMap,
    default_conn: &Arc<ArcSwapOption<PeerConn>>,
    profile: QualityProfile,
) {
    let profile = profile.for_link_comparison();
    let (best_measured, best_measured_any, best_unmeasured) =
        rank_quality_conns(conns, profile, &state.recovering);
    let Some(incumbent) = live_incumbent(conns, default_conn, state) else {
        let selected = best_measured
            .or(best_measured_any)
            .map(|best| best.conn)
            .or(best_unmeasured);
        if let Some(conn) = selected {
            state.incumbent_id = Some(conn.get_conn_id());
            clear_quality_pending(state);
            default_conn.store(Some(conn));
        } else {
            state.incumbent_id = None;
            clear_quality_pending(state);
        }
        return;
    };

    let incumbent_id = incumbent.get_conn_id();
    let same_incumbent = state.incumbent_id == Some(incumbent_id);
    state.incumbent_id = Some(incumbent_id);

    let Some(incumbent_sample) = incumbent.quality_sample() else {
        if let Some(best) = best_measured.filter(|best| best.conn.get_conn_id() != incumbent_id) {
            state.incumbent_id = Some(best.conn.get_conn_id());
            clear_quality_pending(state);
            default_conn.store(Some(best.conn));
        } else {
            clear_quality_pending(state);
            default_conn.store(Some(incumbent));
        }
        return;
    };

    let incumbent_recovering = state.recovering.get(&incumbent_id);
    let incumbent_score = incumbent_recovering.map_or_else(
        || profile.score(incumbent_sample.rtt_ms(), incumbent_sample.loss_bps),
        |probation| recovering_conn_score(&incumbent, &incumbent_sample, probation, profile),
    );
    let incumbent_recovering = incumbent_recovering.is_some();
    if incumbent_recovering
        && let Some(best) = best_measured
            .as_ref()
            .filter(|best| best.conn.get_conn_id() != incumbent_id)
            .filter(|best| !is_far_worse(best.score, incumbent_score))
    {
        state.incumbent_id = Some(best.conn.get_conn_id());
        clear_quality_pending(state);
        default_conn.store(Some(best.conn.clone()));
        return;
    }
    let challenger = select_challenger(
        incumbent_id,
        incumbent_score,
        incumbent_recovering,
        best_measured,
        best_measured_any,
        &state.recovering,
        profile,
    );
    // A closed, absent, non-qualifying, or different challenger (pending is
    // keyed by challenger and incumbent IDs) resets the streak.
    let qualifies = challenger.as_ref().is_some_and(|challenger| {
        u128::from(challenger.score) * 10 <= u128::from(incumbent_score) * 9
    });
    if qualifies {
        let challenger = challenger.unwrap();
        let challenger_id = challenger.conn.get_conn_id();
        if same_incumbent && state.pending_challenger_id == Some(challenger_id) {
            state.pending_streak += 1;
        } else {
            state.pending_challenger_id = Some(challenger_id);
            state.pending_streak = 1;
        }
        if state.pending_streak >= 2 {
            state.incumbent_id = Some(challenger_id);
            clear_quality_pending(state);
            default_conn.store(Some(challenger.conn));
            return;
        }
    } else {
        clear_quality_pending(state);
    }
    default_conn.store(Some(incumbent));
}

/// One five-second maintenance tick, shared by the background timer and by
/// tests. The scoring profile is resolved from the context flags once per
/// tick here, never per packet.
fn run_maintenance_tick(
    conns: &ConnMap,
    context: &ArcPeerContext,
    quality_profile: &Arc<ArcSwapOption<QualityProfile>>,
    default_conn: &Arc<ArcSwapOption<PeerConn>>,
    selection_lock: &Arc<Mutex<QualitySelectionState>>,
    data_active: &AtomicBool,
) {
    let profile = QualityProfile::from_flags(&context.flags());
    quality_profile.store(profile.map(Arc::new));
    let active = data_active.swap(false, Ordering::Relaxed);

    if let Some(profile) = profile {
        let recovering_ids: BTreeSet<PeerConnId>;
        {
            let mut state = selection_lock.lock();
            update_recovery_state(&mut state, conns);
            evaluate_quality_selection(&mut state, conns, default_conn, profile);
            recovering_ids = state.recovering.keys().copied().collect();
        }
        // Fast sampling during data activity (even with a single connection),
        // and while a link has outstanding loss, a tail spike, or recovery
        // probation, so degraded links can clear their window promptly. Idle
        // healthy links return to adaptive probing.
        for entry in conns.iter() {
            let conn = entry.value();
            let degraded = conn.quality_sample().is_some_and(|sample| {
                sample.tail_is_elevated() || sample.loss_bps.is_some_and(|loss_bps| loss_bps > 0)
            });
            let recovering = recovering_ids.contains(&conn.get_conn_id());
            conn.fast_ping
                .store(active || degraded || recovering, Ordering::Relaxed);
        }
    } else {
        // Legacy maintenance unchanged: clear the cached default above one
        // connection, and fast-ping only active multi-connection peers.
        {
            let mut state = selection_lock.lock();
            state.incumbent_id = None;
            clear_quality_pending(&mut state);
            state.recovering.clear();
            state.stall_epochs.clear();
        }
        for entry in conns.iter() {
            entry.value().set_on_hold(false);
            entry.value().clear_stall_evidence();
        }
        if conns.len() > 1 {
            default_conn.store(None);
        }
        let fast_ping = conns.len() > 1 && active;
        for entry in conns.iter() {
            entry.value().fast_ping.store(fast_ping, Ordering::Relaxed);
        }
    }
}

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            2
        } else {
            1
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    quality_profile: Arc<ArcSwapOption<QualityProfile>>,
    // The existing selection lock; also guards the quality hold state.
    default_conn_update_lock: Arc<Mutex<QualitySelectionState>>,
    stall_notifier: Arc<tokio::sync::Notify>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        // Resolve the scoring profile once from the resolved context flags;
        // the maintenance tick refreshes it. Selection never clones flags.
        let quality_profile = Arc::new(ArcSwapOption::empty());
        quality_profile.store(QualityProfile::from_flags(&context.flags()).map(Arc::new));
        let default_conn_update_lock = Arc::new(Mutex::new(QualitySelectionState::default()));
        let stall_notifier = Arc::new(tokio::sync::Notify::new());
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let mut quality_state = default_conn_update_lock_copy.lock();
                                if quality_state.incumbent_id == Some(ret) {
                                    quality_state.incumbent_id = None;
                                }
                                if quality_state.pending_challenger_id == Some(ret) {
                                    clear_quality_pending(&mut quality_state);
                                }
                                quality_state.recovering.remove(&ret);
                                quality_state.stall_epochs.remove(&ret);
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let data_active_copy = data_active.clone();
        let context_copy = context.clone();
        let quality_profile_copy = quality_profile.clone();
        let selection_lock_copy = default_conn_update_lock.clone();
        let stall_notifier_copy = stall_notifier.clone();
        let default_conn_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                select! {
                    _ = crate::foundation::time::sleep(Duration::from_secs(5)) => {}
                    _ = stall_notifier_copy.notified() => {}
                }
                run_maintenance_tick(
                    &conns_copy,
                    &context_copy,
                    &quality_profile_copy,
                    &default_conn_copy,
                    &selection_lock_copy,
                    &data_active_copy,
                );
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            quality_profile,
            default_conn_update_lock,
            stall_notifier,
            flow_bindings,
            data_active,
            peer_identity_type,
            peer_public_key,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type {
            if peer_identity_type != conn_identity_type {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
        } else {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref() {
                if existing_pubkey != &conn_pubkey {
                    return Err(Error::SecretKeyError(format!(
                        "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                        self.peer_node_id,
                        existing_pubkey.len(),
                        conn_pubkey.len()
                    )));
                }
            } else {
                *peer_pubkey = Some(conn_pubkey);
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        if self.quality_profile().is_some() {
            conn.set_stall_notify(self.stall_notifier.clone());
        }
        conn.start_pingpong();
        self.conns.insert(conn.get_conn_id(), Arc::new(conn));

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn quality_profile(&self) -> Option<QualityProfile> {
        self.quality_profile.load_full().map(|profile| *profile)
    }

    /// One maintenance evaluation, shared by the five-second timer (via
    /// `run_maintenance_tick`) and tests.
    #[cfg(test)]
    fn maintenance_tick(&self) {
        run_maintenance_tick(
            &self.conns,
            &self.context,
            &self.quality_profile,
            &self.default_conn,
            &self.default_conn_update_lock,
            &self.data_active,
        )
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let mut quality_state = self.default_conn_update_lock.lock();

        if let Some(profile) = self.quality_profile() {
            // On-demand selection: elect when idle, replace a closed or
            // unmeasured incumbent immediately, but never advance the hold
            // streak on reads — only maintenance ticks count.
            let (best_measured, best_measured_any, best_unmeasured) =
                rank_quality_conns(&self.conns, profile, &quality_state.recovering);
            if let Some(incumbent) = live_incumbent(&self.conns, &self.default_conn, &quality_state)
            {
                let incumbent_id = incumbent.get_conn_id();
                quality_state.incumbent_id = Some(incumbent_id);
                let measured_supersedes = incumbent.quality_sample().is_none()
                    && best_measured
                        .as_ref()
                        .is_some_and(|best| best.conn.get_conn_id() != incumbent_id);
                if measured_supersedes {
                    let best = best_measured.unwrap();
                    quality_state.incumbent_id = Some(best.conn.get_conn_id());
                    clear_quality_pending(&mut quality_state);
                    self.default_conn.store(Some(best.conn.clone()));
                    return Some(best.conn);
                }
                self.default_conn.store(Some(incumbent.clone()));
                return Some(incumbent);
            }
            let selected = best_measured
                .or(best_measured_any)
                .map(|best| best.conn)
                .or(best_unmeasured);
            if let Some(conn) = selected.as_ref() {
                quality_state.incumbent_id = Some(conn.get_conn_id());
                clear_quality_pending(&mut quality_state);
                self.default_conn.store(Some(conn.clone()));
            } else {
                quality_state.incumbent_id = None;
                clear_quality_pending(&mut quality_state);
            }
            return selected;
        }

        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    /// Test-only injection of one probe observation on every live
    /// connection to this peer, at the measurement boundary (the
    /// mesh fixtures carry a single connection per neighbor).
    #[cfg(test)]
    pub(crate) fn inject_quality_sample_for_test(&self, rtt_us: u64, loss_bps: Option<u32>) {
        for conn in self.conns.iter() {
            conn.value()
                .record_quality_sample_for_test(rtt_us, loss_bps);
        }
    }

    /// Coherent quality sample of the currently selected default connection,
    /// selecting on demand when idle. `None` when quality routing is
    /// disabled, no connection is live, or the selection is unmeasured.
    pub(crate) fn selected_quality(&self) -> Option<LinkSample> {
        self.quality_profile()?;
        self.select_conn()?.quality_sample()
    }

    fn select_flow_conn(&self, key: FlowKey) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(key);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                let held_default = conn.is_on_hold()
                    && self
                        .default_conn
                        .load_full()
                        .as_ref()
                        .is_some_and(|default| Arc::ptr_eq(default, &conn));
                if !conn.is_on_hold() || held_default {
                    binding.last_active = Instant::now();
                    return Some(conn);
                }
            }
        }
        let conn = self.select_conn()?;
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_key {
            let conn = self
                .select_flow_conn(key)
                .ok_or(Error::PeerNoConnectionError(self.peer_node_id))?;
            return conn.send_msg(msg).await;
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            // Fast path for measured (or quality-disabled) defaults. In
            // quality mode a cached unmeasured default must not bypass
            // selection: a measured candidate supersedes it immediately.
            // The profile comes from the cached ArcSwapOption, never from
            // cloning packet-path flags.
            let unmeasured_quality_default =
                self.quality_profile().is_some() && conn.quality_sample().is_none();
            if !unmeasured_quality_default {
                conn.send_msg(msg).await?;
                return Ok(());
            }
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        conn.send_msg(msg).await?;

        Ok(())
    }

    /// Connections that consume the per-peer server cap: admitted through the
    /// server path, excluding attached-ring connections, which bypass the cap.
    pub(crate) fn server_conn_count(&self) -> usize {
        self.conns
            .iter()
            .filter(|conn| !conn.is_closed() && conn.is_server_admitted() && !conn.is_attached())
            .count()
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        tunnel::ring::create_ring_tunnel_pair,
    };

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        add_connection_with_role(peer, recv, rtt, TestConnRole::Client).await
    }

    async fn add_server_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        add_connection_with_role(peer, recv, rtt, TestConnRole::Server).await
    }

    enum TestConnRole {
        Client,
        Server,
    }

    async fn add_connection_with_role(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
        role: TestConnRole,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        // Peer::add_peer_conn starts the stored conn; start the other side too so
        // the pair stays live for the test.
        let (added, mut remote) = match role {
            TestConnRole::Client => (client, server),
            TestConnRole::Server => (server, client),
        };
        remote.start_recv_loop(recv).await;
        let id = added.get_conn_id();
        peer.add_peer_conn(added).await.unwrap();
        (id, remote)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    fn quality_flags() -> crate::proto::common::Flags {
        // Resolved defaults, not protobuf zeros: weight 2, hop penalty 5.
        let mut flags = crate::proto::common::Flags::defaults();
        flags.quality_first = true;
        flags
    }

    fn new_quality_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(
            2,
            sender,
            Arc::new(NoopPeerContext::default().with_flags(quality_flags())),
        )
    }

    fn set_quality_sample(peer: &Peer, conn_id: PeerConnId, rtt_us: u64, loss_bps: Option<u32>) {
        peer.conns
            .get(&conn_id)
            .unwrap()
            .value()
            .record_quality_sample_for_test(rtt_us, loss_bps);
    }

    /// Healthy sample whose score is `score` under the default profile
    /// (hop penalty 5, zero loss): RTT is `score - 5` milliseconds.
    fn set_quality_score(peer: &Peer, conn_id: PeerConnId, score: u64) {
        set_quality_sample(peer, conn_id, (score - 5) * 1000, Some(0));
    }

    fn set_quality_tail_sample(
        peer: &Peer,
        conn_id: PeerConnId,
        tail_rtt_us: u64,
        avg_rtt_us: u64,
        loss_bps: Option<u32>,
    ) {
        peer.conns
            .get(&conn_id)
            .unwrap()
            .value()
            .record_quality_sample_with_avg_for_test(tail_rtt_us, avg_rtt_us, loss_bps);
    }

    async fn wait_until_closed(peer: &Peer, conn_id: PeerConnId) {
        let conn = peer.conns.get(&conn_id).unwrap().value().clone();
        crate::foundation::time::timeout(Duration::from_secs(2), async move {
            while !conn.is_closed() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowKey>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_key = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowKey) -> FlowKey {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }

    #[tokio::test]
    async fn server_conn_count_counts_only_server_admitted_connections() {
        let peer = new_peer();
        let mut remote_conns = Vec::new();
        for _ in 0..2 {
            let (sender, _receiver) = create_packet_recv_chan();
            let (_, remote) = add_connection(&peer, sender, None).await;
            remote_conns.push(remote);
        }
        let (sender, _receiver) = create_packet_recv_chan();
        let (_, remote) = add_server_connection(&peer, sender, None).await;
        remote_conns.push(remote);

        assert_eq!(peer.server_conn_count(), 1);
        assert_eq!(peer.conns.len(), 3);
    }

    #[tokio::test]
    async fn server_conn_count_releases_closed_connections() {
        let peer = new_peer();
        let mut conn_ids = Vec::new();
        let mut _remote_conns = Vec::new();
        for _ in 0..3 {
            let (sender, _receiver) = create_packet_recv_chan();
            let (conn_id, remote) = add_server_connection(&peer, sender, None).await;
            conn_ids.push(conn_id);
            _remote_conns.push(remote);
        }
        assert_eq!(peer.server_conn_count(), 3);

        peer.close_peer_conn(&conn_ids[0]).await.unwrap();

        let start = std::time::Instant::now();
        while peer.server_conn_count() != 2 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(2),
                "closed connection still consumes the server cap: {}",
                peer.server_conn_count()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn quality_high_hop_penalty_still_switches_tunnels() {
        // (incumbent, better tunnel) as (RTT us, loss bps).
        for (incumbent_sample, better_sample) in
            [((100_000, 0), (10_000, 0)), ((20_000, 700), (20_000, 0))]
        {
            let mut flags = quality_flags();
            flags.quality_hop_penalty = 1000;
            let (sender, _receiver) = create_packet_recv_chan();
            let peer = Peer::new(
                2,
                sender.clone(),
                Arc::new(NoopPeerContext::default().with_flags(flags)),
            );
            let (incumbent, _incumbent_server) = add_connection(&peer, sender.clone(), None).await;
            set_quality_sample(
                &peer,
                incumbent,
                incumbent_sample.0,
                Some(incumbent_sample.1),
            );
            assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
            let (better, _better_server) = add_connection(&peer, sender, None).await;
            for expected in [incumbent, better] {
                set_quality_sample(
                    &peer,
                    incumbent,
                    incumbent_sample.0,
                    Some(incumbent_sample.1),
                );
                set_quality_sample(&peer, better, better_sample.0, Some(better_sample.1));
                peer.maintenance_tick();
                assert_eq!(peer.select_conn().unwrap().get_conn_id(), expected);
            }
        }
    }

    #[tokio::test]
    async fn quality_connection_hold() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (incumbent, _incumbent_server) = add_connection(&peer, sender.clone(), None).await;
        set_quality_score(&peer, incumbent, 100);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);

        let (challenger, challenger_server) = add_connection(&peer, sender.clone(), None).await;

        // 90 is at least 10% cheaper than 100: held on tick one, flips on tick two.
        set_quality_score(&peer, incumbent, 100);
        set_quality_score(&peer, challenger, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
        // Reads do not advance the streak.
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
        assert_eq!(
            peer.selected_quality(),
            Some(LinkSample {
                rtt_us: 95_000,
                avg_rtt_us: 95_000,
                loss_bps: Some(0)
            })
        );
        set_quality_score(&peer, incumbent, 100);
        set_quality_score(&peer, challenger, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), challenger);
        assert_eq!(
            peer.selected_quality(),
            Some(LinkSample {
                rtt_us: 85_000,
                avg_rtt_us: 85_000,
                loss_bps: Some(0)
            })
        );

        // A 91 challenger does not qualify and resets the streak: returning
        // to 90 needs two fresh qualifying ticks.
        set_quality_score(&peer, incumbent, 90);
        set_quality_score(&peer, challenger, 100);
        peer.maintenance_tick();
        set_quality_score(&peer, incumbent, 91);
        set_quality_score(&peer, challenger, 100);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), challenger);
        set_quality_score(&peer, incumbent, 90);
        set_quality_score(&peer, challenger, 100);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), challenger);
        set_quality_score(&peer, incumbent, 90);
        set_quality_score(&peer, challenger, 100);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);

        // A different challenger replaces the pending streak instead of inheriting it.
        set_quality_score(&peer, incumbent, 100);
        set_quality_score(&peer, challenger, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
        let (third, _third_server) = add_connection(&peer, sender.clone(), None).await;
        set_quality_score(&peer, incumbent, 100);
        set_quality_score(&peer, challenger, 100);
        set_quality_score(&peer, third, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
        set_quality_score(&peer, incumbent, 100);
        set_quality_score(&peer, challenger, 100);
        set_quality_score(&peer, third, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), third);

        // Closing the pending challenger resets the streak.
        set_quality_score(&peer, third, 100);
        set_quality_score(&peer, challenger, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), third);
        drop(challenger_server);
        wait_until_closed(&peer, challenger).await;
        set_quality_score(&peer, third, 100);
        set_quality_score(&peer, incumbent, 100);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), third);
        set_quality_score(&peer, third, 100);
        set_quality_score(&peer, incumbent, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), third);
        set_quality_score(&peer, third, 100);
        set_quality_score(&peer, incumbent, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
    }

    fn record_probe_stall(peer: &Peer, conn_id: PeerConnId) {
        peer.conns
            .get(&conn_id)
            .unwrap()
            .value()
            .record_stall_for_test();
    }

    fn record_probe_stall_with_rtt(peer: &Peer, conn_id: PeerConnId, rtt_us: u64) {
        peer.conns
            .get(&conn_id)
            .unwrap()
            .value()
            .record_stall_with_rtt_for_test(rtt_us);
    }

    #[tokio::test]
    async fn quality_stall_keeps_clean_tunnel_over_far_worse_alternative() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (clean, _clean_server) = add_connection(&peer, sender.clone(), None).await;
        let (lossy, _lossy_server) = add_connection(&peer, sender, None).await;
        set_quality_score(&peer, clean, 25);
        // 40% loss under the default profile scores 3225.
        set_quality_sample(&peer, lossy, 20_000, Some(4000));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), clean);

        // One slow ping on the clean TCP link must not move traffic to the
        // far worse lossy tunnel and bounce between them.
        record_probe_stall(&peer, clean);
        for tick in 0..8 {
            peer.maintenance_tick();
            assert_eq!(
                peer.select_conn().unwrap().get_conn_id(),
                clean,
                "tick {tick}"
            );
        }
    }

    #[tokio::test]
    async fn quality_corroborated_stall_moves_off_despite_far_worse_alternative() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (clean, _clean_server) = add_connection(&peer, sender.clone(), None).await;
        let (lossy, _lossy_server) = add_connection(&peer, sender, None).await;
        set_quality_score(&peer, clean, 25);
        // 40% loss under the default profile scores 3225.
        set_quality_sample(&peer, lossy, 20_000, Some(4000));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), clean);

        // One stalled probe at 3.5 s is a blip: the published sample still
        // shows the pre-stall 15 ms, which keeps the clean tunnel selected.
        record_probe_stall_with_rtt(&peer, clean, 3_500_000);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), clean);

        // A second stalled probe corroborates an ongoing stall: the tunnel
        // must be scored by the 3.5 s evidence, not the stale sample, so
        // traffic moves even though the alternative looks far worse on paper.
        record_probe_stall_with_rtt(&peer, clean, 3_500_000);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), lossy);

        // While probes keep stalling (no prompt pong clears the evidence),
        // the far-worse escape must not pull traffic back onto the tunnel.
        record_probe_stall_with_rtt(&peer, clean, 3_500_000);
        peer.maintenance_tick();
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), lossy);

        // The first prompt pong clears the evidence; the clean tunnel then
        // wins traffic back through the normal hold rules and stays put.
        peer.conns
            .get(&clean)
            .unwrap()
            .value()
            .clear_stall_evidence_for_test();
        peer.maintenance_tick();
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), clean);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), clean);
    }

    #[tokio::test]
    async fn quality_probe_stall_enters_recovery_probation() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (stalled, _stalled_server) = add_connection(&peer, sender.clone(), None).await;
        let (healthy, _healthy_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, stalled, 20_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), stalled);

        let fast_ping = |peer: &Peer, conn_id: PeerConnId| {
            peer.conns
                .get(&conn_id)
                .unwrap()
                .value()
                .fast_ping
                .load(Ordering::Relaxed)
        };

        // A real TCP timeout/slow probe marks the incumbent recovering and
        // moves traffic to the healthy link without waiting for the tail window.
        let on_hold = |peer: &Peer, conn_id: PeerConnId| {
            peer.conns.get(&conn_id).unwrap().value().is_on_hold()
        };

        let stall_wired = |peer: &Peer, conn_id: PeerConnId| {
            peer.conns
                .get(&conn_id)
                .unwrap()
                .value()
                .stall_notify_matches_for_test(&peer.stall_notifier)
        };
        assert!(stall_wired(&peer, stalled));
        assert!(stall_wired(&peer, healthy));

        record_probe_stall(&peer, stalled);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), healthy);
        assert!(fast_ping(&peer, stalled));
        assert!(on_hold(&peer, stalled));
        assert!(!on_hold(&peer, healthy));

        // The stalled link still has the cheaper sample, but must stay
        // healthy for RECOVERY_HEALTHY_TICKS maintenance ticks before it can
        // challenge the healthy link again.
        for tick in 0..RECOVERY_HEALTHY_TICKS {
            peer.maintenance_tick();
            assert_eq!(
                peer.select_conn().unwrap().get_conn_id(),
                healthy,
                "tick {tick}"
            );
            if tick + 1 < RECOVERY_HEALTHY_TICKS {
                assert!(fast_ping(&peer, stalled), "recovering fast ping {tick}");
                assert!(on_hold(&peer, stalled), "still held on tick {tick}");
            } else {
                assert!(!fast_ping(&peer, stalled), "recovery cleared fast ping");
                assert!(!on_hold(&peer, stalled), "recovery cleared hold");
            }
        }
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), stalled);
    }

    #[tokio::test]
    async fn quality_recovery_probation_closure_fallback() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (stalled, _stalled_server) = add_connection(&peer, sender.clone(), None).await;
        let (healthy, healthy_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, stalled, 20_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), stalled);

        record_probe_stall(&peer, stalled);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), healthy);

        // Still recovering, but closure must never strand traffic.
        drop(healthy_server);
        wait_until_closed(&peer, healthy).await;
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), stalled);
    }

    #[tokio::test]
    async fn quality_recovering_challenger_wins_when_incumbent_far_worse_or_recovering() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (incumbent, _incumbent_server) = add_connection(&peer, sender.clone(), None).await;
        let (recovering, _recovering_server) = add_connection(&peer, sender.clone(), None).await;
        set_quality_sample(&peer, incumbent, 30_000, Some(0));
        set_quality_sample(&peer, recovering, 50_000, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);

        // Put the challenger on probation, then make the incumbent much worse.
        record_probe_stall(&peer, recovering);
        set_quality_score(&peer, incumbent, 1905);
        set_quality_score(&peer, recovering, 35);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), incumbent);
        set_quality_score(&peer, incumbent, 1905);
        set_quality_score(&peer, recovering, 35);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), recovering);

        // Once the far-worse rule has moved traffic to the recovering clean
        // link, stall probation must not kick it back to the lossy incumbent.
        set_quality_score(&peer, incumbent, 1905);
        set_quality_score(&peer, recovering, 35);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), recovering);

        // When the incumbent is also recovering, a recovering challenger
        // may still win through the normal 10%, two-tick hold.
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (first, _first_server) = add_connection(&peer, sender.clone(), None).await;
        let (second, _second_server) = add_connection(&peer, sender, None).await;
        set_quality_score(&peer, first, 90);
        set_quality_score(&peer, second, 100);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), first);
        record_probe_stall(&peer, first);
        record_probe_stall(&peer, second);
        set_quality_score(&peer, first, 100);
        set_quality_score(&peer, second, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), first);
        set_quality_score(&peer, first, 100);
        set_quality_score(&peer, second, 90);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), second);
    }

    #[tokio::test]
    async fn quality_initial_election_stable_ordering() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (a, _a_server) = add_connection(&peer, sender.clone(), None).await;
        let (b, _b_server) = add_connection(&peer, sender, None).await;
        // Equal score 15 (both floor to 10 ms): raw RTT breaks the tie
        // before the connection UUID.
        set_quality_sample(&peer, a, 10_500, Some(0));
        set_quality_sample(&peer, b, 10_001, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), b);

        // Equal score and raw RTT: the smaller UUID wins, stably across reads.
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (c, _c_server) = add_connection(&peer, sender.clone(), None).await;
        let (d, _d_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, c, 10_000, Some(0));
        set_quality_sample(&peer, d, 10_000, Some(0));
        let expected = c.min(d);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), expected);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), expected);
    }

    #[tokio::test]
    async fn quality_immediate_measured_and_closed_replacement() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (unmeasured, _unmeasured_server) = add_connection(&peer, sender.clone(), None).await;
        // Clear synchronously so a probe sample published during the
        // fixture awaits cannot race the assertions below.
        peer.conns
            .get(&unmeasured)
            .unwrap()
            .value()
            .clear_quality_sample_for_test();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), unmeasured);
        assert_eq!(peer.selected_quality(), None);

        let (measured, measured_server) = add_connection(&peer, sender.clone(), None).await;
        let (worse, _worse_server) = add_connection(&peer, sender, None).await;
        peer.conns
            .get(&unmeasured)
            .unwrap()
            .value()
            .clear_quality_sample_for_test();
        set_quality_sample(&peer, measured, 10_000, Some(0));
        set_quality_score(&peer, worse, 55);
        // Measured supersedes the unmeasured incumbent without any hold tick.
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), measured);
        assert_eq!(
            peer.selected_quality(),
            Some(LinkSample {
                rtt_us: 10_000,
                avg_rtt_us: 10_000,
                loss_bps: Some(0)
            })
        );

        // Closure bypasses the hold; the next measured candidate replaces the
        // closed incumbent immediately, ahead of the unmeasured startup link.
        drop(measured_server);
        wait_until_closed(&peer, measured).await;
        // Re-inject synchronously before selecting: the startup link's own
        // probe task may have published a real ring sample while awaiting.
        set_quality_score(&peer, worse, 55);
        set_quality_score(&peer, unmeasured, 115);
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), worse);
        assert_eq!(
            peer.selected_quality(),
            Some(LinkSample {
                rtt_us: 50_000,
                avg_rtt_us: 50_000,
                loss_bps: Some(0)
            })
        );
    }

    #[tokio::test]
    async fn quality_unbound_send_msg_supersedes_unmeasured_default() {
        let peer = new_quality_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (unmeasured, _unmeasured_server) = add_connection(&peer, sender.clone(), None).await;
        peer.conns
            .get(&unmeasured)
            .unwrap()
            .value()
            .clear_quality_sample_for_test();
        // Establish the unmeasured link as the cached default.
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), unmeasured);

        let (measured, measured_server) = add_connection(&peer, sender, None).await;
        // Synchronous setup with no tick, selection read, or await in
        // between: the cached default stays the live unmeasured link while
        // a measured candidate exists.
        peer.conns
            .get(&unmeasured)
            .unwrap()
            .value()
            .clear_quality_sample_for_test();
        set_quality_sample(&peer, measured, 10_000, Some(0));
        assert_eq!(
            peer.default_conn
                .load()
                .as_ref()
                .map(|conn| conn.get_conn_id()),
            Some(unmeasured)
        );

        // Unbound traffic must fall through to selection and be delivered
        // via the measured candidate, not the cached unmeasured default.
        let mut packet = ZCPacket::new_with_payload(b"packet over measured link");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet over measured link");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            measured_server.get_conn_id()
        );
        assert_eq!(peer.get_default_conn_id(), measured);
    }

    #[tokio::test]
    async fn quality_flow_and_sampling() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), None).await;
        set_quality_score(&peer, old, 50);
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);

        let (new, new_server) = add_connection(&peer, sender.clone(), None).await;
        // The default flips to the better tunnel after two ticks, but the
        // bound active flow stays on the old tunnel.
        set_quality_score(&peer, old, 50);
        set_quality_score(&peer, new, 20);
        peer.maintenance_tick();
        set_quality_score(&peer, old, 50);
        set_quality_score(&peer, new, 20);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), new);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);

        // A new bucket binds to the new default.
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        // An idle bucket rebinds to the current default.
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        set_quality_score(&peer, old, 50);
        set_quality_score(&peer, new, 20);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);

        // A bucket bound to a closed connection rebinds to a live one.
        let closed_key = distinct_flow(&peer, new_key);
        assert_eq!(
            peer.select_flow_conn(closed_key).unwrap().get_conn_id(),
            new
        );
        drop(new_server);
        wait_until_closed(&peer, new).await;
        set_quality_score(&peer, old, 50);
        assert_eq!(
            peer.select_flow_conn(closed_key).unwrap().get_conn_id(),
            old
        );
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);

        // Sampling: a single active link stays fast; idle healthy returns to
        // adaptive probing; an idle lossy link stays fast until loss clears.
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (single, _single_server) = add_connection(&peer, sender, None).await;
        let fast_ping = |peer: &Peer, conn_id: PeerConnId| {
            peer.conns
                .get(&conn_id)
                .unwrap()
                .value()
                .fast_ping
                .load(Ordering::Relaxed)
        };
        set_quality_sample(&peer, single, 10_000, Some(0));
        peer.data_active.store(true, Ordering::Relaxed);
        peer.maintenance_tick();
        assert!(fast_ping(&peer, single));
        set_quality_sample(&peer, single, 10_000, Some(0));
        peer.maintenance_tick();
        assert!(!fast_ping(&peer, single));
        set_quality_sample(&peer, single, 10_000, Some(1000));
        peer.maintenance_tick();
        assert!(fast_ping(&peer, single));
        set_quality_sample(&peer, single, 10_000, Some(0));
        peer.maintenance_tick();
        assert!(!fast_ping(&peer, single));
        set_quality_tail_sample(&peer, single, 1_000_000, 20_000, Some(0));
        peer.maintenance_tick();
        assert!(fast_ping(&peer, single));
        set_quality_sample(&peer, single, 10_000, Some(0));
        peer.maintenance_tick();
        assert!(!fast_ping(&peer, single));

        // A displaced lossy link stays fast (even idle) so its window can
        // clear; the selected healthy link returns to adaptive probing.
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (lossy, _lossy_server) = add_connection(&peer, sender.clone(), None).await;
        let (healthy, _healthy_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, lossy, 10_000, Some(1000));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), healthy);
        peer.maintenance_tick();
        assert!(fast_ping(&peer, lossy));
        assert!(!fast_ping(&peer, healthy));
        assert_eq!(
            peer.selected_quality(),
            Some(LinkSample {
                rtt_us: 50_000,
                avg_rtt_us: 50_000,
                loss_bps: Some(0)
            })
        );
        // Recovery: once loss clears the displaced link is healthy idle again
        // and wins the default only after the usual two qualifying ticks.
        set_quality_sample(&peer, lossy, 10_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        peer.maintenance_tick();
        assert!(!fast_ping(&peer, lossy));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), healthy);
        set_quality_sample(&peer, lossy, 10_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), lossy);
    }

    #[tokio::test]
    async fn quality_held_only_default_flow_stays_on_connection() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (held, _held_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, held, 20_000, Some(0));
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), held);

        record_probe_stall(&peer, held);
        peer.maintenance_tick();
        assert!(peer.conns.get(&held).unwrap().value().is_on_hold());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), held);
        for _ in 0..4 {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), held);
        }
    }

    #[tokio::test]
    async fn quality_probe_stall_wakes_maintenance_immediately() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (stalled, _stalled_server) = add_connection(&peer, sender.clone(), None).await;
        let (healthy, _healthy_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, stalled, 20_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), stalled);

        record_probe_stall(&peer, stalled);
        peer.stall_notifier.notify_one();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                if peer.select_conn().unwrap().get_conn_id() == healthy {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn quality_stalled_flow_rebinds_to_healthy_default() {
        let peer = new_quality_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (stalled, _stalled_server) = add_connection(&peer, sender.clone(), None).await;
        let (healthy, _healthy_server) = add_connection(&peer, sender, None).await;
        set_quality_sample(&peer, stalled, 20_000, Some(0));
        set_quality_sample(&peer, healthy, 50_000, Some(0));
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), stalled);

        record_probe_stall(&peer, stalled);
        peer.maintenance_tick();
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), healthy);
        assert_eq!(
            peer.select_flow_conn(key).unwrap().get_conn_id(),
            healthy,
            "an active flow must leave a stalled tunnel"
        );
    }

    #[tokio::test]
    async fn quality_disabled_maintenance_preserved() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), new);
        for conn_id in [old, new] {
            assert!(
                !peer
                    .conns
                    .get(&conn_id)
                    .unwrap()
                    .value()
                    .stall_notify_matches_for_test(&peer.stall_notifier),
                "legacy connections must not wake quality maintenance"
            );
        }
        assert_eq!(peer.selected_quality(), None);

        // Legacy five-second maintenance still clears the cache above one
        // connection and uses the legacy fast-ping rule.
        peer.maintenance_tick();
        assert!(peer.default_conn.load().is_none());
        peer.data_active.store(true, Ordering::Relaxed);
        peer.maintenance_tick();
        for conn_id in [old, new] {
            assert!(
                peer.conns
                    .get(&conn_id)
                    .unwrap()
                    .value()
                    .fast_ping
                    .load(Ordering::Relaxed)
            );
        }
        peer.maintenance_tick();
        for conn_id in [old, new] {
            assert!(
                !peer
                    .conns
                    .get(&conn_id)
                    .unwrap()
                    .value()
                    .fast_ping
                    .load(Ordering::Relaxed)
            );
        }
    }

    async fn add_map_connection(
        peer_map: &Arc<crate::peers::conn::peer_map::PeerMap>,
        context: ArcPeerContext,
        recv: PacketRecvChan,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let mut client = PeerConn::new(1, context, left, sessions.clone());
        let mut server = PeerConn::new(2, Arc::new(NoopPeerContext::default()), right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        let id = client.get_conn_id();
        peer_map.add_new_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn inject_map_sample(
        peer_map: &Arc<crate::peers::conn::peer_map::PeerMap>,
        peer_id: PeerId,
        conn_id: PeerConnId,
        latency_us: u32,
        loss_bps: Option<u32>,
    ) {
        let peer = peer_map.get_peer_by_id(peer_id).unwrap();
        let conn = peer.conns.get(&conn_id).unwrap().value().clone();
        // Fill the 15-entry legacy latency window synchronously so a real
        // ring ping recorded during fixture awaits cannot skew the mean.
        for _ in 0..15 {
            conn.record_latency_for_test(latency_us);
        }
        conn.record_quality_sample_for_test(u64::from(latency_us), loss_bps);
    }

    #[tokio::test]
    async fn quality_peer_report_selected_tunnel() {
        let context: ArcPeerContext =
            Arc::new(NoopPeerContext::default().with_flags(quality_flags()));
        let (sender, _receiver) = create_packet_recv_chan();
        let peer_map = Arc::new(crate::peers::conn::peer_map::PeerMap::new(
            sender.clone(),
            context.clone(),
            1,
        ));
        let (lossy, _lossy_server) =
            add_map_connection(&peer_map, context.clone(), sender.clone()).await;
        let (healthy, _healthy_server) =
            add_map_connection(&peer_map, context.clone(), sender.clone()).await;

        // Synchronous injection with no await before reporting: the fast
        // 10 ms tunnel loses 10% of probes, the selected 25 ms tunnel is
        // clean. No data has been sent on either tunnel.
        inject_map_sample(&peer_map, 2, lossy, 10_000, Some(1000));
        inject_map_sample(&peer_map, 2, healthy, 25_000, Some(0));

        let info =
            crate::peers::conn::peer_map::direct_peer_info(std::slice::from_ref(&peer_map)).await;
        let direct = &info.direct_peers[&2];
        assert_eq!(
            (
                direct.latency_ms,
                direct.quality_rtt_ms,
                direct.quality_avg_rtt_ms,
                direct.loss_rate_bps
            ),
            (10, Some(25), Some(25), Some(0))
        );
        assert_eq!(
            info.quality_profile,
            Some(crate::proto::peer_rpc::RoutingQualityProfile {
                version: 2,
                weight: 2,
                hop_penalty: 5,
            })
        );
    }

    #[tokio::test]
    async fn quality_peer_report_disabled_omits_extensions() {
        let context: ArcPeerContext = Arc::new(
            NoopPeerContext::default().with_flags(crate::proto::common::Flags::defaults()),
        );
        let (sender, _receiver) = create_packet_recv_chan();
        let peer_map = Arc::new(crate::peers::conn::peer_map::PeerMap::new(
            sender.clone(),
            context.clone(),
            1,
        ));
        let (conn, _server) = add_map_connection(&peer_map, context, sender.clone()).await;
        inject_map_sample(&peer_map, 2, conn, 10_000, Some(0));

        let info =
            crate::peers::conn::peer_map::direct_peer_info(std::slice::from_ref(&peer_map)).await;
        let direct = &info.direct_peers[&2];
        assert_eq!(direct.latency_ms, 10);
        assert_eq!(direct.quality_rtt_ms, None);
        assert_eq!(direct.loss_rate_bps, None);
        assert_eq!(info.quality_profile, None);
    }
}
