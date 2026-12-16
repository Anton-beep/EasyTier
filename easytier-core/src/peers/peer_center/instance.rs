use std::{
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use crossbeam_utils::atomic::AtomicCell;
use futures::Future;
use std::sync::RwLock;
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tracing::Instrument;

use crate::{
    config::PeerId,
    peers::{
        peer_rpc::PeerRpcManager,
        route::{
            RouteCostCalculator, RouteCostCalculatorInterface, quality::QualitySnapshotStatus,
        },
    },
    proto::{
        common::PeerFeatureFlag,
        core_peer::peer::Route as CoreRoute,
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc,
            PeerCenterRpcClientFactory, PeerCenterRpcServer, PeerInfoForGlobalMap,
            ReportPeersRequest, ReportPeersResponse,
        },
        rpc_types::{self, controller::BaseController},
    },
};

use super::{
    Error,
    quality_updates::{MAP_FETCH_INTERVAL, MapSnapshot, REPORT_CHECK_INTERVAL, ReportState},
    server::PeerCenterServer,
};

#[async_trait::async_trait]
#[auto_impl::auto_impl(&, Arc, Box)]
pub trait PeerCenterPeerManagerTrait: Send + Sync + 'static {
    async fn list_peers(&self) -> PeerInfoForGlobalMap;
    fn my_peer_id(&self) -> PeerId;
    fn network_name(&self) -> String;
    fn get_rpc_mgr(&self) -> Weak<PeerRpcManager>;
    async fn list_routes(&self) -> Vec<CoreRoute>;
    /// Feature flags this peer advertises to the network.
    fn feature_flags(&self) -> PeerFeatureFlag;
}

/// Peer center a periodic job talks to.
///
/// Every peer, old or new, shares the `Primary` center. Centers older
/// than quality routing strip its fields, so when the elected primary
/// does not advertise `quality_peer_center`, quality-first peers also
/// report to and fetch from a `Quality` center elected among
/// themselves. The primary map keeps supplying legacy latency, so old
/// and new peers still compute identical fallback costs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CenterRole {
    Primary,
    Quality,
}

/// Center for `role`, or `None` when that role has nothing to do: no
/// routes yet, or no separate quality center is needed or available.
fn elect_center(
    role: CenterRole,
    my_peer_id: PeerId,
    my_flags: PeerFeatureFlag,
    routes: &[CoreRoute],
) -> Option<PeerId> {
    if routes.is_empty() {
        return None;
    }
    // Smallest peer id wins; public servers are never elected by others.
    let candidates = || {
        routes.iter().filter_map(|route| {
            let flags = route.feature_flag.unwrap_or_default();
            (!flags.is_public_server).then_some((route.peer_id, flags))
        })
    };
    let primary = candidates()
        .map(|(peer_id, _)| peer_id)
        .chain([my_peer_id])
        .min();
    if role == CenterRole::Primary {
        return primary;
    }
    if !my_flags.quality_peer_center {
        return None;
    }
    candidates()
        .chain((!my_flags.is_public_server).then_some((my_peer_id, my_flags)))
        .filter(|(_, flags)| flags.quality_peer_center)
        .map(|(peer_id, _)| peer_id)
        .min()
        .filter(|center| Some(*center) != primary)
}

struct PeerCenterBase {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
    my_peer_id: PeerId,
    tasks: Mutex<JoinSet<()>>,
    /// Serializes the RPCs of one role; the roles never wait for each
    /// other, so an unreachable quality center cannot delay the primary.
    primary_lock: Arc<Mutex<()>>,
    quality_lock: Arc<Mutex<()>>,
    /// See [`PeerCenterInstance::quality_snapshot`].
    quality_snapshot: Arc<RwLock<MapSnapshot>>,
}

struct PeridicJobCtx<T> {
    my_peer_id: PeerId,
    center_peer: AtomicCell<PeerId>,
    job_ctx: T,
}

impl PeerCenterBase {
    pub async fn init(&self) -> Result<(), Error> {
        let Some(rpc_mgr) = self.peer_mgr.get_rpc_mgr().upgrade() else {
            return Err(Error::Shutdown);
        };
        rpc_mgr.rpc_server().registry().register(
            PeerCenterRpcServer::new(PeerCenterServer::new()),
            &self.peer_mgr.network_name(),
        );
        Ok(())
    }

    async fn select_center_peer(
        peer_mgr: &dyn PeerCenterPeerManagerTrait,
        role: CenterRole,
    ) -> Option<PeerId> {
        let my_flags = peer_mgr.feature_flags();
        if role == CenterRole::Quality && !my_flags.quality_peer_center {
            return None;
        }
        let routes = peer_mgr.list_routes().await;
        elect_center(role, peer_mgr.my_peer_id(), my_flags, &routes)
    }

    async fn init_periodic_job<
        T: Send + Sync + 'static + Clone,
        Fut: Future<Output = Result<u32, rpc_types::error::Error>> + Send + 'static,
    >(
        &self,
        role: CenterRole,
        job_ctx: T,
        job_fn: impl Fn(
            Box<dyn PeerCenterRpc<Controller = BaseController> + Send>,
            Arc<PeridicJobCtx<T>>,
        ) -> Fut
        + Send
        + Sync
        + 'static,
    ) {
        let my_peer_id = self.my_peer_id;
        let peer_mgr = self.peer_mgr.clone();
        let lock = match role {
            CenterRole::Primary => self.primary_lock.clone(),
            CenterRole::Quality => self.quality_lock.clone(),
        };
        let quality_snapshot = self.quality_snapshot.clone();
        self.tasks.lock().await.spawn(
            async move {
                let ctx = Arc::new(PeridicJobCtx {
                    my_peer_id,
                    center_peer: AtomicCell::new(PeerId::default()),
                    job_ctx,
                });
                loop {
                    let Some(center_peer) = Self::select_center_peer(&peer_mgr, role).await else {
                        let retry_after = match role {
                            CenterRole::Primary => Duration::from_secs(1),
                            CenterRole::Quality => {
                                // Back to the primary map.
                                quality_snapshot
                                    .write()
                                    .unwrap()
                                    .observe_center(PeerId::default(), Instant::now());
                                REPORT_CHECK_INTERVAL
                            }
                        };
                        tracing::trace!(?role, ?retry_after, "no center peer found");
                        crate::foundation::time::sleep(retry_after).await;
                        continue;
                    };
                    let Some(rpc_mgr) = peer_mgr.get_rpc_mgr().upgrade() else {
                        tracing::error!("rpc manager is shutdown, exit periodic job");
                        return;
                    };

                    ctx.center_peer.store(center_peer);
                    tracing::trace!(?role, ?center_peer, "run periodic job");
                    let _g = lock.lock().await;
                    let stub = rpc_mgr
                        .rpc_client()
                        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
                            my_peer_id,
                            center_peer,
                            peer_mgr.network_name(),
                        );
                    let ret = job_fn(stub, ctx.clone()).await;
                    drop(_g);

                    let Ok(sleep_time_ms) = ret else {
                        tracing::error!("periodic job to center server rpc failed: {:?}", ret);
                        crate::foundation::time::sleep(Duration::from_secs(3)).await;
                        continue;
                    };

                    if sleep_time_ms > 0 {
                        crate::foundation::time::sleep(Duration::from_millis(sleep_time_ms as u64))
                            .await;
                    }
                }
            }
            .instrument(tracing::info_span!("periodic_job", ?my_peer_id, ?role)),
        );
    }

    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        let my_peer_id = peer_mgr.my_peer_id();
        PeerCenterBase {
            peer_mgr,
            my_peer_id,
            tasks: Mutex::new(JoinSet::new()),
            primary_lock: Arc::new(Mutex::new(())),
            quality_lock: Arc::new(Mutex::new(())),
            quality_snapshot: Arc::new(RwLock::new(MapSnapshot::new())),
        }
    }

    async fn stop(&self) {
        let mut tasks = self.tasks.lock().await;
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[derive(Clone)]
pub struct PeerCenterInstanceService {
    map_snapshot: Arc<RwLock<MapSnapshot>>,
}

#[async_trait::async_trait]
impl PeerCenterRpc for PeerCenterInstanceService {
    type Controller = BaseController;

    async fn get_global_peer_map(
        &self,
        _: BaseController,
        _: GetGlobalPeerMapRequest,
    ) -> Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
        let snapshot = self.map_snapshot.read().unwrap();
        let now = Instant::now();
        if !snapshot.is_fresh_at(now) {
            // Never serve a stale or uninitialized snapshot as fresh
            // content (its zeroed digest would read as a full map).
            return Err(anyhow::anyhow!("peer-center map snapshot is stale").into());
        }
        Ok(GetGlobalPeerMapResponse {
            global_peer_map: snapshot.map().clone(),
            digest: Some(snapshot.effective_digest_at(now)),
        })
    }

    async fn report_peers(
        &self,
        _: BaseController,
        _req: ReportPeersRequest,
    ) -> Result<ReportPeersResponse, rpc_types::error::Error> {
        Err(anyhow::anyhow!("not implemented").into())
    }
}

pub struct PeerCenterInstance {
    peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,

    client: Arc<PeerCenterBase>,
    map_snapshot: Arc<RwLock<MapSnapshot>>,
    /// Map from the separate quality center. Its `center()` is the
    /// zero peer id while the primary map carries quality data itself.
    quality_snapshot: Arc<RwLock<MapSnapshot>>,
}

impl PeerCenterInstance {
    pub fn new(peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>) -> Self {
        let client = Arc::new(PeerCenterBase::new(peer_mgr.clone()));
        PeerCenterInstance {
            peer_mgr,
            quality_snapshot: client.quality_snapshot.clone(),
            client,
            map_snapshot: Arc::new(RwLock::new(MapSnapshot::new())),
        }
    }

    pub fn global_peer_map_snapshot(&self) -> GetGlobalPeerMapResponse {
        let now = Instant::now();
        let snapshot = self.map_snapshot.read().unwrap();
        let mut global_peer_map = snapshot.map().clone();
        // Diagnostics show the quality fields routing actually uses; the
        // primary center may have stripped them from the same reports.
        let quality = self.quality_snapshot.read().unwrap();
        if quality.is_fresh_at(now) {
            global_peer_map.extend(quality.map().clone());
        }
        GetGlobalPeerMapResponse {
            global_peer_map,
            digest: Some(snapshot.effective_digest_at(now)),
        }
    }

    pub async fn init(&self) {
        self.client.init().await.unwrap();
        for role in [CenterRole::Primary, CenterRole::Quality] {
            self.init_get_global_info_job(role).await;
            self.init_report_peers_job(role).await;
        }
    }

    pub async fn stop(&self) {
        self.client.stop().await;
    }

    async fn init_get_global_info_job(&self, role: CenterRole) {
        struct Ctx {
            map_snapshot: Arc<RwLock<MapSnapshot>>,
        }

        let ctx = Arc::new(Ctx {
            map_snapshot: match role {
                CenterRole::Primary => self.map_snapshot.clone(),
                CenterRole::Quality => self.quality_snapshot.clone(),
            },
        });

        self.client
            .init_periodic_job(role, ctx, |client, ctx| async move {
                let center_peer = ctx.center_peer.load();
                // Materialize clock-based expiry even while fetches
                // keep failing, and reset the federation digest when
                // the center changed so a digest coincidence with the
                // old center cannot keep the old map fresh. The
                // request digest is separately zeroed for the legacy
                // periodic full sync (>120 s since the last full
                // response); a failed fetch applies nothing, so the
                // next loop retries the full request.
                let digest = {
                    let now = Instant::now();
                    let mut snapshot = ctx.job_ctx.map_snapshot.write().unwrap();
                    snapshot.expire_at(now);
                    snapshot.observe_center(center_peer, now);
                    snapshot.request_digest_at(now)
                };

                let ret = client
                    .get_global_peer_map(
                        BaseController::default(),
                        GetGlobalPeerMapRequest { digest },
                    )
                    .await;

                let Ok(resp) = ret else {
                    tracing::error!(
                        "get global info from center server got error result: {:?}",
                        ret
                    );
                    return Ok(10000);
                };

                if resp == GetGlobalPeerMapResponse::default() {
                    // Digest match: a successful response that extends
                    // freshness without bumping the content generation.
                    let accepted = ctx.job_ctx.map_snapshot.write().unwrap().apply_response(
                        center_peer,
                        &resp,
                        Instant::now(),
                    );
                    if !accepted {
                        tracing::warn!(
                            ?center_peer,
                            "rejected unchanged global map response from non-current center"
                        );
                    }
                    return Ok(MAP_FETCH_INTERVAL.as_millis() as u32);
                }

                tracing::info!(
                    "get global info from center server: {:?}, digest: {:?}",
                    resp.global_peer_map,
                    resp.digest
                );

                let accepted = ctx.job_ctx.map_snapshot.write().unwrap().apply_response(
                    center_peer,
                    &resp,
                    Instant::now(),
                );
                if !accepted {
                    tracing::warn!(
                        ?center_peer,
                        "rejected global map response from non-current center"
                    );
                }

                Ok(MAP_FETCH_INTERVAL.as_millis() as u32)
            })
            .await;
    }

    async fn init_report_peers_job(&self, role: CenterRole) {
        struct Ctx {
            peer_mgr: Arc<dyn PeerCenterPeerManagerTrait>,
            report_state: Mutex<ReportState>,
        }
        let ctx = Arc::new(Ctx {
            peer_mgr: self.peer_mgr.clone(),
            report_state: Mutex::new(ReportState::new()),
        });

        self.client
            .init_periodic_job(role, ctx, |client, ctx| async move {
                let my_node_id = ctx.my_peer_id;
                let center_peer = ctx.center_peer.load();
                let peers = ctx.job_ctx.peer_mgr.list_peers().await;

                // Legacy triggers (center/topology change, 60 s
                // refresh) plus sustained material quality changes;
                // see ReportState. The 5 s sleep is the check cadence.
                let should_report = {
                    let mut state = ctx.job_ctx.report_state.lock().await;
                    state.should_report(center_peer, &peers, Instant::now())
                };
                if !should_report {
                    return Ok(5000);
                }

                let ret = client
                    .report_peers(
                        BaseController::default(),
                        ReportPeersRequest {
                            my_peer_id: my_node_id,
                            peer_infos: Some(peers.clone()),
                        },
                    )
                    .await;

                if ret.is_ok() {
                    // Only a successful send advances the baseline;
                    // a failure keeps reporting on the next check.
                    let mut state = ctx.job_ctx.report_state.lock().await;
                    state.acknowledge(center_peer, peers, Instant::now());
                } else {
                    tracing::error!("report peers to center server got error result: {:?}", ret);
                }

                Ok(5000)
            })
            .await;
    }

    /// Test-only seam: apply one fetched global-map response at an
    /// explicit instant, mirroring the periodic fetch job's handling
    /// (observe the center, then apply) without its wall-clock cadence.
    #[cfg(test)]
    pub(crate) fn apply_global_map_for_test(
        &self,
        center: PeerId,
        resp: &GetGlobalPeerMapResponse,
        now: Instant,
    ) -> bool {
        let mut snapshot = self.map_snapshot.write().unwrap();
        snapshot.observe_center(center, now);
        snapshot.apply_response(center, resp, now)
    }

    pub fn get_rpc_service(&self) -> PeerCenterInstanceService {
        PeerCenterInstanceService {
            map_snapshot: self.map_snapshot.clone(),
        }
    }

    pub fn get_cost_calculator(&self) -> RouteCostCalculator {
        Box::new(PeerCenterCostCalculator::new(
            self.map_snapshot.clone(),
            self.quality_snapshot.clone(),
        ))
    }
}

/// Route-cost calculator over frozen [`MapSnapshot`]s.
///
/// `begin_update` freezes the shared snapshots and captures their
/// effective generations at that instant; `end_update` acknowledges
/// only those generations, so a newer map or a stale transition
/// arriving during a rebuild leaves `need_update` pending.
///
/// Legacy latency costs always come from the primary center's map.
/// Quality data comes from the separate quality center's map while one
/// is in use, otherwise from the primary map too.
struct PeerCenterCostCalculator {
    primary: Arc<RwLock<MapSnapshot>>,
    quality: Arc<RwLock<MapSnapshot>>,
    frozen: FrozenMap,
    /// Present only while a separate quality center is in use.
    frozen_quality: Option<FrozenMap>,
    /// Primary and quality map generations.
    frozen_generation: (u64, u64),
    acknowledged_generation: (u64, u64),
}

/// One map snapshot with its freshness at capture time.
struct FrozenMap {
    snapshot: MapSnapshot,
    fresh: bool,
}

impl FrozenMap {
    fn capture(snapshot: &MapSnapshot, now: Instant) -> Self {
        Self {
            snapshot: snapshot.clone(),
            fresh: snapshot.is_fresh_at(now),
        }
    }
}

impl PeerCenterCostCalculator {
    fn new(primary: Arc<RwLock<MapSnapshot>>, quality: Arc<RwLock<MapSnapshot>>) -> Self {
        let generation = (
            primary.read().unwrap().generation(),
            quality.read().unwrap().generation(),
        );
        Self {
            primary,
            quality,
            frozen: FrozenMap {
                snapshot: MapSnapshot::new(),
                fresh: false,
            },
            frozen_quality: None,
            frozen_generation: generation,
            acknowledged_generation: (generation.0.wrapping_sub(1), generation.1),
        }
    }

    fn directed_cost(&self, src: PeerId, dst: PeerId) -> Option<i32> {
        self.frozen
            .snapshot
            .map()
            .get(&src)
            .and_then(|src_peer_info| src_peer_info.direct_peers.get(&dst))
            .map(|info| info.latency_ms)
    }

    fn quality_source(&self) -> &FrozenMap {
        self.frozen_quality.as_ref().unwrap_or(&self.frozen)
    }
}

impl RouteCostCalculatorInterface for PeerCenterCostCalculator {
    fn calculate_cost(&self, src: PeerId, dst: PeerId) -> i32 {
        if let Some(cost) = self.directed_cost(src, dst) {
            return cost;
        }
        self.directed_cost(dst, src).unwrap_or(500)
    }

    fn begin_update(&mut self) -> bool {
        let now = Instant::now();
        let primary = self.primary.read().unwrap();
        let quality = self.quality.read().unwrap();
        self.frozen = FrozenMap::capture(&primary, now);
        self.frozen_quality =
            (quality.center() != PeerId::default()).then(|| FrozenMap::capture(&quality, now));
        self.frozen_generation = (primary.generation_at(now), quality.generation_at(now));
        // Compare the generations captured above (under the snapshot
        // locks) against the acknowledged ones: a generation arriving
        // after an earlier `need_update` check is still reported
        // here, because the capture itself is the consumption point.
        self.frozen_generation != self.acknowledged_generation
    }

    fn end_update(&mut self) {
        self.acknowledged_generation = self.frozen_generation;
    }

    fn need_update(&self) -> bool {
        // The effective generations include clock-based expiry, so a
        // stale transition is visible even if every fetch is failing.
        let now = Instant::now();
        let current = (
            self.primary.read().unwrap().generation_at(now),
            self.quality.read().unwrap().generation_at(now),
        );
        current != self.acknowledged_generation
    }

    fn quality_snapshot(&self) -> Option<&MapSnapshot> {
        let source = self.quality_source();
        source.fresh.then_some(&source.snapshot)
    }

    fn quality_snapshot_status(&self) -> QualitySnapshotStatus {
        let source = self.quality_source();
        if source.fresh {
            QualitySnapshotStatus::Fresh
        } else if source.snapshot.last_success().is_some() {
            // A snapshot was received but was stale at capture time.
            QualitySnapshotStatus::Stale
        } else {
            QualitySnapshotStatus::Missing
        }
    }

    fn dump(&self) -> String {
        match self.quality_snapshot() {
            Some(snapshot) => format!(
                "peer-center snapshot center={} generation={} digest={}",
                snapshot.center(),
                snapshot.generation(),
                snapshot.digest()
            ),
            None => "peer-center snapshot stale or empty".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::peer_rpc::{DirectConnectedPeerInfo, PeerInfoForGlobalMap};

    fn response(rtt_ms: i32, digest: u64) -> GetGlobalPeerMapResponse {
        GetGlobalPeerMapResponse {
            global_peer_map: [(
                99,
                PeerInfoForGlobalMap {
                    direct_peers: [(
                        100,
                        DirectConnectedPeerInfo {
                            latency_ms: rtt_ms,
                            ..Default::default()
                        },
                    )]
                    .into_iter()
                    .collect(),
                    ..Default::default()
                },
            )]
            .into_iter()
            .collect(),
            digest: Some(digest),
        }
    }

    fn calculator_with(
        response: &GetGlobalPeerMapResponse,
        at: Instant,
    ) -> Arc<RwLock<MapSnapshot>> {
        let snapshot = Arc::new(RwLock::new(MapSnapshot::new()));
        {
            let mut snap = snapshot.write().unwrap();
            assert!(snap.observe_center(7, at));
            assert!(snap.apply_response(7, response, at));
        }
        snapshot
    }

    /// Calculator without a separate quality center.
    fn calculator(primary: Arc<RwLock<MapSnapshot>>) -> PeerCenterCostCalculator {
        PeerCenterCostCalculator::new(primary, Arc::new(RwLock::new(MapSnapshot::new())))
    }

    #[test]
    fn quality_center_election() {
        use CenterRole::{Primary, Quality};
        let flags = |quality_peer_center, is_public_server| PeerFeatureFlag {
            quality_peer_center,
            is_public_server,
            ..Default::default()
        };
        let (old, new) = (flags(false, false), flags(true, false));
        let (public_old, public_new) = (flags(false, true), flags(true, true));
        let elect = |role, me: PeerId, my_flags, others: &[(PeerId, PeerFeatureFlag)]| {
            let routes: Vec<_> = others
                .iter()
                .map(|&(peer_id, flags)| CoreRoute {
                    peer_id,
                    feature_flag: Some(flags),
                    ..Default::default()
                })
                .collect();
            elect_center(role, me, my_flags, &routes)
        };

        // Old peer 1 is everyone's primary; new peers 2 and 3 agree on
        // 2 as their own center, and old peers never use one.
        assert_eq!(elect(Primary, 3, new, &[(1, old), (2, new)]), Some(1));
        assert_eq!(elect(Primary, 1, old, &[(2, new), (3, new)]), Some(1));
        assert_eq!(elect(Quality, 3, new, &[(1, old), (2, new)]), Some(2));
        assert_eq!(elect(Quality, 2, new, &[(1, old), (3, new)]), Some(2));
        assert_eq!(elect(Quality, 1, old, &[(2, new), (3, new)]), None);

        // A quality-capable primary already keeps the fields.
        assert_eq!(elect(Quality, 3, new, &[(1, new), (2, old)]), None);
        assert_eq!(elect(Quality, 1, new, &[(2, new), (3, old)]), None);

        // Public servers are never elected by others, and a public
        // server joins the center its clients picked.
        assert_eq!(
            elect(Quality, 4, new, &[(1, old), (2, public_new), (3, new)]),
            Some(3)
        );
        assert_eq!(
            elect(Quality, 2, public_new, &[(1, old), (3, new), (4, new)]),
            Some(3)
        );
        assert_eq!(elect(Quality, 2, public_new, &[(1, old)]), None);
        assert_eq!(elect(Primary, 2, old, &[(1, public_old)]), Some(2));
        assert_eq!(elect(Primary, 2, new, &[]), None);
        assert_eq!(elect(Quality, 2, new, &[]), None);
    }

    /// With a separate quality center, quality data and its freshness
    /// come from that map while legacy costs stay on the primary, and
    /// starting or leaving the separate center triggers a rebuild.
    #[test]
    fn quality_calculator_uses_separate_quality_center() {
        let now = Instant::now();
        let primary = calculator_with(&response(10, 42), now);
        let quality = Arc::new(RwLock::new(MapSnapshot::new()));
        let mut calc = PeerCenterCostCalculator::new(primary.clone(), quality.clone());
        calc.begin_update();
        calc.end_update();
        assert_eq!(calc.quality_snapshot().unwrap().digest(), 42);

        // Separate center chosen but nothing fetched yet: the primary
        // map must not stand in, it may have stripped the profiles.
        quality.write().unwrap().observe_center(9, now);
        assert!(calc.need_update());
        assert!(calc.begin_update());
        calc.end_update();
        assert!(calc.quality_snapshot().is_none());
        assert_eq!(
            calc.quality_snapshot_status(),
            QualitySnapshotStatus::Missing
        );
        assert_eq!(calc.calculate_cost(99, 100), 10);

        assert!(
            quality
                .write()
                .unwrap()
                .apply_response(9, &response(70, 77), now)
        );
        assert!(calc.begin_update());
        calc.end_update();
        assert_eq!(calc.quality_snapshot().unwrap().digest(), 77);
        assert_eq!(calc.calculate_cost(99, 100), 10);

        // The primary became quality-capable: back to a single map.
        quality
            .write()
            .unwrap()
            .observe_center(PeerId::default(), now);
        assert!(calc.need_update());
        assert!(calc.begin_update());
        calc.end_update();
        assert_eq!(calc.quality_snapshot().unwrap().digest(), 42);
        assert!(!calc.need_update());
    }

    #[test]
    fn quality_calculator_acknowledges_only_captured_generation() {
        let now = Instant::now();
        let shared = calculator_with(&response(10, 42), now);
        let mut calc = calculator(shared.clone());

        calc.begin_update();
        let frozen = calc.quality_snapshot().expect("fresh snapshot");
        assert_eq!(frozen.digest(), 42);
        assert_eq!(calc.calculate_cost(99, 100), 10);

        // A newer map arriving during the rebuild stays pending after
        // end_update acknowledges only the captured generation.
        {
            let mut snap = shared.write().unwrap();
            assert!(snap.apply_response(7, &response(20, 43), now));
        }
        calc.end_update();
        assert!(calc.need_update());

        calc.begin_update();
        calc.end_update();
        assert!(!calc.need_update());
        assert_eq!(calc.calculate_cost(99, 100), 20);
    }

    #[test]
    fn quality_calculator_clock_expiry_and_identical_recovery() {
        let past = Instant::now() - Duration::from_secs(181);
        let shared = calculator_with(&response(10, 42), past);
        let mut calc = calculator(shared.clone());
        calc.acknowledged_generation = calc.frozen_generation;

        // No fetch intervenes: need_update sees the stale transition
        // from the clock alone.
        assert!(calc.need_update());
        calc.begin_update();
        assert!(calc.quality_snapshot().is_none());
        calc.end_update();
        assert!(!calc.need_update());

        // Recovery with an identical map and digest is a new
        // generation and rebuilds out of fallback.
        {
            let mut snap = shared.write().unwrap();
            assert!(snap.apply_response(7, &response(10, 42), Instant::now()));
        }
        assert!(calc.need_update());
        calc.begin_update();
        assert!(calc.quality_snapshot().is_some());
        calc.end_update();
        assert!(!calc.need_update());
    }

    #[test]
    fn quality_calculator_periodic_full_refresh_needs_no_rebuild() {
        // Full map 121 s ago, freshness extended by an unchanged
        // success 10 s ago: a periodic full fetch is due, but the
        // snapshot generation and rebuild state are unchanged.
        let now = Instant::now();
        let shared = calculator_with(&response(10, 42), now - Duration::from_secs(121));
        {
            let mut snap = shared.write().unwrap();
            assert!(snap.apply_response(
                7,
                &GetGlobalPeerMapResponse::default(),
                now - Duration::from_secs(10)
            ));
            assert_eq!(snap.request_digest_at(now), 0);
            assert_eq!(snap.effective_digest_at(now), 42);
        }
        let mut calc = calculator(shared.clone());
        calc.begin_update();
        calc.end_update();
        assert!(!calc.need_update());

        // The identical periodic full response is accepted with no
        // rebuild, and the request digest returns to the stored one.
        {
            let mut snap = shared.write().unwrap();
            assert!(snap.apply_response(7, &response(10, 42), now));
            assert_eq!(snap.request_digest_at(now), 42);
        }
        assert!(!calc.need_update());
    }

    #[tokio::test]
    async fn instance_service_rejects_stale_snapshot_but_serves_fresh() {
        fn service_with(snapshot: MapSnapshot) -> PeerCenterInstanceService {
            PeerCenterInstanceService {
                map_snapshot: Arc::new(RwLock::new(snapshot)),
            }
        }
        async fn serve(
            service: &PeerCenterInstanceService,
        ) -> Result<GetGlobalPeerMapResponse, rpc_types::error::Error> {
            service
                .get_global_peer_map(
                    BaseController::default(),
                    GetGlobalPeerMapRequest { digest: 0 },
                )
                .await
        }

        let now = Instant::now();
        // Uninitialized snapshot: error instead of an empty map
        // served as fresh with digest zero.
        assert!(serve(&service_with(MapSnapshot::new())).await.is_err());

        // Expired snapshot: error instead of the stale map served as
        // fresh content under digest zero.
        let past = now - Duration::from_secs(181);
        let mut stale = MapSnapshot::new();
        assert!(stale.observe_center(7, past));
        assert!(stale.apply_response(7, &response(10, 42), past));
        assert!(serve(&service_with(stale)).await.is_err());

        // Fresh snapshot: served with its stored digest.
        let mut fresh = MapSnapshot::new();
        assert!(fresh.observe_center(7, now));
        assert!(fresh.apply_response(7, &response(10, 42), now));
        let resp = serve(&service_with(fresh)).await.unwrap();
        assert_eq!(resp.digest, Some(42));
        assert!(resp.global_peer_map.contains_key(&99));

        // A fresh full response whose legitimate digest is zero is
        // still served: freshness, not the digest value, gates.
        let mut fresh_zero = MapSnapshot::new();
        assert!(fresh_zero.observe_center(7, now));
        assert!(fresh_zero.apply_response(7, &response(10, 0), now));
        let resp = serve(&service_with(fresh_zero)).await.unwrap();
        assert_eq!(resp.digest, Some(0));
        assert!(resp.global_peer_map.contains_key(&99));
    }

    #[test]
    fn quality_calculator_snapshot_status_distinguishes_stale_and_missing() {
        use crate::peers::route::quality::QualitySnapshotStatus;
        // Never captured a received map: missing, not stale.
        let empty = Arc::new(RwLock::new(MapSnapshot::new()));
        let mut calc = calculator(empty);
        assert_eq!(
            RouteCostCalculatorInterface::quality_snapshot_status(&calc),
            QualitySnapshotStatus::Missing
        );
        assert!(RouteCostCalculatorInterface::quality_snapshot(&calc).is_none());
        calc.begin_update();
        assert_eq!(
            RouteCostCalculatorInterface::quality_snapshot_status(&calc),
            QualitySnapshotStatus::Missing
        );

        // Fresh capture exposes the snapshot through the trait.
        let now = Instant::now();
        let shared = calculator_with(&response(10, 42), now);
        let mut calc = calculator(shared);
        calc.begin_update();
        assert_eq!(
            RouteCostCalculatorInterface::quality_snapshot_status(&calc),
            QualitySnapshotStatus::Fresh
        );
        assert_eq!(
            RouteCostCalculatorInterface::quality_snapshot(&calc)
                .unwrap()
                .digest(),
            42
        );

        // A received-but-expired snapshot is stale, distinct from missing.
        let past = Instant::now() - Duration::from_secs(181);
        let shared = calculator_with(&response(10, 42), past);
        let mut calc = calculator(shared);
        calc.begin_update();
        assert_eq!(
            RouteCostCalculatorInterface::quality_snapshot_status(&calc),
            QualitySnapshotStatus::Stale
        );
        assert!(RouteCostCalculatorInterface::quality_snapshot(&calc).is_none());
    }
}
