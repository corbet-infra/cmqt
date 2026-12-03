//! The running service: ONE broker connection (both trees on it), one evaluation loop.
//!
//! Outgoing bytes are the budget of the box (1 GB/month free egress, charter D50): a tile is published only when its displayed value or state
//! changes (retained, so nothing is resent), `_online` is the only heartbeat (every
//! `online_every_s`, rounded up to whole evaluation ticks; see [`heartbeat_period_s`]), `_focus` goes out only when the set changes.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cmqt::{Online, OnlineState, Tree, topic};
use rumqttc::v5::mqttbytes::QoS;
use rumqttc::v5::mqttbytes::v5::PublishProperties;
use rumqttc::v5::mqttbytes::v5::{LastWill, LastWillProperties};
use rumqttc::v5::{AsyncClient, Event, EventLoop, MqttOptions, mqttbytes::v5::Packet};

use crate::config::Config;
use crate::dashboard::{self, Board};
use crate::engine::{self, Tracker};
use crate::vm;

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// One tree on the shared broker connection.
struct Link {
    tree: Tree,
    client: AsyncClient,
    /// Counts connects (ConnAck): a Link that has not seen the latest one republishes everything.
    connects: Arc<AtomicU64>,
    seen_connects: u64,
    tracker: Tracker,
    expiry: u32,
    last_online: Option<(Instant, String)>,
    online_every: Duration,
    /// Relative topics the current board publishes on this tree (rebuilt by every evaluation); the sweep keeps these.
    wanted: HashSet<String>,
    /// A clean-up of retained topics of removed boards is due (after a connect or a new board).
    clean_due: bool,
}

/// Connection options shared by the main connection and the clean-up sweep: broker address or WebSocket URL, keep-alive, credentials.
fn base_options(cfg: &Config, client_id: String) -> MqttOptions {
    let mut opts = MqttOptions::new(client_id, &cfg.broker_host, cfg.broker_port);
    opts.set_keep_alive(Duration::from_secs(120));
    if let Some(url) = &cfg.broker_url {
        opts = MqttOptions::new(opts.client_id(), url, 443);
        // Measured 2026-11-15: alwaysdata's proxy closes a WebSocket after 60 s without traffic
        // (keep-alive 120 and 60 both dropped every ~61 s and republished everything each time,
        // about 0.7 MB per hour); 30 s holds the connection (idle cost about 0.4 MB per day).
        opts.set_keep_alive(Duration::from_secs(30));
        opts.set_transport(rumqttc::Transport::wss_with_default_config());
    }
    if let (Some(u), Some(f)) = (&cfg.broker_user, &cfg.broker_password_file) {
        let pw = std::fs::read_to_string(f).unwrap_or_default();
        opts.set_credentials(u, pw.lines().next().unwrap_or("").trim());
    }
    opts
}

/// The single connection (it carries both trees). Its last will marks the INTERNAL tree offline; the public tree's `_online` is taken down by the
/// relay's box-silence watcher (a connection has only one will).
fn connect(cfg: &Config) -> Vec<Link> {
    let expiry = (3 * cfg.online_every_s).min(u32::MAX as u64) as u32;
    let tree = Tree::Internal;
    {
        let mut opts = base_options(cfg, format!("cmqt-server-{}", std::process::id()));
        let will_topic = format!("{}{}", tree.prefix(), topic::ONLINE);
        let will = serde_json::to_vec(&Online::offline()).unwrap_or_default();
        opts.set_last_will(LastWill::new(
            will_topic,
            will,
            QoS::AtLeastOnce,
            true,
            Some(LastWillProperties {
                delay_interval: None,
                payload_format_indicator: None,
                message_expiry_interval: Some(expiry),
                content_type: None,
                response_topic: None,
                correlation_data: None,
                user_properties: vec![],
            }),
        ));
        let (client, eventloop) = AsyncClient::new(opts, 1024);
        let connects = Arc::new(AtomicU64::new(1));
        tokio::spawn(drive(eventloop, connects.clone()));
        Tree::ALL
            .iter()
            .map(|t| Link {
                tree: *t,
                client: client.clone(),
                connects: connects.clone(),
                seen_connects: 0,
                tracker: Tracker::default(),
                expiry,
                last_online: None,
                online_every: Duration::from_secs(heartbeat_period_s(
                    cfg.interval_s,
                    cfg.online_every_s,
                )),
                wanted: HashSet::new(),
                clean_due: true,
            })
            .collect()
    }
}

impl Link {
    /// Queue a retained QoS 1 publish. Only `_online` carries a message expiry
    /// (3 x interval); everything else lives until it changes. A full queue
    /// (broker down) drops the message: the reconnect republishes everything.
    fn publish(&self, rel_topic: &str, payload: Vec<u8>) {
        let props = PublishProperties {
            message_expiry_interval: (rel_topic == topic::ONLINE).then_some(self.expiry),
            ..Default::default()
        };
        let topic = format!("{}{}", self.tree.prefix(), rel_topic);
        if let Err(e) =
            self.client
                .try_publish_with_properties(topic, QoS::AtLeastOnce, true, payload, props)
        {
            eprintln!("cmqt-server: {} publish dropped: {e}", self.tree.name());
        }
    }

    /// A live (not retained) QoS 0 message: the focus report; a late joiner must not see an old one.
    fn publish_live(&self, rel_topic: &str, payload: Vec<u8>) {
        let topic = format!("{}{}", self.tree.prefix(), rel_topic);
        if let Err(e) = self
            .client
            .try_publish(topic, QoS::AtLeastOnce, true, payload)
        // retained: a restarted relay reads the current set at once
        {
            eprintln!(
                "cmqt-server: {} focus publish dropped: {e}",
                self.tree.name()
            );
        }
    }

    fn put<T: serde::Serialize>(&mut self, rel_topic: &str, value: &T, fingerprint: &str) {
        self.wanted.insert(rel_topic.to_string());
        if self.tracker.should_publish(rel_topic, fingerprint)
            && let Ok(p) = serde_json::to_vec(value)
        {
            self.publish(rel_topic, p);
        }
    }
}

async fn drive(mut ev: EventLoop, connects: Arc<AtomicU64>) {
    loop {
        match ev.poll().await {
            Ok(Event::Incoming(Packet::ConnAck(_))) => {
                eprintln!("cmqt-server: connected");
                connects.fetch_add(1, Ordering::SeqCst);
            }
            Ok(_) => {}
            Err(e) => {
                eprintln!("cmqt-server: connection: {e}");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

enum Gen {
    Match,
    Mismatch,
}

fn check_generation(cfg: &Config, board: &Board) -> Gen {
    let Some(p) = &cfg.prometheus_manifest else {
        return Gen::Match;
    };
    match dashboard::read_generation(p) {
        Ok(g) if g == board.generation => Gen::Match,
        Ok(g) => {
            eprintln!(
                "cmqt-server: generation mismatch: dashboards {} vs rules {g}",
                board.generation
            );
            Gen::Mismatch
        }
        Err(e) => {
            eprintln!("cmqt-server: rules manifest unreadable: {e}");
            Gen::Mismatch
        }
    }
}

/// Why `_online` is degraded this evaluation, if it is (`cmqt::degraded`): VictoriaMetrics did not answer (`query`), it answers but holds
/// no recorded tile value although the board has tiles (`rules`: vmalert does not evaluate), the configured pipeline check failed while
/// the tile queries succeeded (`check-error`: a bad expression, not a dead VictoriaMetrics), or it returned a series (`check`). A dead VictoriaMetrics, vmalert or Alertmanager was silent before: `_online` said `online` all the same and the
/// relay's watcher, the one alarm that does not run on the box, never heard of it (bug hunt 2026-11-16, finding 3).
pub fn degraded_reason(
    board: &Board,
    vmres: Option<&(engine::Samples, engine::Firing)>,
    check: Option<Result<bool, String>>,
) -> Option<&'static str> {
    let has_tiles = board
        .internal
        .screens
        .iter()
        .any(|s| !s.greyed && !s.tiles.is_empty());
    match (vmres, check) {
        (None, _) => Some(cmqt::degraded::QUERY),
        (Some((samples, _)), _) if has_tiles && samples.is_empty() => Some(cmqt::degraded::RULES),
        (_, Some(Err(_))) => Some(cmqt::degraded::CHECK_ERROR),
        (_, Some(Ok(true))) => Some(cmqt::degraded::CHECK),
        _ => None,
    }
}

/// One evaluation for one tree.
fn evaluate(
    cfg: &Config,
    link: &mut Link,
    board: &Board,
    gen_state: &Gen,
    vmres: Option<&(engine::Samples, engine::Firing)>,
    degraded: Option<&'static str>,
    now: u64,
) {
    link.wanted.clear();
    let tree_board = board.tree(link.tree);
    let mismatch = matches!(gen_state, Gen::Mismatch);
    let mut statuses = Vec::new();
    for screen in &tree_board.screens {
        let lay = engine::layout(&board.generation, screen, tree_board);
        if let Ok(fp) = serde_json::to_string(&lay) {
            link.put(&topic::layout(&screen.name), &lay, &fp);
        }
        let mut msgs = Vec::new();
        for tile in &screen.tiles {
            let m = engine::compute_tile(
                link.tree,
                screen,
                tile,
                vmres.map(|r| &r.0),
                vmres.map(|r| &r.1),
                engine::aggregate_coverage(tree_board, tile, vmres.map(|r| &r.0)),
                now,
            );
            if !mismatch {
                let fp = engine::tile_fingerprint(&m);
                link.put(&topic::tile(&screen.name, &tile.id), &m, &fp);
            }
            msgs.push(m);
        }
        if let Some(topo) = &lay.topology {
            for (device, m) in engine::topology_tiles(
                topo,
                vmres.map(|r| &r.1),
                &|d| engine::node_lacks_data(tree_board, d, vmres.map(|r| &r.0)),
                now,
            ) {
                if !mismatch {
                    let fp = engine::tile_fingerprint(&m);
                    link.put(&topic::tile(&screen.name, &device), &m, &fp);
                }
                msgs.push(m);
            }
        }
        statuses.push((screen.name.clone(), engine::screen_has_issue(&msgs)));
    }
    let pl = engine::playlist(cfg.interval_s, &statuses);
    if let Ok(fp) = serde_json::to_string(&pl) {
        link.put(topic::PLAYLIST, &pl, &fp);
    }
    let online = Online {
        state: if mismatch {
            OnlineState::GenerationMismatch
        } else {
            OnlineState::Online
        },
        t: Some(now),
        // The period between heartbeats, not the evaluation interval: clients call the box unreachable after 3 x interval_s without one.
        interval_s: Some(link.online_every.as_secs()),
        generation: Some(board.generation.clone()),
        degraded: degraded.map(str::to_string),
    };
    // The heartbeat: when the state, the generation or the degradation changed, else every heartbeat period (online_every_s, default 120,
    // rounded up to whole ticks; not every evaluation: each message costs outgoing bytes on the box).
    let key = format!(
        "{:?}{:?}{:?}",
        online.state, online.generation, online.degraded
    );
    let due = match &link.last_online {
        Some((at, k)) => {
            *k != key
                || heartbeat_due(
                    at.elapsed(),
                    link.online_every,
                    Duration::from_secs(cfg.interval_s),
                )
        }
        None => true,
    };
    if due && let Ok(p) = serde_json::to_vec(&online) {
        link.publish(topic::ONLINE, p);
        link.last_online = Some((Instant::now(), key));
    }
}

/// The heartbeat period actually used: `online_every_s` rounded up to a whole number of evaluation ticks (the heartbeat is only checked on a
/// tick), never below one tick. `_online.interval_s` carries this period, so a client's staleness limit (3 x interval_s) is measured
/// against the real gap between heartbeats, not against the evaluation interval.
pub fn heartbeat_period_s(interval_s: u64, online_every_s: u64) -> u64 {
    let tick = interval_s.max(1);
    online_every_s.div_ceil(tick).max(1) * tick
}

/// Due when the last heartbeat is one period old, give or take half a tick: the ticks drift by milliseconds, and a strict `>=` let a
/// 120 s heartbeat slip to the next tick (180 s, exactly a client's limit when `_online` said 60).
fn heartbeat_due(elapsed: Duration, period: Duration, tick: Duration) -> bool {
    elapsed + tick / 2 >= period
}

/// Topics under a tree that this server publishes besides the tiles and layouts of the board (they are never cleared), or that another party owns.
/// Owned here: the tree-level `_online` and `_playlist`, the internal `_focus` and the kiosk feed `srv/_system`. They are listed statically because
/// `_focus` and `srv/_system` are published only when their content changes, so an evaluation does not always touch them.
fn owned_statically(rel: &str) -> bool {
    matches!(
        rel,
        topic::ONLINE | topic::PLAYLIST | "_focus" | "srv/_system"
    ) ||
    // `_maintenance` is published by cmqt-relay (maintpub.rs, `public/_maintenance` and `internal/_maintenance`): not ours, never cleared.
    rel == "_maintenance"
}

/// The retained topics (full names) that no board publishes any more: everything collected that is neither wanted nor owned by someone else.
fn stale_topics<'a>(
    collected: impl IntoIterator<Item = &'a str>,
    wanted: &[(Tree, HashSet<String>)],
) -> Vec<String> {
    let mut out: Vec<String> = collected
        .into_iter()
        .filter(|full| {
            wanted.iter().any(|(tree, set)| {
                full.strip_prefix(tree.prefix())
                    .is_some_and(|rel| !owned_statically(rel) && !set.contains(rel))
            })
        })
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Clear retained topics that the current boards no longer publish (a removed device leaves its tiles on the broker otherwise). Subscribes to
/// `<tree>/#` on a short-lived connection of its own, collects what arrives with the retain flag set (live forwards have it cleared), unsubscribes and
/// disconnects at once: the subscription must not receive the server's own tile traffic (egress budget). Stale topics get an empty retained
/// publish through the main client. Returns how many were cleared.
async fn sweep(
    cfg: &Config,
    client: &AsyncClient,
    wanted: &[(Tree, HashSet<String>)],
) -> Result<usize, String> {
    /// No retained message for this long after the last one: the set is complete (MQTT has no end marker).
    const QUIET: Duration = Duration::from_millis(1500);
    const LIMIT: Duration = Duration::from_secs(15);
    let (sweeper, mut ev) = AsyncClient::new(
        base_options(cfg, format!("cmqt-sweep-{}", std::process::id())),
        64,
    );
    let filters: Vec<String> = wanted
        .iter()
        .map(|(t, _)| format!("{}#", t.prefix()))
        .collect();
    for f in &filters {
        sweeper
            .subscribe(f, QoS::AtMostOnce)
            .await
            .map_err(|e| e.to_string())?;
    }
    let end = Instant::now() + LIMIT;
    let mut collected: HashSet<String> = HashSet::new();
    let mut subacks = 0;
    let mut last = Instant::now();
    loop {
        let wait = if subacks >= filters.len() {
            QUIET.saturating_sub(last.elapsed())
        } else {
            end.saturating_duration_since(Instant::now())
        };
        if wait.is_zero() || Instant::now() >= end {
            if subacks >= filters.len() {
                break;
            }
            return Err("no SUBACK in time".into());
        }
        match tokio::time::timeout(wait, ev.poll()).await {
            Err(_) => continue,
            Ok(Err(e)) => return Err(e.to_string()),
            Ok(Ok(Event::Incoming(Packet::SubAck(_)))) => {
                subacks += 1;
                last = Instant::now();
            }
            Ok(Ok(Event::Incoming(Packet::Publish(p)))) => {
                // An empty retained payload is a deletion marker, not a topic; a live forward is not retained.
                if p.retain && !p.payload.is_empty() {
                    collected.insert(String::from_utf8_lossy(&p.topic).to_string());
                    last = Instant::now();
                }
            }
            Ok(Ok(_)) => {}
        }
    }
    for f in &filters {
        let _ = sweeper.unsubscribe(f).await;
    }
    let mut unacks = 0;
    let done = Instant::now() + Duration::from_secs(3);
    while unacks < filters.len() {
        let left = done.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, ev.poll()).await {
            Ok(Ok(Event::Incoming(Packet::UnsubAck(_)))) => unacks += 1,
            Ok(Ok(_)) => {}
            _ => break,
        }
    }
    let _ = sweeper.disconnect().await;
    let stale = stale_topics(collected.iter().map(String::as_str), wanted);
    let mut cleared = 0;
    for t in stale {
        match client.try_publish(t.clone(), QoS::AtLeastOnce, true, Vec::<u8>::new()) {
            Ok(()) => cleared += 1,
            Err(e) => eprintln!("cmqt-server: clearing {t} dropped: {e}"),
        }
    }
    Ok(cleared)
}

pub async fn run(cfg: Config) -> Result<(), String> {
    let manifest = cfg.dashboards_dir.join("manifest.json");
    let mut board = dashboard::load(&cfg.dashboards_dir)?;
    eprintln!("cmqt-server: generation {}", board.generation);
    let mut links: Vec<Link> = connect(&cfg);
    let mut tick = tokio::time::interval(Duration::from_secs(cfg.interval_s));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| e.to_string())?;
    // The foveal focus (contract section 8): the (device, subsystem) pairs whose DeviceAttention alert is firing, as a live message on `internal/_focus`.
    // VictoriaMetrics is asked every 15 s (local, free), but a report goes out only when the set CHANGED (and once after every (re)connect): the box pays for every
    // message. The relay must not treat silence as "nothing is firing" (the heartbeat is each tree's `_online`, every heartbeat period).
    let mut last_focus: Option<(String, u64)> = None;
    // The kiosk's system feed (cksk, owner 2026-11-21: it runs off the relay, not a file on srv): link rates and pool aggregates as ONE retained document
    // `internal/srv/_system` in the old host feed's schema. Every 30 s the box is asked; it is published only when the document CHANGED (and once after every
    // (re)connect), because the box pays for every message (egress budget, D50). Clients ignore topics whose last segment starts with `_`; liveness is `_online`.
    let mut last_feed: Option<(String, u64)> = None;
    let mut feed = tokio::time::interval(Duration::from_secs(30));
    feed.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut focus = tokio::time::interval(Duration::from_secs(15));
    focus.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = focus.tick() => {
                let url = cfg.victoria_url.clone();
                if let Ok(Ok(pairs)) = tokio::task::spawn_blocking(move || vm::attention(&url)).await
                    && let Some(link) = links.iter().find(|l| l.tree.name() == "internal")
                {
                    let connects = link.connects.load(Ordering::SeqCst);
                    let key = serde_json::to_string(&pairs).unwrap_or_default();
                    if last_focus.as_ref() != Some(&(key.clone(), connects))
                        && let Ok(p) = serde_json::to_vec(&serde_json::json!({"t": now_s(), "firing": pairs}))
                    {
                        link.publish_live("_focus", p);
                        last_focus = Some((key, connects));
                    }
                }
                continue;
            }
            _ = feed.tick() => {
                let url = cfg.victoria_url.clone();
                if let Ok(Ok(doc)) = tokio::task::spawn_blocking(move || vm::system_feed(&url)).await
                    && doc["net"].as_array().is_some_and(|a| !a.is_empty())
                    && let Some(link) = links.iter().find(|l| l.tree.name() == "internal")
                {
                    let connects = link.connects.load(Ordering::SeqCst);
                    let key = doc.to_string();
                    if last_feed.as_ref() != Some(&(key.clone(), connects)) {
                        let mut full = doc;
                        full["updated_at"] = now_s().into();
                        if let Ok(p) = serde_json::to_vec(&full) {
                            link.publish("srv/_system", p);
                            last_feed = Some((key, connects));
                        }
                    }
                }
                continue;
            }
            _ = tokio::signal::ctrl_c() => break,
            _ = term.recv() => break,
        }
        // A new generation replaces the board; a broken one keeps the old (§6).
        match dashboard::read_generation(&manifest) {
            Ok(g) if g != board.generation => match dashboard::load(&cfg.dashboards_dir) {
                Ok(b) => {
                    eprintln!("cmqt-server: new generation {}", b.generation);
                    board = b;
                    links.iter_mut().for_each(|l| {
                        l.tracker.clear();
                        l.clean_due = true;
                    });
                }
                Err(e) => eprintln!("cmqt-server: new dashboards rejected, keeping old: {e}"),
            },
            Ok(_) => {}
            Err(e) => eprintln!("cmqt-server: manifest: {e}"),
        }
        let gen_state = check_generation(&cfg, &board);
        let (vmres, degraded) = if matches!(gen_state, Gen::Match) {
            let url = cfg.victoria_url.clone();
            let q = cfg.degraded_query.clone();
            let run = move || {
                let r = vm::fetch(&url);
                let c = match (&r, q) {
                    (Ok(_), Some(q)) => Some(vm::check(&url, &q)),
                    _ => None,
                };
                (r, c)
            };
            let (vmres, check) = match tokio::task::spawn_blocking(run).await {
                Ok((Ok(r), c)) => (Some(r), c),
                Ok((Err(e), _)) => {
                    eprintln!("cmqt-server: victoriametrics: {e}");
                    (None, None)
                }
                Err(e) => {
                    eprintln!("cmqt-server: query task: {e}");
                    (None, None)
                }
            };
            if let Some(Err(e)) = &check {
                eprintln!("cmqt-server: degraded_query: {e}");
            }
            let d = degraded_reason(&board, vmres.as_ref(), check);
            (vmres, d)
        } else {
            (None, None)
        };
        let now = now_s();
        for link in &mut links {
            let connects = link.connects.load(Ordering::SeqCst);
            if connects != link.seen_connects {
                link.seen_connects = connects;
                link.tracker.clear();
                link.last_online = None;
                link.clean_due = true;
            }
            evaluate(
                &cfg,
                link,
                &board,
                &gen_state,
                vmres.as_ref(),
                degraded,
                now,
            );
        }
        if links.iter().any(|l| l.clean_due)
            && !matches!(gen_state, Gen::Mismatch)
            && let Some(first) = links.first()
        {
            let client = first.client.clone();
            let wanted: Vec<(Tree, HashSet<String>)> =
                links.iter().map(|l| (l.tree, l.wanted.clone())).collect();
            match sweep(&cfg, &client, &wanted).await {
                Ok(n) => {
                    if n > 0 {
                        eprintln!("cmqt-server: cleared {n} retained topics of removed boards");
                    }
                    links.iter_mut().for_each(|l| l.clean_due = false);
                }
                Err(e) => eprintln!("cmqt-server: retained clean-up postponed: {e}"),
            }
        }
    }
    // Clean shutdown: a normal DISCONNECT does not fire the will, so say it.
    for link in &links {
        if let Ok(p) = serde_json::to_vec(&Online::offline()) {
            link.publish(topic::ONLINE, p);
        }
        let _ = link.client.disconnect().await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heartbeat_period_is_whole_ticks_and_never_slips_a_tick() {
        assert_eq!(heartbeat_period_s(60, 120), 120);
        assert_eq!(heartbeat_period_s(60, 100), 120);
        assert_eq!(heartbeat_period_s(60, 30), 60);
        assert_eq!(heartbeat_period_s(30, 120), 120);
        let (period, tick) = (Duration::from_secs(120), Duration::from_secs(60));
        // The second tick after a heartbeat arrives a few milliseconds early or late: due either way, never only on the third.
        assert!(heartbeat_due(Duration::from_millis(119_990), period, tick));
        assert!(heartbeat_due(Duration::from_millis(120_010), period, tick));
        assert!(!heartbeat_due(Duration::from_millis(60_010), period, tick));
    }
    use crate::dashboard::{Screen, TileDef, TreeBoard};
    use cmqt::Grid;

    fn board(with_tiles: bool) -> Board {
        let tile = TileDef {
            id: "ram".into(),
            title: "ram".into(),
            grid: Grid {
                x: 0,
                y: 0,
                w: 8,
                h: 4,
            },
            unit: None,
            decimals: None,
            steps: vec![],
            alerts: vec![],
            link: None,
            scope: Default::default(),
            record: ("srv".into(), "ram".into()),
        };
        let screen = Screen {
            name: "srv".into(),
            title: "srv".into(),
            kind: "device".into(),
            greyed: false,
            tiles: if with_tiles { vec![tile] } else { vec![] },
            topology: None,
        };
        Board {
            generation: "g".into(),
            public: TreeBoard::default(),
            internal: TreeBoard {
                screens: vec![screen],
            },
        }
    }

    #[test]
    fn degraded_when_victoria_fails_rules_stop_or_the_check_fires() {
        let b = board(true);
        let mut s = engine::Samples::default();
        let empty = (engine::Samples::default(), engine::Firing::default());
        s.insert("srv", "ram", 0.5);
        let ok = (s, engine::Firing::default());
        assert_eq!(degraded_reason(&b, None, None), Some("query"));
        // a failing check is its own reason, not "VictoriaMetrics does not answer" (review 2026-11-16, finding 7)
        assert_eq!(
            degraded_reason(&b, Some(&ok), Some(Err("x".into()))),
            Some("check-error")
        );
        assert_eq!(degraded_reason(&b, Some(&empty), None), Some("rules"));
        assert_eq!(
            degraded_reason(&b, Some(&empty), Some(Ok(true))),
            Some("rules")
        );
        assert_eq!(
            degraded_reason(&b, Some(&ok), Some(Ok(true))),
            Some("check")
        );
        assert_eq!(degraded_reason(&b, Some(&ok), Some(Ok(false))), None);
        assert_eq!(degraded_reason(&b, Some(&ok), None), None);
        // a board without tiles records nothing: an empty answer is no sign of broken rules
        assert_eq!(degraded_reason(&board(false), Some(&empty), None), None);
    }

    #[test]
    fn stale_topics_keep_wanted_owned_and_foreign() {
        let wanted = vec![
            (Tree::Public, HashSet::from(["srv/ram".to_string()])),
            (Tree::Internal, HashSet::from(["srv/ram".to_string()])),
        ];
        let got = stale_topics(
            [
                "public/srv/ram",
                "public/gone/alive",
                "public/_maintenance",
                "public/_online",
                "internal/_focus",
                "internal/srv/_system",
                "internal/gone/_layout",
                "internal/_maintenance",
                "elsewhere/x",
            ],
            &wanted,
        );
        assert_eq!(got, ["internal/gone/_layout", "public/gone/alive"]);
    }
}
