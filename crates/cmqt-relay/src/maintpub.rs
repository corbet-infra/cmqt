//! The maintenance marker as retained MQTT topics (`public/_maintenance`, `internal/_maintenance`): the status pages read it
//! with their live data instead of polling the relay over HTTP (infra charter D96: the public page goes through a Cloudflare
//! Worker, one request per viewer connection, nothing polled through it). Published on every (re)connect, because the broker
//! keeps nothing across its restart, and on every change of the marker.

use rumqttc::{Client, Event, MqttOptions, Packet, QoS, Transport};
use serde::Deserialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// `wss://host/path` of the relay's Mosquitto, a login that may write the two topics.
    pub mqtt_url: String,
    pub user: String,
    pub password_file: String,
}

pub const TOPICS: [&str; 2] = ["public/_maintenance", "internal/_maintenance"];

static TX: OnceLock<mpsc::Sender<()>> = OnceLock::new();

/// Tell the publisher that the marker changed (a no-op without `maintenance_mqtt`).
pub fn changed() {
    if let Some(t) = TX.get() {
        let _ = t.send(());
    }
}

fn publish(c: &Client) {
    let body = crate::http::maint_json();
    for t in TOPICS {
        if let Err(e) = c.try_publish(t, QoS::AtLeastOnce, true, body.clone()) {
            eprintln!("cmqt flush: maintenance topic {t}: {e}");
        }
    }
}

/// Spawn the publisher. A missing password file is an error; connection failures are retried every 5 s.
pub fn spawn(cfg: Config) -> Result<(), String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pw = crate::watch::read_line(&cfg.password_file)?;
    let (tx, rx) = mpsc::channel::<()>();
    let _ = TX.set(tx);
    let rx = Arc::new(Mutex::new(rx));
    std::thread::spawn(move || {
        loop {
            let mut o = MqttOptions::new(
                format!("cmqt-maint-{}", std::process::id()),
                &cfg.mqtt_url,
                443,
            );
            o.set_keep_alive(Duration::from_secs(30));
            o.set_credentials(&cfg.user, &pw);
            o.set_transport(Transport::wss_with_default_config());
            let (client, mut conn) = Client::new(o, 16);
            let stop = Arc::new(AtomicBool::new(false));
            let (c2, r2, s2) = (client.clone(), rx.clone(), stop.clone());
            let changes = std::thread::spawn(move || {
                while !s2.load(Ordering::Relaxed) {
                    let got = r2
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .recv_timeout(Duration::from_secs(1));
                    match got {
                        Ok(()) => publish(&c2),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break,
                    }
                }
            });
            for ev in conn.iter() {
                match ev {
                    Ok(Event::Incoming(Packet::ConnAck(_))) => publish(&client),
                    Ok(_) => {}
                    Err(e) => {
                        eprintln!("cmqt flush: maintenance topic connection: {e}");
                        break;
                    }
                }
            }
            stop.store(true, Ordering::Relaxed);
            let _ = changes.join();
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    Ok(())
}
