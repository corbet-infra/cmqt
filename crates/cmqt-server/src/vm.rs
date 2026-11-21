//! Two instant queries against VictoriaMetrics.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::engine::{Alert, Firing, Samples};

pub const TILE_QUERY: &str = "corbet:tile:value";
pub const ALERT_QUERY: &str = r#"ALERTS{alertstate="firing"}"#;

/// Charter D86: a warning colours a tile (orange) only once it has lasted. "Lasting" is defined ONCE, by the box's
/// recording rule `corbet:warning_lasting` (modules/observability/box.nix in infra); the rule decides what counts as
/// long enough. The recorded series keeps the `ALERTS` labels.
pub const LASTING_SERIES: &str = "corbet:warning_lasting";
/// The lasting series is refreshed at most this often (the box is an e2-micro).
const LASTING_REFRESH: Duration = Duration::from_secs(60);

type LabelSet = BTreeMap<String, String>;

/// The last good lasting result and when it was fetched; `None` until one succeeded.
static LASTING_CACHE: Mutex<Option<(Instant, Vec<LabelSet>)>> = Mutex::new(None);

/// Labels without `__name__` (the rollup drops it, the raw series keeps it).
fn label_set(metric: &Value) -> Option<LabelSet> {
    Some(
        metric
            .as_object()?
            .iter()
            .filter(|(k, _)| k.as_str() != "__name__")
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .collect(),
    )
}

/// The lasting warnings, cached for a minute; a failed query keeps the last good result,
/// and with none yet there are no lasting warnings (fail quiet).
fn lasting(agent: &ureq::Agent, base: &str) -> Vec<LabelSet> {
    let mut cache = LASTING_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((at, v)) = cache.as_ref()
        && at.elapsed() < LASTING_REFRESH
    {
        return v.clone();
    }
    match instant(agent, base, LASTING_SERIES) {
        Ok(r) => {
            let v: Vec<LabelSet> = r.iter().filter_map(|x| label_set(&x["metric"])).collect();
            *cache = Some((Instant::now(), v.clone()));
            v
        }
        Err(e) => {
            eprintln!("cmqt-server: lasting query: {e}");
            cache.as_ref().map(|(_, v)| v.clone()).unwrap_or_default()
        }
    }
}

/// Run a blocking instant query and return the `data.result` array.
fn instant(agent: &ureq::Agent, base: &str, query: &str) -> Result<Vec<Value>, String> {
    let url = format!("{}/api/v1/query", base.trim_end_matches('/'));
    let mut resp = agent
        .get(&url)
        .query("query", query)
        .call()
        .map_err(|e| e.to_string())?;
    let body: Value = resp.body_mut().read_json().map_err(|e| e.to_string())?;
    parse_result(&body)
}

/// `(device, subsystem)` of every firing `DeviceAttention` alert (the foveal collection's focus).
pub fn attention(base: &str) -> Result<Vec<(String, String)>, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let r = instant(
        &agent,
        base,
        r#"ALERTS{alertname="DeviceAttention",alertstate="firing"}"#,
    )?;
    Ok(attention_from(&r))
}

pub fn attention_from(result: &[Value]) -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = result
        .iter()
        .filter_map(|r| {
            Some((
                r["metric"]["device"].as_str()?.to_string(),
                r["metric"]["subsystem"].as_str()?.to_string(),
            ))
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

pub fn parse_result(body: &Value) -> Result<Vec<Value>, String> {
    if body.get("status").and_then(Value::as_str) != Some("success") {
        return Err("query status is not success".into());
    }
    body.pointer("/data/result")
        .and_then(Value::as_array)
        .cloned()
        .ok_or_else(|| "no data.result".to_string())
}

pub fn samples_from(result: &[Value]) -> Samples {
    let mut s = Samples::default();
    for r in result {
        let m = &r["metric"];
        let (Some(screen), Some(tile)) = (m["screen"].as_str(), m["tile"].as_str()) else {
            continue;
        };
        let Some(v) = r
            .pointer("/value/1")
            .and_then(Value::as_str)
            .and_then(|x| x.parse::<f64>().ok())
        else {
            continue;
        };
        s.insert(screen, tile, v);
    }
    s
}

/// `lasting`: label sets (without `__name__`) of the warnings that have lasted (D86).
pub fn firing_from(result: &[Value], lasting: &[LabelSet]) -> Firing {
    let alerts = result
        .iter()
        .filter_map(|r| {
            let labels = label_set(&r["metric"])?;
            let is_lasting = lasting.contains(&labels);
            Some(Alert {
                labels,
                lasting: is_lasting,
            })
        })
        .collect();
    Firing { alerts }
}

/// The tile and alert queries must succeed, otherwise the whole evaluation counts as
/// "VictoriaMetrics unreachable" (tiles become `unknown`).
pub fn fetch(base: &str) -> Result<(Samples, Firing), String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    let tiles = instant(&agent, base, TILE_QUERY)?;
    let alerts = instant(&agent, base, ALERT_QUERY)?;
    let lasting = lasting(&agent, base);
    Ok((samples_from(&tiles), firing_from(&alerts, &lasting)))
}

/// The configured pipeline check: `Ok(true)` when its result holds any series.
pub fn check(base: &str, query: &str) -> Result<bool, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    Ok(!instant(&agent, base, query)?.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_vector_results() {
        let body = json!({"status":"success","data":{"resultType":"vector","result":[
            {"metric":{"screen":"srv","tile":"ram"},"value":[1.0,"0.63"]},
            {"metric":{"screen":"srv","tile":"cpu"},"value":[1.0,"NaN"]},
            {"metric":{"tile":"orphan"},"value":[1.0,"1"]}
        ]}});
        let r = parse_result(&body).unwrap();
        let s = samples_from(&r);
        assert_eq!(s.get("srv", "ram"), Some(0.63));
        assert!(s.get("srv", "cpu").is_some_and(f64::is_nan));
        assert_eq!(s.get("", "orphan"), None);
    }

    #[test]
    fn rejects_error_status() {
        assert!(parse_result(&json!({"status":"error"})).is_err());
        assert!(parse_result(&json!({"status":"success","data":{}})).is_err());
    }

    #[test]
    fn reads_attention_pairs() {
        let r = vec![
            serde_json::json!({"metric":{"device":"srv","subsystem":"cpu"}}),
            serde_json::json!({"metric":{"device":"srv","subsystem":"cpu"}}),
            serde_json::json!({"metric":{"device":"x"}}),
        ];
        assert_eq!(
            attention_from(&r),
            vec![("srv".to_string(), "cpu".to_string())]
        );
    }

    #[test]
    fn reads_firing_alerts() {
        let r = vec![
            json!({"metric":{"alertname":"DeviceDown","host_name":"srv","alertstate":"firing"},"value":[1,"1"]}),
        ];
        let f = firing_from(&r, &[]);
        assert!(!f.alerts[0].lasting);
        assert_eq!(f.alerts[0].labels["host_name"], "srv");
        assert_eq!(f.alerts[0].labels["alertname"], "DeviceDown");
    }

    #[test]
    fn lasting_match_ignores_name_and_missing_result_is_quiet() {
        let r = vec![
            json!({"metric":{"__name__":"ALERTS","alertname":"W","alertstate":"firing","host_name":"srv"},"value":[1,"1"]}),
            json!({"metric":{"__name__":"ALERTS","alertname":"S","alertstate":"firing","host_name":"srv"},"value":[1,"1"]}),
        ];
        let rollup = json!({"alertname":"W","alertstate":"firing","host_name":"srv"});
        let l = vec![label_set(&rollup).unwrap()];
        let f = firing_from(&r, &l);
        assert!(f.alerts[0].lasting && !f.alerts[1].lasting);
        assert!(firing_from(&r, &[]).alerts.iter().all(|a| !a.lasting));
    }
}

/// The kiosk's system feed (cksk's host-feed schema, built from the box's `corbet:cksk_*` recordings): link rates and pool aggregates of srv.
/// Only what the recordings have: an interface or pool without data is left out, a field without data is absent (`speed_bps`, `util_pct`) or null.
/// `updated_at` is added by the caller, so the fingerprint of a document does not change with the clock.
pub const FEED_QUERY: &str = r#"{__name__=~"corbet:cksk_.*"}"#;

pub fn system_feed(base: &str) -> Result<Value, String> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into();
    Ok(feed_from(&instant(&agent, base, FEED_QUERY)?))
}

fn sample(r: &Value) -> Option<f64> {
    r["value"][1]
        .as_str()?
        .parse::<f64>()
        .ok()
        .filter(|v| v.is_finite())
}

/// Three significant figures: a rate that wobbles in the fifth digit must not be a new document (every one costs the box egress).
fn coarse(v: f64) -> f64 {
    if v == 0.0 {
        return 0.0;
    }
    let scale = 10f64.powi(v.abs().log10().floor() as i32 - 2);
    (v / scale).round() * scale
}

pub fn feed_from(result: &[Value]) -> Value {
    let mut net: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    let mut pools: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    for r in result {
        let (Some(name), Some(v)) = (r["metric"]["__name__"].as_str(), sample(r)) else {
            continue;
        };
        let m = &r["metric"];
        match name {
            "corbet:cksk_net_rx_bps"
            | "corbet:cksk_net_tx_bps"
            | "corbet:cksk_net_speed_bps"
            | "corbet:cksk_net_up" => {
                let Some(iface) = m["iface"].as_str() else {
                    continue;
                };
                let e = net.entry(iface.to_string()).or_default();
                match name {
                    "corbet:cksk_net_rx_bps" => e.insert("rx_bps".into(), coarse(v).into()),
                    "corbet:cksk_net_tx_bps" => e.insert("tx_bps".into(), coarse(v).into()),
                    "corbet:cksk_net_speed_bps" => e.insert("speed_bps".into(), v.round().into()),
                    _ => e.insert("state".into(), if v >= 1.0 { "up" } else { "down" }.into()),
                };
            }
            _ => {
                let Some(pool) = m["pool"].as_str() else {
                    continue;
                };
                let e = pools.entry(pool.to_string()).or_default();
                match name {
                    "corbet:cksk_pool_health" => {
                        if let Some(h) = m["health"].as_str() {
                            e.insert("health".into(), h.to_uppercase().into());
                        }
                    }
                    "corbet:cksk_pool_used_pct" => {
                        e.insert("used_pct".into(), ((v * 10.0).round() / 10.0).into());
                    }
                    "corbet:cksk_pool_read_bps" => {
                        e.insert("read_bps".into(), coarse(v).into());
                    }
                    "corbet:cksk_pool_write_bps" => {
                        e.insert("write_bps".into(), coarse(v).into());
                    }
                    "corbet:cksk_pool_temp_c" => {
                        e.insert("temp_c".into(), ((v * 10.0).round() / 10.0).into());
                    }
                    "corbet:cksk_pool_util_pct" => {
                        e.insert("util_pct".into(), v.round().into());
                    }
                    _ => {}
                }
            }
        }
    }
    let net: Vec<Value> = net
        .into_iter()
        .filter(|(_, e)| e.contains_key("rx_bps") && e.contains_key("tx_bps"))
        .map(|(iface, mut e)| {
            e.insert("iface".into(), iface.into());
            e.entry("state").or_insert_with(|| "up".into());
            Value::Object(e)
        })
        .collect();
    let pools: Vec<Value> = pools
        .into_iter()
        .map(|(name, mut e)| {
            e.insert("name".into(), name.into());
            e.entry("health").or_insert_with(|| "UNKNOWN".into());
            e.entry("read_bps").or_insert(0.0.into());
            e.entry("write_bps").or_insert(0.0.into());
            Value::Object(e)
        })
        .collect();
    serde_json::json!({ "net": net, "pools": pools })
}

#[cfg(test)]
mod feed_tests {
    use super::*;
    use serde_json::json;

    fn s(name: &str, labels: Value, v: &str) -> Value {
        let mut m = labels;
        m["__name__"] = name.into();
        json!({"metric": m, "value": [0, v]})
    }

    #[test]
    fn builds_the_hosts_feed_schema_from_the_recordings() {
        let r = vec![
            s(
                "corbet:cksk_net_rx_bps",
                json!({"iface":"bond0"}),
                "123456.7",
            ),
            s("corbet:cksk_net_tx_bps", json!({"iface":"bond0"}), "0"),
            s(
                "corbet:cksk_net_speed_bps",
                json!({"iface":"bond0"}),
                "2000000000",
            ),
            s("corbet:cksk_net_up", json!({"iface":"bond0"}), "1"),
            s("corbet:cksk_net_rx_bps", json!({"iface":"wt0"}), "5000"),
            s("corbet:cksk_net_tx_bps", json!({"iface":"wt0"}), "6000"),
            s("corbet:cksk_net_up", json!({"iface":"wt0"}), "0"),
            s(
                "corbet:cksk_pool_health",
                json!({"pool":"solid","health":"online"}),
                "1",
            ),
            s(
                "corbet:cksk_pool_used_pct",
                json!({"pool":"solid"}),
                "86.789",
            ),
            s(
                "corbet:cksk_pool_read_bps",
                json!({"pool":"solid"}),
                "1234567",
            ),
            s("corbet:cksk_pool_util_pct", json!({"pool":"solid"}), "12.4"),
            s("corbet:cksk_pool_temp_c", json!({"pool":"solid"}), "41.04"),
        ];
        let f = feed_from(&r);
        assert_eq!(
            f["net"][0],
            json!({"iface":"bond0","rx_bps":123000.0,"tx_bps":0.0,"speed_bps":2000000000.0,"state":"up"})
        );
        assert_eq!(f["net"][1]["state"], "down");
        assert!(f["net"][1].get("speed_bps").is_none());
        assert_eq!(f["pools"][0]["name"], "solid");
        assert_eq!(f["pools"][0]["health"], "ONLINE");
        assert_eq!(f["pools"][0]["used_pct"], 86.8);
        assert_eq!(f["pools"][0]["read_bps"], 1230000.0);
        assert_eq!(f["pools"][0]["write_bps"], 0.0);
        assert_eq!(f["pools"][0]["util_pct"], 12.0);
        assert_eq!(f["pools"][0]["temp_c"], 41.0);
    }

    #[test]
    fn an_interface_without_rates_and_a_wobble_in_the_fifth_digit() {
        let r = vec![s("corbet:cksk_net_up", json!({"iface":"br0"}), "1")];
        assert_eq!(feed_from(&r)["net"], json!([]));
        assert_eq!(coarse(123_449.0), coarse(123_001.0));
    }
}
