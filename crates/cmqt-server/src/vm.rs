//! Two instant queries against VictoriaMetrics.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::engine::{Alert, Firing, Samples};

pub const TILE_QUERY: &str = "corbet:tile:value";
pub const ALERT_QUERY: &str = r#"ALERTS{alertstate="firing"}"#;

// Charter D86: a warning colours a tile (orange) only once it has lasted. "Lasting" = the alert is
// firing in at least LASTING_SHARE of the LASTING_STEP steps of the last LASTING_WINDOW. A share, not
// "continuous": vmalert has no state restore, so every restart interrupts an alert for its `for`.
pub const LASTING_WINDOW: &str = "6h";
pub const LASTING_STEP: &str = "5m";
/// 0.9 of the 72 steps in 6 h / 5 m, rounded up: 65.
pub const LASTING_STEPS_MIN: u32 = 65;
/// The lasting query is refreshed at most this often (the box is an e2-micro).
const LASTING_REFRESH: Duration = Duration::from_secs(60);

/// The query for warnings that have lasted (criticals and attention rules are excluded).
pub fn lasting_query() -> String {
    format!(
        r#"count_over_time(ALERTS{{alertstate="firing",severity!="critical",kind!="attention"}}[{LASTING_WINDOW}:{LASTING_STEP}]) >= {LASTING_STEPS_MIN}"#
    )
}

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
    match instant(agent, base, &lasting_query()) {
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

    #[test]
    fn lasting_query_uses_constants() {
        assert!(lasting_query().contains("[6h:5m]) >= 65"));
    }
}
