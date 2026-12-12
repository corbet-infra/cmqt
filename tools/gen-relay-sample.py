#!/usr/bin/env python3
"""Generate neutral sample line protocol for training the relay's zstd dictionary.

usage: gen-relay-sample.py [out.lines]   (default: standard output)

The output has the shape of what `cmqt flush` packs into datagrams: Influx line protocol,
`metric,tag=value,... value=<number> <nanosecond timestamp>`, tags in alphabetical order, the lines
of one scrape in exposition order (one metric family after another). Every value that appears is
made up: example host names, addresses from the documentation ranges 192.0.2.0/24 and
2001:db8::/32, paths below /srv/example. Metric names are those of public exporters. It is
deterministic (fixed seed), so the dictionary can be reproduced byte for byte from this script.

Train with: python3 -I tools/train-relay-dict.py <out.lines> crates/cmqt-relay/dict/relay-v5.zdict
"""
import random
import sys

SEED = 5
TICKS = 40  # scrapes per target
TARGET_BYTES = 6 << 20
T0 = 1767225600  # seconds; any recent time has the same leading digits
rng = random.Random(SEED)

CLUSTERS = ["example", "demo"]
NODES = [f"node-{c}" for c in "abcdef"]
KUBE_NS = ["kube-system", "monitoring", "cert-manager", "example", "demo", "sample-app"]
APPS = ["web", "api", "worker", "db", "cache", "queue", "proxy", "docs"]
DATABASES = ["app_one", "app_two", "app_three", "postgres", "inventory", "reports"]
MOUNTS = [
    ("/", "/dev/sda2", "ext4"),
    ("/boot", "/dev/sda1", "vfat"),
    ("/nix", "/dev/nvme0n1p3", "xfs"),
    ("/var/lib/example", "/dev/mapper/example", "xfs"),
    ("/srv/example/data", "tank/example/data", "zfs"),
    ("/srv/example/media", "tank/example/media", "zfs"),
    ("/srv/example/backups", "tank/example/backups", "zfs"),
    ("/srv/example/cache", "tank/example/cache", "zfs"),
    ("/mnt/example/share", "remote:", "fuse.rclone"),
    ("/run", "tmpfs", "tmpfs"),
    ("/dev/shm", "tmpfs", "tmpfs"),
]
DISKS = ["sda", "sdb", "nvme0n1", "nvme1n1", "dm-0", "dm-1", "dm-2", "dm-3"]
NICS = ["eth0", "lo", "br0", "wg0", "veth1a2b3c4d"]
UNITS = [
    "example-web.service",
    "example-worker.service",
    "example-backup.service",
    "sshd.service",
    "chronyd.service",
    "cron.service",
]
VERBS = ["GET", "LIST", "WATCH", "POST", "PUT", "PATCH", "DELETE"]
RESOURCES = ["pods", "nodes", "configmaps", "secrets", "services", "deployments", "events"]
BUCKETS = ["0.005", "0.025", "0.1", "0.5", "1", "2.5", "5", "10", "30", "+Inf"]


def instance(i, port):
    kind = i % 3
    if kind == 0:
        return f"192.0.2.{10 + i}:{port}"
    if kind == 1:
        return f"[2001:db8::{10 + i:x}]:{port}"
    return f"{NODES[i]}.example.net:{port}"


def num(kind):
    if kind == "bool":
        return str(rng.randint(0, 1))
    if kind == "small":
        return str(rng.randint(0, 300))
    if kind == "big":
        return str(rng.randint(10**6, 10**12))
    if kind == "ts":
        return str(T0 + rng.randint(-10**6, 0))
    if kind == "frac":
        return f"{rng.random() * rng.choice([1, 10, 1000, 100000]):.{rng.choice([3, 6, 9])}f}"
    if kind == "cnt":
        return f"{rng.randint(0, 10**7)}.{rng.randint(0, 99)}" if rng.random() < 0.2 else str(rng.randint(0, 10**7))
    raise ValueError(kind)


def line(metric, tags, kind, ts, base):
    t = dict(base)
    t.update(tags)
    body = ",".join(f"{k}={t[k]}" for k in sorted(t))
    return f"{metric},{body} value={num(kind)} {ts}\n"


def node_exporter(i, ts, base):
    out = []
    for c in range(4):
        for mode in ["idle", "iowait", "irq", "nice", "softirq", "steal", "system", "user"]:
            out.append(line("node_cpu_seconds_total", {"cpu": str(c), "mode": mode}, "frac", ts, base))
    for m in ["node_load1", "node_load5", "node_load15"]:
        out.append(line(m, {}, "frac", ts, base))
    for m in ["MemTotal", "MemAvailable", "MemFree", "Cached", "Buffers", "Inactive_file", "Active_anon", "SwapTotal", "SwapFree"]:
        out.append(line(f"node_memory_{m}_bytes", {}, "big", ts, base))
    for m in ["size_bytes", "avail_bytes", "free_bytes", "files", "files_free", "readonly", "device_error", "purgeable_bytes"]:
        for mp, dev, fs in MOUNTS:
            kind = "bool" if m in ("readonly", "device_error") else "big"
            out.append(line(f"node_filesystem_{m}", {"device": dev, "fstype": fs, "mountpoint": mp}, kind, ts, base))
    for m in ["reads_completed_total", "reads_merged_total", "read_bytes_total", "read_time_seconds_total",
              "writes_completed_total", "writes_merged_total", "written_bytes_total", "write_time_seconds_total",
              "io_now", "io_time_seconds_total", "io_time_weighted_seconds_total", "discards_completed_total",
              "flush_requests_total"]:
        for d in DISKS:
            out.append(line(f"node_disk_{m}", {"device": d}, "frac" if "seconds" in m else "cnt", ts, base))
    for m in ["receive_bytes_total", "receive_packets_total", "receive_errs_total", "receive_drop_total",
              "transmit_bytes_total", "transmit_packets_total", "transmit_errs_total", "transmit_drop_total"]:
        for n in NICS:
            out.append(line(f"node_network_{m}", {"device": n}, "cnt", ts, base))
    for m in ["cpu_waiting", "io_waiting", "io_stalled", "memory_waiting", "memory_stalled", "irq_stalled"]:
        out.append(line(f"node_pressure_{m}_seconds_total", {}, "frac", ts, base))
    for m in ["node_netstat_Icmp6_InMsgs", "node_netstat_Ip6_OutOctets", "node_netstat_Udp_InErrors", "node_vmstat_oom_kill"]:
        out.append(line(m, {}, "cnt", ts, base))
    for u in UNITS:
        for st in ["active", "inactive", "failed"]:
            out.append(line("node_systemd_unit_state", {"name": u, "state": st, "type": "simple"}, "bool", ts, base))
    for m in ["node_zfs_zpool_dataset_nwritten", "node_zfs_zpool_dataset_writes", "node_zfs_zpool_dataset_zil_commit_count"]:
        for ds in ["tank/example/data", "tank/example/media", "tank/example/backups"]:
            out.append(line(m, {"dataset": ds, "zpool": "tank"}, "cnt", ts, base))
    return out


def kube(i, ts, base):
    out = []
    for ns in KUBE_NS:
        for a in APPS:
            pod = f"{ns}-{a}-{rng.getrandbits(32):08x}-{rng.getrandbits(20):05x}"
            for m in ["container_memory_usage_bytes", "container_memory_working_set_bytes",
                      "container_spec_memory_limit_bytes", "container_network_receive_bytes_total",
                      "container_network_transmit_bytes_total"]:
                out.append(line(m, {"container": a, "namespace": ns, "pod": pod}, "big", ts, base))
    for ns in KUBE_NS:
        for a in APPS:
            out.append(line("kube_pod_info", {"namespace": ns, "pod": f"{ns}-{a}-0", "host_ip": f"192.0.2.{10 + i}",
                                               "pod_ip": f"198.51.100.{rng.randint(2, 250)}", "uid": f"{rng.getrandbits(32):08x}"},
                            "bool", ts, base))
    for cond in ["Ready", "MemoryPressure", "DiskPressure", "PIDPressure", "NetworkUnavailable"]:
        for st in ["true", "false", "unknown"]:
            out.append(line("kube_node_status_condition", {"condition": cond, "node": NODES[i], "status": st}, "bool", ts, base))
    for ns in KUBE_NS:
        for a in APPS[:4]:
            for m in ["kubelet_volume_stats_available_bytes", "kubelet_volume_stats_capacity_bytes", "kubelet_volume_stats_used_bytes"]:
                out.append(line(m, {"namespace": ns, "persistentvolumeclaim": f"data-{a}-0"}, "big", ts, base))
    for j in range(6):
        out.append(line("kube_job_status_start_time", {"job_name": f"example-job-{j}-{rng.getrandbits(24):06x}", "namespace": "example"}, "ts", ts, base))
        out.append(line("kube_cronjob_status_last_successful_time", {"cronjob": f"example-cron-{j}", "namespace": "example"}, "ts", ts, base))
    return out


def apiserver(i, ts, base):
    out = []
    for verb in VERBS:
        for res in RESOURCES:
            for code in ["200", "201", "404", "409", "500"]:
                out.append(line("apiserver_request_total", {"code": code, "resource": res, "verb": verb, "version": "v1", "scope": "namespace", "component": "apiserver", "group": ""}, "cnt", ts, base))
    for verb in VERBS:
        for scope in ["cluster", "namespace", "resource"]:
            for le in BUCKETS:
                out.append(line("apiserver_request_sli_duration_seconds_bucket", {"le": le, "scope": scope, "verb": verb, "component": "apiserver", "group": "", "resource": "pods", "version": "v1"}, "cnt", ts, base))
    for m in ["etcd_disk_backend_commit_duration_seconds_count", "etcd_disk_backend_commit_duration_seconds_sum", "etcd_disk_wal_fsync_duration_seconds_bucket"]:
        for le in BUCKETS[:6]:
            out.append(line(m, {"le": le}, "cnt", ts, base))
    return out


def postgres(i, ts, base):
    out = []
    for m in ["xact_commit", "xact_rollback", "blks_hit", "blks_read", "deadlocks", "temp_bytes", "tup_fetched", "tup_inserted"]:
        for db in DATABASES:
            out.append(line(f"cnpg_pg_stat_database_{m}", {"cnpg_cluster": "pg-example", "datname": db}, "cnt", ts, base))
    for db in DATABASES:
        out.append(line("cnpg_pg_database_size_bytes", {"cnpg_cluster": "pg-example", "datname": db}, "big", ts, base))
        out.append(line("cnpg_pg_database_xid_age", {"cnpg_cluster": "pg-example", "datname": db}, "small", ts, base))
    for st in ["active", "idle", "idle in transaction", "disabled"]:
        out.append(line("cnpg_backends_by_state_backends", {"cnpg_cluster": "pg-example", "state": st}, "small", ts, base))
    for slot in ["slot_a", "slot_b"]:
        out.append(line("cnpg_pg_replication_slots_active", {"cnpg_cluster": "pg-example", "slot_name": slot, "slot_type": "physical", "database": ""}, "bool", ts, base))
        out.append(line("cnpg_pg_replication_slots_pg_wal_lsn_diff", {"cnpg_cluster": "pg-example", "slot_name": slot, "slot_type": "physical", "database": ""}, "big", ts, base))
    out.append(line("cnpg_pg_stat_archiver_failed_count", {"cnpg_cluster": "pg-example"}, "small", ts, base))
    return out


def certs(i, ts, base):
    out = []
    for ns in KUBE_NS[:4]:
        for a in APPS[:4]:
            tags = {"issuer_group": "cert-manager.io", "issuer_kind": "ClusterIssuer", "issuer_name": rng.choice(["example-ca", "example-acme"]),
                    "name": f"{a}-tls", "namespace": ns}
            for cond in ["True", "False", "Unknown"]:
                out.append(line("certmanager_certificate_ready_status", dict(tags, condition=cond), "bool", ts, base))
            out.append(line("certmanager_certificate_expiration_timestamp_seconds", tags, "ts", ts, base))
            out.append(line("certmanager_certificate_renewal_timestamp_seconds", tags, "ts", ts, base))
    for host in ["www.example.com", "api.example.net", "docs.example.org"]:
        out.append(line("probe_success", {"target": f"https://{host}/"}, "bool", ts, base))
        out.append(line("probe_ssl_earliest_cert_expiry", {"target": f"https://{host}/"}, "ts", ts, base))
    return out


def drbd(i, ts, base):
    out = []
    for r in ["example0", "example1", "example2", "example3"]:
        out.append(line("drbd_resource_role", {"drbd_resource_role": rng.choice(["Primary", "Secondary", "Unknown"]), "name": r}, "bool", ts, base))
        out.append(line("drbd_resource_maypromote", {"name": r}, "bool", ts, base))
        out.append(line("drbd_device_quorum", {"minor": str(rng.randint(0, 9)), "name": r, "volume": "0"}, "bool", ts, base))
        out.append(line("drbd_device_unintentionaldiskless", {"minor": str(rng.randint(0, 9)), "name": r, "volume": "0"}, "bool", ts, base))
        for peer in range(2):
            out.append(line("drbd_connection_state", {"conn_name": f"peer-{peer}", "drbd_connection_state": rng.choice(["Connected", "StandAlone", "Connecting"]), "name": r, "peer_node_id": str(peer + 1)}, "bool", ts, base))
            out.append(line("drbd_peerdevice_outofsync_bytes", {"conn_name": f"peer-{peer}", "minor": "1", "name": r, "peer_node_id": str(peer + 1), "volume": "0"}, "big", ts, base))
    return out


def runtime(job, ts, base):
    out = []
    for m in ["go_memstats_gc_sys_bytes", "go_memstats_next_gc_bytes", "go_memstats_last_gc_time_seconds",
              "process_cpu_seconds_total", "process_max_fds", "process_open_fds", "process_start_time_seconds"]:
        out.append(line(m, {}, "ts" if "time" in m else ("small" if "fds" in m else "big"), ts, base))
    for m, k in [("up", "bool"), ("scrape_duration_seconds", "frac"), ("scrape_samples_scraped", "small"),
                 ("scrape_samples_post_metric_relabeling", "small"), ("scrape_series_added", "small")]:
        out.append(line(m, {}, k, ts, base))
    return out


TARGETS = [
    ("node", 9100, node_exporter),
    ("kubelet", 10250, kube),
    ("apiserver", 6443, apiserver),
    ("postgres", 9187, postgres),
    ("cert-manager", 9402, certs),
    ("drbd", 9942, drbd),
]


def main():
    out = open(sys.argv[1], "w") if len(sys.argv) > 1 else sys.stdout
    written = 0
    for tick in range(TICKS):
        for i in range(len(NODES)):
            ts = (T0 + tick * 15 + i) * 10**9 + rng.randint(0, 999) * 10**6
            ts = ts - ts % 10**6
            cluster = CLUSTERS[i % len(CLUSTERS)]
            for job, port, fn in TARGETS:
                if job != "node" and rng.random() < 0.55:
                    continue
                base = {"cluster": cluster, "instance": instance(i, port), "job": job, "node": NODES[i]}
                for l in fn(i, ts, base) + runtime(job, ts, base):
                    out.write(l)
                    written += len(l)
        if written >= TARGET_BYTES:
            break
    if out is not sys.stdout:
        out.close()


main()
