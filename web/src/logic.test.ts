import assert from "node:assert/strict";
import { test } from "node:test";

import {
  alertsSupport,
  base64UrlBytes,
  basicAuth,
  colourClass,
  issueOrange,
  freshness,
  parseHost,
  screenUrl,
  stackOrder,
} from "./logic.ts";
import { layoutTopology } from "./topology.ts";

test("screen comes from the host name, never from a path", () => {
  assert.deepEqual(parseHost("status.corbet.ch"), { screen: "overview", tld: "ch" });
  assert.deepEqual(parseHost("fra-0.status.corbet.internal"), { screen: "fra-0", tld: "internal" });
  assert.deepEqual(parseHost("k8s.fra.brh.status.corbet.ch"), { screen: "k8s.fra.brh", tld: "ch" });
  assert.deepEqual(parseHost("SRV.Status.Corbet.CH"), { screen: "srv", tld: "ch" });
  assert.equal(parseHost("example.com"), null);
  assert.equal(parseHost("status.corbet.ch.evil.com"), null);
  assert.equal(parseHost("overview.status.corbet.ch"), null, "the overview is the bare name only");
  assert.equal(parseHost("-x.status.corbet.ch"), null);
});

test("links are the other screen's own host name and never from odd names", () => {
  assert.equal(screenUrl("srv", "ch"), "https://srv.status.corbet.ch/");
  assert.equal(screenUrl("k8s.fra.brh", "internal"), "https://k8s.fra.brh.status.corbet.internal/");
  assert.equal(screenUrl("overview", "internal"), "https://status.corbet.internal/");
  assert.equal(screenUrl("javascript:alert(1)", "ch"), null);
  assert.equal(screenUrl("a/b", "ch"), null);
});

test("liveness: offline, mismatch, time since _online was received", () => {
  const on = { state: "online" as const, t: 1000, interval_s: 30 };
  assert.equal(freshness(10_000, on), "fresh");
  assert.equal(freshness(90_000, on), "fresh");
  assert.equal(freshness(90_001, on), "unreachable");
  assert.equal(freshness(null, on), "unreachable", "never received");
  assert.equal(freshness(1000, null), "unreachable");
  assert.equal(freshness(1000, { state: "offline" }), "unreachable");
  assert.equal(freshness(1000, { state: "generation-mismatch" }), "updating");
  // a degraded box is still live for the screens: its tiles say unknown on their own
  assert.equal(freshness(1000, { ...on, degraded: "query" }), "fresh");
});

test("colours map to classes", () => {
  assert.equal(colourClass("green"), "c-green");
  assert.equal(colourClass("dark-red"), "c-red");
  assert.equal(colourClass("#ff00ff"), "c-none");
});

test("phone stack order is top to bottom, left to right", () => {
  const g = (x: number, y: number) => ({ x, y, w: 8, h: 4 });
  const ids = stackOrder([
    { id: "c", title: "", grid: g(8, 4) },
    { id: "b", title: "", grid: g(8, 0) },
    { id: "a", title: "", grid: g(0, 0) },
  ]).map((t) => t.id);
  assert.deepEqual(ids, ["a", "b", "c"]);
});

test("topology places boxes by group, row and column and drops dangling edges", () => {
  const s = layoutTopology({
    nodes: [
      { device: "fra-0", group: "frankfurt", row: 0, col: 0 },
      { device: "fra-1", group: "frankfurt", row: 0, col: 1, planned: true },
      { device: "srv", group: "home", row: 0, col: 0 },
    ],
    edges: [
      { from: "fra-0", to: "fra-1" },
      { from: "fra-0", to: "ghost" },
    ],
    brackets: [{ name: "k8s", members: ["fra-0", "fra-1", "nobody"] }],
  });
  assert.equal(s.boxes.length, 3);
  const [a, b] = s.boxes;
  assert.ok(a && b && b.x > a.x && a.y === b.y);
  const srv = s.boxes.find((x) => x.device === "srv");
  assert.ok(srv && srv.y > a.y, "home is below frankfurt");
  assert.equal(s.edges.length, 1);
  assert.equal(s.brackets.length, 1);
  assert.equal(s.boxes.find((x) => x.device === "fra-1")?.planned, true);
});

test("issueOrange: only an issue with the orange colour", () => {
  assert.equal(issueOrange("issue", "orange"), true);
  assert.equal(issueOrange("issue", "red"), false);
  assert.equal(issueOrange("issue", undefined), false);
  assert.equal(issueOrange("ok", "orange"), false);
});

test("alerts need the Push API; an iPhone gets it only for the installed page", () => {
  const all = { serviceWorker: true, pushManager: true, notification: true, ios: false, standalone: false };
  assert.equal(alertsSupport(all), "ready");
  assert.equal(alertsSupport({ ...all, ios: true, standalone: true }), "ready");
  // Safari on iOS in a browser tab has no PushManager: the hint to install comes first.
  assert.equal(alertsSupport({ ...all, pushManager: false, ios: true }), "install-first");
  assert.equal(alertsSupport({ ...all, pushManager: false, notification: false, ios: true }), "install-first");
  // Installed and still without it (an old iOS), or any other browser without it.
  assert.equal(alertsSupport({ ...all, pushManager: false, ios: true, standalone: true }), "unsupported");
  assert.equal(alertsSupport({ ...all, serviceWorker: false }), "unsupported");
  assert.equal(alertsSupport({ ...all, notification: false }), "unsupported");
});

test("a VAPID key is decoded from base64url and the screen login is HTTP Basic", () => {
  assert.deepEqual([...base64UrlBytes("BP4z")], [0x04, 0xfe, 0x33]);
  assert.deepEqual([...base64UrlBytes("_-8")], [0xff, 0xef]);
  assert.deepEqual([...base64UrlBytes("_-8=")], [0xff, 0xef]);
  assert.equal(base64UrlBytes("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8").length, 65);
  assert.equal(basicAuth("screen", "pa:ss"), `Basic ${Buffer.from("screen:pa:ss").toString("base64")}`);
  assert.equal(basicAuth("screen", "z\u00fcrich"), `Basic ${Buffer.from("screen:z\u00fcrich", "utf8").toString("base64")}`);
});
