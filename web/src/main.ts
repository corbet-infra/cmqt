import mqtt from "mqtt";

import {
  colourClass,
  issueOrange,
  freshness,
  parseHost,
  screenUrl,
  stackOrder,
  type HostInfo,
  type Layout,
  type Online,
  type TileMsg,
} from "./logic.ts";
import { mountAlerts } from "./push.ts";
import { drawTopology, paintNode } from "./topology.ts";

// Maintenance marker of the relay (set by an operator): shown as a banner above the board. It arrives as the retained topic
// <tree>/_maintenance with the live data (infra charter D96: nothing is polled through the public door's Worker).
const banner = document.createElement("div");
banner.setAttribute("role", "status");
banner.style.cssText = "display:none;padding:6px 12px;background:#b26a00;color:#fff;font:14px system-ui;text-align:center";
document.body.prepend(banner);
function showMaintenance(j: { maintenance: { reason: string } | null } | null): void {
  banner.textContent = j?.maintenance ? `maintenance: ${j.maintenance.reason}` : "";
  banner.style.display = j?.maintenance ? "block" : "none";
}

const app = document.getElementById("app") as HTMLElement;
const overlay = document.getElementById("overlay") as HTMLElement;

// The browser derives everything from its own host name. For local work the
// query string can stand in for the screen: ?screen=srv&tld=internal
const q = new URLSearchParams(location.search);
const fromHost = parseHost(location.hostname);
const host: HostInfo | null =
  fromHost ?? (q.get("screen") ? { screen: q.get("screen") as string, tld: q.get("tld") === "ch" ? "ch" : "internal" } : null);
// The relay serves both trees on one broker; the tree is the topic prefix. The broker is the page's own origin: the scheme
// decides the service (https for the page, wss for the data, infra charter D87), so no provider host name and no path appear.
// Nothing a link says can name another broker: the page sends the screen login there. Only the build can
// (CMQT_BROKER, for local work; see build.mjs).
declare const __BROKER__: string;
const brokerUrl = __BROKER__ || `wss://${location.host}`;
const tree = host?.tld === "ch" ? "public" : "internal";
// The relay's push endpoints are reached under the page's own origin (/push/...). Nothing a link or the page's content
// says can change that: the screen password and the subscription go there. Only the build can name another address
// (CMQT_PUSH_BASE, for development; see build.mjs).
declare const __PUSH_BASE__: string;
const pushBase = __PUSH_BASE__.replace(/\/+$/, "");

// The public tree is anonymous. The internal tree needs the screen login,
// asked once per browser session and never put in the URL or the page.
function credentials(): { username?: string; password?: string } {
  if (tree === "public") return {};
  try {
    let u = sessionStorage.getItem("cmqt-user");
    let p = sessionStorage.getItem("cmqt-pass");
    if (!u || !p) {
      u = window.prompt("Screen user", "screen");
      p = u ? window.prompt("Password") : null;
      if (u && p) {
        sessionStorage.setItem("cmqt-user", u);
        sessionStorage.setItem("cmqt-pass", p);
      }
    }
    return u && p ? { username: u, password: p } : {};
  } catch {
    return {};
  }
}

let online: Online | null = null;
let onlineAt: number | null = null; // performance.now() at the last _online
let layout: Layout | null = null;
const tiles = new Map<string, TileMsg>();
const nodes = new Map<string, HTMLElement>();
let connected = false;
let topologySvg: SVGSVGElement | null = null;

function now(): number {
  return Math.floor(Date.now() / 1000);
}

function showOverlay(text: string | null): void {
  overlay.hidden = text === null;
  overlay.textContent = text ?? "";
  app.classList.toggle("blanked", text !== null);
}

function buildTile(t: Layout["tiles"][number], tld: HostInfo["tld"]): HTMLElement {
  const href = t.link ? screenUrl(t.link, tld) : null;
  const root = document.createElement(href ? "a" : "div");
  if (href) (root as HTMLAnchorElement).href = href;
  root.className = "tile";
  root.style.setProperty("--x", String(t.grid.x));
  root.style.setProperty("--y", String(t.grid.y));
  root.style.setProperty("--w", String(t.grid.w));
  // Very tall panels are capped: the board is a status view, not a canvas.
  root.style.setProperty("--h", String(Math.min(t.grid.h, 12)));
  const title = document.createElement("span");
  title.className = "tile-title";
  title.textContent = t.title;
  const value = document.createElement("span");
  value.className = "tile-value";
  value.textContent = "…";
  const mark = document.createElement("span");
  mark.className = "tile-mark";
  mark.hidden = true;
  mark.textContent = "issue";
  root.append(title, value, mark);
  return root;
}

function renderLayout(l: Layout, h: HostInfo): void {
  app.replaceChildren();
  nodes.clear();
  document.title = l.title;
  const board = document.createElement("main");
  board.className = l.greyed ? "board greyed" : "board";
  const h1 = document.createElement("h1");
  h1.textContent = l.title;
  app.append(h1);
  topologySvg = null;
  if (l.topology) {
    topologySvg = drawTopology(l.topology, h.tld);
    app.append(topologySvg);
  }
  for (const t of stackOrder(l.tiles)) {
    // the topology screen's one canvas tile only carries the aggregate state; the SVG above is its picture
    if (l.topology && t.id === l.screen) continue;
    const n = buildTile(t, h.tld);
    nodes.set(t.id, n);
    board.append(n);
  }
  app.append(board);
  for (const id of nodes.keys()) paintTile(id);
  for (const [id, m] of tiles) paintNodeTile(id, m);
}

function paintNodeTile(id: string, m: TileMsg): void {
  if (topologySvg && !nodes.has(id)) paintNode(topologySvg, id, m.s, m.d, m.c);
}

function paintTile(id: string): void {
  const n = nodes.get(id);
  const m = tiles.get(id);
  if (!n) return;
  const value = n.querySelector(".tile-value") as HTMLElement;
  const mark = n.querySelector(".tile-mark") as HTMLElement;
  n.className = n.className.replace(/\b(c-\w+|s-\w+)\b/g, "").replace(/\s+/g, " ").trim();
  if (!m) {
    value.textContent = "…";
    mark.hidden = true;
    return;
  }
  n.classList.add(colourClass(m.c), `s-${m.s}`);
  if (issueOrange(m.s, m.c)) n.classList.add("k-orange");
  value.textContent = m.d;
  mark.hidden = m.s !== "issue";
}

/** Re-evaluate liveness; runs on every message and once a second. */
function evaluate(): void {
  if (!connected) return showOverlay("observability unreachable");
  const since = onlineAt === null ? null : performance.now() - onlineAt;
  const f = freshness(since, online);
  if (f === "unreachable") showOverlay("observability unreachable");
  else if (f === "updating") showOverlay("updating");
  else showOverlay(null);
}

function main(): void {
  if (!host) {
    showOverlay("unknown screen");
    return;
  }
  showOverlay("observability unreachable");
  // Every connection costs one request at the public door (D96), so a broker that keeps failing is retried with backoff
  // (1 s doubling to 60 s); a connection that lived 30 s resets it. The front closes long-lived WebSockets every few
  // minutes; that reconnect is immediate and is the only steady cost.
  const client = mqtt.connect(brokerUrl, { protocolVersion: 5, reconnectPeriod: 1000, connectTimeout: 8000, clean: true, ...credentials() });
  let connectedAt: number | null = null;
  client.on("connect", () => {
    connected = true;
    connectedAt = performance.now();
    client.subscribe([`${tree}/${host.screen}/#`, `${tree}/_online`, `${tree}/_maintenance`], { qos: 1 });
    evaluate();
  });
  const backoff = (): void => {
    const lived = connectedAt === null ? 0 : performance.now() - connectedAt;
    connectedAt = null;
    client.options.reconnectPeriod = lived >= 30000 ? 1000 : Math.min((client.options.reconnectPeriod ?? 1000) * 2, 60000);
  };
  const down = (): void => {
    connected = false;
    onlineAt = null; // a retained _online after a reconnect must not look live
    evaluate();
  };
  client.on("close", () => {
    backoff(); // once per ended connection or failed attempt
    down();
  });
  client.on("offline", down);
  client.on("error", down);
  client.on("message", (topic, payload) => {
    let data: unknown;
    try {
      data = JSON.parse(payload.toString());
    } catch {
      return;
    }
    if (topic === `${tree}/_maintenance`) {
      showMaintenance(data as { maintenance: { reason: string } | null });
    } else if (topic === `${tree}/_online`) {
      online = data as Online;
      onlineAt = performance.now();
    } else if (topic === `${tree}/${host.screen}/_layout`) {
      layout = data as Layout;
      renderLayout(layout, host);
    } else if (topic.startsWith(`${tree}/${host.screen}/`)) {
      const id = topic.slice(tree.length + host.screen.length + 2);
      tiles.set(id, data as TileMsg);
      paintTile(id);
      paintNodeTile(id, data as TileMsg);
    }
    evaluate();
  });
  setInterval(evaluate, 1000);
}

main();
void mountAlerts(pushBase);
