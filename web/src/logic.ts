// Pure logic of the status board client: no DOM, no network. Mirrors the Rust
// crate `cmqt` (payload types, staleness rule).

export type TileState = "ok" | "issue" | "unknown" | "greyed";

export interface TileMsg {
  v: number | null;
  d: string;
  c: string;
  s: TileState;
  t: number;
}

export interface Grid {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface LayoutTile {
  id: string;
  title: string;
  grid: Grid;
  unit?: string | null;
  link?: string | null;
}

export interface TopologyNode {
  device: string;
  group: string;
  row: number;
  col: number;
  planned?: boolean;
  greyed?: boolean;
}

export interface Topology {
  nodes: TopologyNode[];
  edges: { from: string; to: string; kind?: string }[];
  brackets: { name: string; members: string[] }[];
}

export interface Layout {
  schema: string;
  generation: string;
  screen: string;
  title: string;
  kind: string;
  greyed: boolean;
  tiles: LayoutTile[];
  topology?: Topology;
}

export interface Online {
  state: "online" | "offline" | "generation-mismatch";
  t?: number;
  interval_s?: number;
  generation?: string;
  /** set while the box publishes but its pipeline is broken ("query" | "rules" | "check" | "check-error"); the tiles then carry their own
   * unknown state, so the board stays live; the relay's watcher pages on it */
  degraded?: string;
}

export type Tld = "ch" | "internal";

export interface HostInfo {
  screen: string;
  tld: Tld;
}

const SCREEN_NAME = /^[a-z0-9][a-z0-9.-]*$/;

/** `<screen>.status.corbet.<ch|internal>`: one name per screen (infra charter B1/B2, Yves 2026-11-14: a sub-name, never a path); the
 * bare `status.corbet.<tld>` is the overview. A screen name may hold dots (`k8s.fra.brh`), each a label of the host name. */
export function parseHost(hostname: string): HostInfo | null {
  const m = /^(?:(.+)\.)?status\.corbet\.(ch|internal)$/.exec(hostname.toLowerCase());
  if (!m) return null;
  const screen = m[1] ?? "overview";
  if (screen === "overview" && m[1] !== undefined) return null;
  if (!SCREEN_NAME.test(screen)) return null;
  return { screen, tld: m[2] as Tld };
}

/** URL of another screen on the same door (its own host name); null for names that are not screens. */
export function screenUrl(screen: string, tld: Tld): string | null {
  if (!SCREEN_NAME.test(screen)) return null;
  return screen === "overview" ? `https://status.corbet.${tld}/` : `https://${screen}.status.corbet.${tld}/`;
}

export type Freshness = "fresh" | "unreachable" | "updating";

/**
 * Liveness comes from `_online` alone (contract §5). `sinceOnlineMs` is the time
 * since `_online` was last RECEIVED, on the browser's monotonic clock
 * (performance.now()); the server's clock is never compared.
 */
export function freshness(sinceOnlineMs: number | null, online: Online | null): Freshness {
  if (!online || sinceOnlineMs === null) return "unreachable";
  if (online.state === "offline") return "unreachable";
  if (online.state === "generation-mismatch") return "updating";
  const interval = online.interval_s ?? 0;
  if (interval <= 0 || sinceOnlineMs > 3 * interval * 1000) return "unreachable";
  return "fresh";
}

const KNOWN_COLOURS = new Set(["green", "yellow", "orange", "red", "blue", "purple", "grey"]);

/** Map a Grafana colour name to one of our CSS classes. */
export function colourClass(c: string): string {
  const base = c.replace(/^(dark|light|semi-dark|super-light)-/, "");
  return KNOWN_COLOURS.has(base) ? `c-${base}` : "c-none";
}

/** An issue is orange when the server says so (a long-lasting warning and no critical, D86), red otherwise (also for old servers sending no colour). */
export function issueOrange(state: string, c: string | undefined): boolean {
  return state === "issue" && c === "orange";
}

/** Stack order for the single-column phone layout: top to bottom, left to right. */
export function stackOrder(tiles: LayoutTile[]): LayoutTile[] {
  return [...tiles].sort((a, b) => a.grid.y - b.grid.y || a.grid.x - b.grid.x);
}

/** What this browser can do about alerts: Web Push needs a service worker, the Push API and notifications; on iOS these exist only in the page installed to the Home Screen. */
export function alertsSupport(b: {
  serviceWorker: boolean;
  pushManager: boolean;
  notification: boolean;
  ios: boolean;
  standalone: boolean;
}): "ready" | "install-first" | "unsupported" {
  if (b.serviceWorker && b.pushManager && b.notification) return "ready";
  return b.ios && !b.standalone ? "install-first" : "unsupported";
}

/** The bytes of a base64url string (the form of a VAPID public key), with or without padding. */
export function base64UrlBytes(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** The value of an HTTP Basic Authorization header; the password is taken as UTF-8. */
export function basicAuth(user: string, password: string): string {
  let bin = "";
  for (const b of new TextEncoder().encode(`${user}:${password}`)) bin += String.fromCharCode(b);
  return `Basic ${btoa(bin)}`;
}
