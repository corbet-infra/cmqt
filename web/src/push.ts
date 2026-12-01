// "Alerts on this phone": subscribe this browser to the relay's Web Push, unsubscribe, send a
// test. Nothing happens before a tap: the permission prompt needs the user's gesture (iOS insists
// on it, and there only for the page installed to the Home Screen). The screen password is asked
// for each call that needs it and lives only in that call.

import { alertsSupport, base64UrlBytes, basicAuth } from "./logic.ts";

function el<K extends keyof HTMLElementTagNameMap>(tag: K, text = ""): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  e.textContent = text;
  return e;
}

/** Add the control below the board. `base` is the relay's address in front of `/push/...`; empty for the page's own origin. */
export async function mountAlerts(base: string): Promise<void> {
  const box = el("section");
  box.id = "alerts";
  const title = el("span");
  const on = el("button", "Turn on");
  const test = el("button", "Send test");
  const off = el("button", "Turn off");
  const form = el("form");
  const password = el("input");
  password.type = "password";
  password.placeholder = "screen password";
  password.autocomplete = "off";
  password.setAttribute("aria-label", "screen password");
  form.append(password, el("button", "OK"));
  form.hidden = true;
  const note = el("p");
  note.setAttribute("role", "status");
  box.append(title, on, test, off, form, note);
  document.body.append(box);
  const say = (t: string): void => {
    note.textContent = t;
  };

  const ua = navigator.userAgent;
  const support = alertsSupport({
    serviceWorker: "serviceWorker" in navigator,
    pushManager: "PushManager" in window,
    notification: "Notification" in window,
    ios: /iPad|iPhone|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1),
    standalone:
      window.matchMedia("(display-mode: standalone)").matches || (navigator as { standalone?: boolean }).standalone === true,
  });
  for (const b of [on, test, off]) b.hidden = true;
  title.textContent = "Alerts on this phone";
  if (support === "install-first") {
    say("To get alerts on this iPhone: Share, then Add to Home Screen, and open Status from the Home Screen.");
    return;
  }
  if (support === "unsupported") {
    say("This browser cannot show alerts.");
    return;
  }

  let reg: ServiceWorkerRegistration;
  let key: string;
  let sub: PushSubscription | null;
  try {
    reg = await navigator.serviceWorker.register("/sw.js");
    // The key is fetched now, so the tap can go straight to the permission prompt.
    const r = await fetch(`${base}/push/vapid`);
    if (!r.ok) throw new Error(String(r.status));
    key = ((await r.json()) as { publicKey: string }).publicKey;
    sub = await reg.pushManager.getSubscription();
  } catch {
    say("Alerts are not available here.");
    return;
  }

  const show = (): void => {
    title.textContent = `Alerts on this phone: ${sub ? "on" : "off"}`;
    on.hidden = sub !== null;
    test.hidden = off.hidden = sub === null;
  };
  show();

  /** Ask for the screen password in the page; null when the form is left empty. */
  const askPassword = (): Promise<string | null> =>
    new Promise((resolve) => {
      form.hidden = false;
      password.value = "";
      password.focus();
      form.onsubmit = (e) => {
        e.preventDefault();
        form.hidden = true;
        const v = password.value;
        password.value = "";
        resolve(v || null);
      };
    });

  /** One authorised call to the relay; the password does not outlive it. */
  const call = async (method: string, path: string, body?: string): Promise<Response | null> => {
    const pw = await askPassword();
    if (!pw) return null;
    return fetch(`${base}/push/${path}`, {
      method,
      headers: { Authorization: basicAuth("screen", pw), "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body }),
    });
  };
  /** Why a call did not succeed, with what the relay said about it. */
  const refused = async (r: Response | null, what: string): Promise<string> => {
    if (r === null) return "No password given.";
    if (r.status === 401) return "Wrong password.";
    const said = await r
      .json()
      .then((j: { error?: unknown }) => (typeof j.error === "string" ? `: ${j.error}` : ""))
      .catch(() => "");
    return `${what} (${r.status}${said}).`;
  };

  on.onclick = async (): Promise<void> => {
    say("");
    try {
      // First thing in the tap: this is what brings up the permission prompt.
      const stale = await reg.pushManager.getSubscription();
      if (stale) await stale.unsubscribe();
      sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: base64UrlBytes(key) });
    } catch {
      say(
        Notification.permission === "denied"
          ? "Notifications are blocked for this page; allow them in the settings and try again."
          : "The subscription failed.",
      );
      return;
    }
    let r: Response | null = null;
    try {
      r = await call("POST", "subscribe", JSON.stringify(sub));
    } catch {
      // The relay could not be reached: handled below as a failure.
    }
    if (r === null || !r.ok) {
      // Not stored on the relay: no half state on the phone either.
      await sub.unsubscribe();
      sub = null;
      say(r === null ? "Not turned on: no password, or the relay could not be reached." : await refused(r, "Not turned on"));
    } else {
      say("Alerts are on. Send a test to see one.");
    }
    show();
  };

  test.onclick = async (): Promise<void> => {
    say("");
    try {
      const r = await call("POST", "test");
      say(r?.ok ? "Test sent; it arrives within seconds." : await refused(r, "The test was not sent"));
    } catch {
      say("The relay could not be reached.");
    }
  };

  off.onclick = async (): Promise<void> => {
    say("");
    const mine = sub;
    if (!mine) return;
    let told = false;
    try {
      const r = await call("DELETE", "subscribe", JSON.stringify({ endpoint: mine.endpoint }));
      told = r?.ok === true;
    } catch {
      told = false;
    }
    // The phone stops in any case; a subscription the relay still lists is dropped at its next message.
    await mine.unsubscribe();
    sub = null;
    say(told ? "Alerts are off." : "Alerts are off on this phone; the relay forgets it at its next message.");
    show();
  };
}
