# Web Push from the relay

The rare alert that needs a person goes to a phone as a standard Web Push notification:
`cmqt flush` (HTTP mode) signs it (VAPID, RFC 8292), encrypts it for each subscribed browser
(RFC 8291, `aes128gcm`) and hands it to that browser's push service (RFC 8030). Apple's and
Google's services deliver it; they cannot read it. The status page (`web/`) is what subscribes.

## Relay

```toml
screen_password_file = "/home/user/relay/screen.pw"   # needed: the login of the subscribe endpoint

[webpush]
vapid_private_key_file = "/home/user/relay/vapid.key"       # mode 0600
subject = "mailto:ops@example.org"                          # or an https: URL
subscriptions_file = "/home/user/relay/subscriptions.json"  # the relay owns it
# allow_origins = ["https://status.example.org"]            # only when the page is on another origin
```

Without `[webpush]` the endpoints do not exist and nothing changes.

| Item | Rule |
|---|---|
| Key | A P-256 private key: PEM (PKCS#8 `PRIVATE KEY` or SEC1 `EC PRIVATE KEY`), the raw 32-byte scalar, or that scalar as base64url text. `openssl ecparam -name prime256v1 -genkey -noout -out vapid.key` makes one. The browsers bind a subscription to the public key: a new key means subscribing again. |
| Subscriptions | At most 16, one per endpoint (a known endpoint replaces its entry). The file is JSON, mode 0600 (an endpoint URL is a capability), written to a temporary file and renamed over the old one. A file that cannot be parsed is moved to `<name>.corrupt` and the relay starts without subscriptions. |
| Endpoint hosts | Any public https host name is accepted (browsers change their push hosts; Chrome's is `jmt17.google.com` today, `fcm.googleapis.com` before). Address literals and local names are refused, and a message is only ever sent to a public address, so a subscription cannot make the relay post into a private network. |
| Sending | A request only queues the message (at most 16 waiting, then 503). One dispatcher thread sends it to every subscription on threads of their own, at most 4 at once, each one HTTPS request by hand like the outside probes (rustls, webpki roots, 10 s as a whole). No request thread, drain or the tokio worker waits for it. |
| Request | `POST <endpoint>` over HTTP/1.1 with `Authorization: vapid t=<JWT>, k=<public key>`, `Content-Encoding: aes128gcm`, `TTL: 86400`, `Urgency: high`. The JWT is ES256 with `aud` the endpoint's origin, `sub` the configured subject and `exp` 12 hours ahead. |
| Result | 2xx: sent. 404 or 410: the subscription is gone and is removed from the file. Anything else: failed, logged with the status and what the push service said (only the endpoint's host is logged). Nothing is retried; the push service keeps a message for an offline phone for the TTL. |
| Payload | The message JSON (`title`, `body`, `tag`, `url`), at most 3 KiB; with the 86-byte header and the tag it stays below the 4096 bytes push services take. A new sender key and salt for every message and subscription. |

Endpoints (paths end in these, a prefix in front is fine):

| Request | Authorised by | Answer |
|---|---|---|
| `GET /push/vapid` | nothing (it is public) | `{"publicKey":"<base64url>"}` |
| `POST /push/subscribe`, body a browser's `PushSubscription` JSON | HTTP Basic, user `screen` | 201 stored, 200 replaced, 400 invalid, 409 when 16 are stored |
| `DELETE /push/subscribe`, body `{"endpoint":"..."}` | HTTP Basic, user `screen` | `{"removed":true}` or `false` |
| `POST /push/send`, body `{"title":..,"body":..,"tag":..,"url":..}` | a device bearer token of the tokens file | 202 `{"status":"queued","subscriptions":n}`, 400 invalid, 413 above 3 KiB, 503 queue full |
| `POST /push/test` | HTTP Basic, user `screen` | as `send`, with a fixed test message |

`title` is required; `tag` makes a later notification replace an earlier one with the same tag;
`url` (a path of the page or an https URL) is opened by a tap. Unknown fields are refused.

Counters (on `/metrics` and, with the relay's own series, on the box):
`cmqt_flush_push_requests_total`, `cmqt_flush_push_dropped_total`, `cmqt_flush_push_sent_total`,
`cmqt_flush_push_failed_total`, `cmqt_flush_push_removed_total`.

## Page

The build puts five more files beside `index.html`: `manifest.webmanifest`, `sw.js`,
`icon-192.png`, `icon-512.png` and `apple-touch-icon.png` (the icons are drawn by `web/icon.mjs`
at build time; the repository holds no image). They must be served at the root of the page's
origin. No npm dependency was added.

The page shows one line, "Alerts on this phone", with Turn on, Send test and Turn off. Nothing is
asked before a tap. The screen password is asked for each of the three actions and is not kept.
The service worker only shows notifications and opens the page on a tap; it has no fetch handler,
so the page loads as before.

The page calls `/push/...` on its own origin. Where the relay's HTTP side is reachable under
another address, put that address into the page as `<meta name="push-base" content="https://...">`
and list the page's origin under `allow_origins`.

### On an iPhone (iOS 16.4 or later)

1. Open the status page in Safari.
2. Share, then "Add to Home Screen". Web Push exists on iOS only for a page installed this way;
   in a Safari tab the page shows this hint instead of the buttons.
3. Open "Status" from the Home Screen.
4. Tap "Turn on" and allow notifications.
5. Enter the screen password, OK.
6. Tap "Send test": the notification arrives within seconds.

### On an Android phone (Chrome)

1. Open the status page in Chrome. Installing it (menu, "Add to Home screen") is optional.
2. Tap "Turn on" and allow notifications.
3. Enter the screen password, OK.
4. Tap "Send test".

"Turn off" removes the subscription from the phone and from the relay.

## What was checked

The encryption reproduces the example of RFC 8291 section 5 byte for byte. A headless Chromium
with the built page subscribed at Google's push service, the relay sent the test message, and the
service worker showed it. Apple's, Google's and Mozilla's push hosts answer HTTP/1.1 requests
(their documentation does not state an HTTP version; the reference Node library `web-push` sends
HTTP/1.1 as well). Delivery to an iPhone has not been tried.
