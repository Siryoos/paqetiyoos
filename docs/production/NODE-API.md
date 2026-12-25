# Node control API and client profile — contract v1

Status: normative. The transport node (`paqet` server) and the management
platform are developed against this document independently. Change it first.

## 1. Ownership

| Concern | Owner |
|---|---|
| Customers, plans, invoices, allowance, expiry, audit | management platform |
| Desired account state (pushed) | management platform |
| Enforcement, live sessions, cumulative byte counters | node |

An account lives on exactly one node instance in v1. Per-account limits are
therefore enforced exactly, not approximately, and there is no cross-node
aggregation. Moving an account means delete on A, then create on B.

## 2. Billable bytes

`up` = application payload read from the client's proxy streams; `down` =
application payload written to them. Counted on the server, after the stream
header. Excluded: KCP/TLS/smux framing, retransmissions, keepalives, PAUTH,
ping and exit-list control streams. `total = up + down`.

## 3. Transport security

`transport.tls` runs standard TLS 1.3 (`crypto/tls`) between KCP and smux.

    transport:
      tls:
        enabled: true
        cert_file: /etc/paqet/node.crt     # server
        key_file:  /etc/paqet/node.key     # server
        server_spki_sha256: ["<hex>"]      # client: pinned SPKI, 1..2 entries

The KCP key is shared by every client of a node, so it only gates packets; it is
NOT a confidentiality boundary between customers. TLS is. `security.strict`
requires `transport.tls.enabled` on both roles. TLS is opt-in otherwise and the
wire format without it is unchanged.

## 4. Listener

    node_api:
      listen: "127.0.0.1:9443"        # or "unix:/run/paqet/node.sock"
      cert_file: ...                  # mandatory for non-loopback TCP
      key_file: ...
      token_file: /etc/paqet/node-api.token   # mandatory for TCP, >= 32 bytes
    accounts:
      enabled: true
      require: true
      state_dir: /var/lib/paqet       # enables runtime accounts; excludes accounts.list

`Authorization: Bearer <token>`, constant-time compare. Without a valid token
every path returns 401 with no detail. Bodies are limited to 64 KiB; unknown JSON
fields are rejected. Tokens and hashes are never logged or returned.

## 5. Endpoints

Errors: `{"error":{"code":"...","message":"..."}}`. Codes: 400
`invalid_request`, 401 `unauthorized`, 404 `not_found`, 409 below, 413
`body_too_large`, 500 `state_unavailable` (nothing was applied; retry).

`GET /v1/info`

    {"api_version":1,"instance_id":"<uuid>","epoch":"<uuid>","version":"...",
     "started_at":"RFC3339","ready":true,
     "exits":[{"tag":"direct","label":"...","country":"DE","kind":"direct"}],
     "capacity":{"max_accounts":0,"max_streams":4096},
     "features":["session_takeover","session_trim","lease"],
     "load":{"accounts":3,"active_sessions":2,"open_streams":9}}

`features` is additive: a node that omits it, or omits a name, may lack that
behaviour. `session_takeover` is section 10 item 2. `session_trim` means that a
state with a lower `max_sessions` closes the sessions above it. `lease` means
that the node understands `lease_until`.

`instance_id` is stable for the life of the state directory. `epoch` identifies
one run of counters: it changes only when counters restart from zero (state
lost or restored). It does NOT change on a process restart.

`PUT /v1/accounts/{id}` — full desired state, idempotent.

    {"generation":7,
     "token_sha256":["<hex>"],          // 1..2 entries; 2 = rotation overlap
     "disabled":false,
     "expires_at":"RFC3339"|null,
     "lease_until":"RFC3339",           // optional; feature "lease"
     "quota_total_bytes":123|null,      // absolute ceiling on `total` in this epoch
     "max_sessions":2,"max_streams":128,"bandwidth_kbps":0,
     "allowed_exits":["direct"]}        // empty = all

- `generation` greater than stored: apply, 200 (201 if created).
- equal and identical body: 200, no-op. Equal and different: 409 `generation_conflict`.
- lower: 409 `stale_generation`, body carries the stored generation as
  `error.generation` (also on `generation_conflict`).
- State is fsynced before the response. Response is the account document.
- Sessions of that account that the new state no longer permits (disabled,
  expired, over quota, token hash removed) are closed before the response.
  No other account's session is touched. Limit changes apply to live sessions:
  above a lowered `max_sessions`, replaceable silent sessions are closed first,
  then the newest ones. `max_sessions` 0 closes none.

`lease_until` bounds how long the node serves the account without hearing from
the controller. From that moment sessions are closed and new ones get status 4,
which clients retry, until a newer state extends it. It is persisted, so it also
ends service on a restarted node. `expires_at` stays the date that clients show.
An older binary rejects a state file that holds `lease_until` and does not
start: after a controller has sent one, do not roll the node back past `lease`
without restoring the state file from before the upgrade.

`allowed_exits` covers every stream type. Streams that name no exit (PTCP,
PTCPA) and all UDP leave directly from the node, so they need an exit of kind
`direct` in the list; an `auto` group with a direct member is not enough.

`quota_total_bytes` is absolute so a push is safe to repeat: the platform sets
`total at period start + allowance`. Top-up raises it. Overshoot is bounded by
bytes already in flight; the node counts what it actually delivered.

`DELETE /v1/accounts/{id}?generation=N` — same generation rules, so N must be
greater than the stored generation of a live account (equal is 409
`generation_conflict`); repeating it on a tombstone is 200. Closes its
sessions. The final counters are kept as a tombstone and keep appearing in
`/v1/usage` with `"deleted":true`. Deleting an absent account is 200.
Re-creating an id continues its counters. The tombstone also keeps its
generation (it is written even if the id was never seen), so a delayed older
`PUT` cannot bring a deleted account back.

`GET /v1/accounts/{id}`, `GET /v1/accounts` (`{"accounts":[...]}`; both include
tombstones, with `"deleted":true` and status `disabled`)

    {"id":"...","generation":7,"disabled":false,"expires_at":null,
     "quota_total_bytes":null,"max_sessions":2,"max_streams":128,
     "bandwidth_kbps":0,"allowed_exits":[],"deleted":false,
     "status":"active|disabled|expired|lease_expired|quota_exceeded",
     "active_sessions":1,"open_streams":3,"up":10,"down":20,
     "last_seen_at":null}

`GET /v1/usage`

    {"instance_id":"...","epoch":"...","taken_at":"RFC3339",
     "accounts":[{"id":"...","up":10,"down":20,"deleted":false}]}

Counters are persisted (fsync) BEFORE they are served, so within one epoch a
served counter never decreases, even after a crash. A crash may lose at most
one flush interval (5 s) of never-served usage: the failure mode is
under-billing, never double charging.

## 6. Platform charging rule

Keep a cursor `(instance_id, epoch, account) -> (up, down)`. In ONE database
transaction with the cursor row locked:

1. No cursor for this epoch: baseline is zero, because provisioning wrote an
   explicit zero cursor and a new epoch starts at zero by definition.
2. `delta = max(0, reported - cursor)` per direction. Reports that are lower
   (late, duplicate, out of order) charge nothing and never move the cursor back.
3. Add delta to usage; advance the cursor.

On an epoch change the platform re-pushes every account with
`quota_total_bytes = remaining allowance` (new counters start at zero).

## 7. Account ids

`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`, opaque: no names, emails or phone numbers.

## 8. Client-visible refusals (PACK status)

4 busy/limit, 5 unauthorized, 6 disabled, 7 expired, 8 quota exceeded (new).
Existing values keep their meaning; confirm against `protocol.go`.

## 9. Portable client profile

The platform cannot know the customer's interface, address or gateway MAC, so
it issues a profile and the client completes it locally.

    {"format":"paqet-profile","version":1,"name":"...",
     "server":{"addr":"host:port","tls_spki_sha256":["<hex>"]},
     "transport":{"protocol":"kcp","conn":1,"mode":"fast","mtu":1350,
                  "block":"aes-128-gcm","key":"<node KCP key>"},
     "account":{"id":"...","token":"<secret>"},
     "exit":"direct","expires_at":null}

`paqet import <profile.json|-> --dir DIR [--interface IF]` detects interface,
address and gateway MAC, writes `client.yaml` plus 0600 secret files, and never
prints a secret. The profile is a credential: it is delivered once, and the
platform stores the token only sealed. Third-party VPN clients cannot import it.

## 10. Session slots (`max_sessions`)

KCP has no close signal, so a slot is freed by whichever comes first:

1. **Sign-off.** On clean shutdown the client sends `PCLOSE` (type 0x0C, no
   body) on a control stream, only on a connection where `PAUTH` succeeded. The
   server frees the slot, answers PACK 0, refuses new proxy streams and closes
   the connection, with any streams left on it, 2 s later. The client waits at
   most 2 s for the answer, then closes. No answer is not an error (older
   server, or accounts switched off).
2. **Takeover.** If the account is at `max_sessions` and a valid token arrives,
   the server replaces the account's own session that has been silent longest,
   provided nothing was received from it for 10 s (at least 5 keepalive
   intervals). Otherwise the newcomer is held while the server listens to the
   old sessions, each waiting newcomer to a different one: a session heard from
   meanwhile is live and stays, one silent for 5 s is replaced. The limit is
   never exceeded. A live peer sends a keepalive every 2 s, so a second client
   is normally refused (status 4) within about 2 s. Counted in `paqet_account_sessions_replaced_total`.
3. **Silence.** Both sides close a connection on which no packet arrived for
   12 s (at least 6 keepalive intervals). Keepalives (`smuxkalive`, default 2 s)
   make a live peer answer, even when loss stalls in-order delivery. The rule
   starts with the first packet received, because a new connection may have to
   wait behind an older one's backlog. Counted in
   `paqet_silent_connections_closed_total`.
4. **Stalled delivery.** Packets arrive but no data in order for
   `smuxktimeout` (default 30 s, noticed after at most twice that).
