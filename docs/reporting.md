# Reporting an account or a message

Z lets a person report another account, or a message that account sent them,
to the people who run the relay. This page is the description of record of
what a report contains, where it goes, how long it is kept and who can see it.
It is written so that the privacy policy can be updated from it; if the code
and this page disagree, that is a bug in one of them.

The code is `app/lib/core/reporting.dart` and `app/lib/ui/report_screen.dart`
(the app) and `server/reports.js` (the relay). The relay refuses any report
that carries a field not listed below.

## What the reporter sees

1. **Report** is on a contact's info screen, and in the menu of any message
   someone else sent in a one-to-one conversation.
2. They choose one reason (below). For "A child's safety" the screen also
   says "If anyone is in immediate danger, call 999 (UK) or your local
   emergency number", because a report is not seen straight away, and shows
   the address of CEOP's reporting page
   (`https://www.ceop.police.uk/Safety-Centre/`, the National Crime Agency's
   route for reporting online child sexual abuse) as text to copy. The same
   help is shown again after sending. The app does not open the address.
3. They can add a note (optional, up to 1 000 characters), and can choose to
   attach messages. **Attaching is off by default.** When they turn it on,
   they tick which messages to attach, from the last 20 text messages in the
   conversation, at most 10. A message reported from its menu is ticked for
   them, and they can untick it.
4. A review screen lists every field of the report, as it will be sent, and
   says what is not sent. Nothing leaves the device until they press
   **Send report**.
   The screen measures the report as it will be sent, in bytes, and says so
   if it is over the relay's 48 KB limit; they then untick messages or
   shorten the note.
5. Once it is sent they see that the relay received the report and that it
   will be reviewed (the app promises nothing more: no action and no response
   time), with its reference, and can also block the account.
   Blocking deletes the contact and the conversation from their account and
   refuses any further request from that account (the same block the request
   screen has; `docs/adr/0011`). It applies on all of their linked devices:
   see "Blocking on linked devices" below.

## What a report contains

Every report is one JSON object with exactly these fields. Nothing else is
sent: the app adds no user-agent, and the request carries no cookie, account
token or credential. The network connection itself is another matter: see
"What a report does not hide" below.

| Field | Always? | What it is | Why it is needed |
|---|---|---|---|
| `v` | yes | The format version, `1`. | So the format can change safely. |
| `reportId` | yes | 22 random characters (16 random bytes), made on the reporter's device for this report. Not derived from the reporter's account, keys or device. | A reference the reporter is shown and can quote; lets the relay keep a resent report once. |
| `target.kind` | yes | `user` (reported from the contact screen) or `message` (reported from a message). | Tells the reviewer what prompted the report. |
| `target.rid` | yes | The reported account's **routing id**: a 43-character hash of their public key, which is the address the relay already delivers to. Not their display name (that is the reporter's own label for them, and is never sent). | Identifies the account being reported to the only party that can act on it. |
| `reason` | yes | One of `spam`, `harassment`, `illegal`, `child_safety`, `impersonation`, `other`. | Triage. |
| `note` | only if written | The reporter's free text, trimmed, at most 1 000 characters. | Context in the reporter's words. |
| `messages` | **only if the reporter turns attaching on and ticks messages** | Up to 10 entries, each: `from` (`reported` or `reporter`), `sentAt` (when the message was sent, milliseconds since 1970), `text` (the message text as the reporter's device decrypted it, at most 4 000 characters). | Evidence, when the reporter chooses to give it. |
| `createdAt` | yes | When the report was made, rounded down to the minute. | Ordering and retention. |
| `appVersion` | yes | The app's version as `x.y.z` (no build number, no platform, no device model). | Knowing which build's behaviour is being described. |

The relay adds one field when it accepts a report:

| Field | What it is |
|---|---|
| `receivedAt` | When the relay accepted it, rounded down to the minute. |

### What is never in a report

- **The reporter's identity.** Not their routing id, name, handle, keys or
  devices. **A report carries no reporter identity**; the reference is how a
  reporter can identify their own report if they follow it up through another
  channel. That is a statement about the report's contents, not about the
  connection it travels on: see "What a report does not hide" below. (See
  the open question on follow-up.)
- The reporter's contacts, groups or any other conversation.
- Device information beyond the app version: no model, operating system,
  language, push token or advertising id.
- Location.
- Photos, videos, files or voice messages, even when attaching is on. Only
  message *text* can be attached. In particular, the app never copies images
  that may be child sexual abuse material into a report.
- Message ids, reactions, or anything about a message the reporter did not
  tick.

### Attached messages are the reporter's account of them

Messages are end-to-end encrypted, so the relay never had their content and
cannot check what a reporter attaches. An attached message is the text the
reporter's device shows; it could have been altered by a reporter determined
to do so. Z does not implement message franking (a cryptographic commitment
that would let a reviewer verify a reported message came from the reported
account); it would need a change to the message format and to the relay, and
it is listed as possible future work, not something this feature claims.

### What a report does not hide

Sending a report is a web request to the relay (or to the build's reports
address). **The report carries no reporter identity, but whoever runs that
server can still correlate it with the connection it arrived on**: it sees the
sender's network address and the time while the request is open, and the relay
operator is also the party that sees the same address and times when that
person uses the messenger. The relay does not store the address with the
report (below), but it cannot be prevented from seeing it, and nor can the
hosting platform or any proxy in front of it. Someone who needs the report to
be unlinkable to their network should send it over a connection they are
comfortable being seen from. The app does not route reports through any
anonymising network.

Likewise the text of attached messages, and the reported account id, are
visible to the operator, as they are meant to be.

## Where a report goes

- **Default:** an HTTPS `POST` to `/reports` on the relay the app already
  connects to (`https://<relay host>/reports` for a `wss://` relay). No new
  party learns that the person uses Z.
- **Build-time override:** a build may name a different HTTPS address with
  `--dart-define=Z_REPORTS_URL=https://…`. Only `https` is accepted.
- **Only over a secure channel.** The app sends a report only to an `https`
  address, or to an `http` address on the device itself or a private network
  (loopback, `10.x`, `172.16–31.x`, `192.168.x`, `localhost`, `*.local`: for a
  relay under development). Any other address is refused before anything is
  sent, because a report can carry message text; the reporter is told the
  address is not secure.
- **Email fallback:** a build may name an address with
  `--dart-define=Z_REPORTS_EMAIL=…`. If it does and sending fails, the
  reporter is offered a copy of the report's text to paste into an email
  themselves; the app sends no email. **No build names one yet.** If one is
  set, the email (and its sender address) is then held by that mailbox's
  provider under its own terms, which the privacy policy would have to say.

The relay takes reports only when its operator has configured it to
(`REPORTS_TOKEN` set, at least 32 characters; a shorter one is refused and
reports stay off, and the relay says so when it starts). Unconfigured,
`/reports` answers 404 and the app tells the reporter it could not be sent.
**No relay is configured to take reports yet**; turning it on is an operator
decision.

**The reporter is always told whether the report was received.** The app
shows "received" only when the relay answered that it kept the report. When
the relay cannot keep it (its store is full: `503`, below), when it is
unreachable, off (`404`, which the app says plainly, since trying again will
not help), or refuses the report, the app says it was not received, and
offers the fallback address if the build names one. What the app cannot know is
a later loss: a report that was received and then lost because the relay
restarted before the operator collected it. That is why operators collect
often (below).

## On the relay: storage, retention, access

The relay keeps reports the way it keeps everything else: in memory only.

| What | Where | Who can read it | How long |
|---|---|---|---|
| Accepted reports, exactly the fields above plus `receivedAt` | The relay process's RAM. Not on disk, not in the shared store, never written to a log. | Whoever holds the operator's `REPORTS_TOKEN`, through `GET /reports` | Until the operator acknowledges them (below), or `REPORTS_RETENTION_HOURS` after arrival (default **72 hours**), or until the process restarts, whichever comes first. |
| Rate-limit and failed-sign-in counters | RAM | Nobody: they are keyed by a keyed hash of the sending network address, under a key made when the process starts and never stored or shown | The window (an hour; 15 minutes for sign-in); then the counters and the hashes go together |
| Counts of reports accepted, refused and dropped | RAM, and the `/metrics` endpoint when `METRICS_TOKEN` is set | Whoever holds `METRICS_TOKEN` | Until the process restarts. Totals only: no ids, no content, no address. |

- **Reports may contain messages the reporter attached, including messages
  from conversations set to disappear.** A report that attaches them keeps
  that text on the relay until the operator acknowledges it, up to the
  retention period.
- **Collect at least daily.** The relay holds reports in memory only, so a
  restart or the end of the retention period loses a report that has not been
  collected. 72 hours is a ceiling, not a target, and is configurable
  (`REPORTS_RETENTION_HOURS`); an operator should collect reports at least
  every day and check `/metrics` for refused and expired reports.
- **After collection, reports belong in a secure store** the operator
  controls, with a retention period the operator sets. This page does not
  state one: it is a decision for the operator, outside this code, and the
  operator's own policy must describe who can see reports there and for how
  long they are kept.
- The relay **does not record the reporter's network address** with a report,
  or anywhere else for reports. Like any web server it necessarily sees the
  address while the connection is open, and so may anything in front of it
  (the hosting platform and any CDN in front of the relay, under their own
  terms).
- Limits: 10 reports per address per hour, 120 per minute in total (both
  configurable); a body larger than 48 KB (bytes, as sent) is refused, from
  its declared length before it is read. A valid report is charged to its
  address's allowance and then to the relay-wide one. A request refused as
  malformed (`400`) is charged to a separate, smaller per-address allowance
  (default 5 an hour, `REPORTS_MALFORMED_PER_ADDRESS_PER_HOUR`), so junk from
  one address cannot spend the valid-report room of others who share it
  (for example behind a proxy). Past that smaller allowance, further
  malformed requests from the same address are refused with `429`.
- **Capacity.** At most `REPORTS_MAX_STORED` reports (default 2 000) and
  `REPORTS_MAX_STORED_BYTES` bytes (default 16 MiB) are held. **A report that
  is held is never pushed out to make room for a newer one.** A report that
  does not fit is refused with `503` and `Retry-After`, so the reporter's app
  tells them it was not received; the alternative, silently dropping an older
  report the reporter was told had been received, would defeat the point of
  telling them. Half of each bound is reserved in shares, one per reason, that
  no other reason can use; the other half is open to any. A "child's safety"
  report has a share twice the size of any other, so it is the last to meet a
  full store. A flood of one reason therefore fills its own share and the open
  room and is then refused, while the others can still be stored. A resend
  of a report already held is answered as received. The reports refused
  for a full store, the reports received, and the reports that expired
  unread are counted in `/metrics` (`z_reports_refused_total{cause="full"}`,
  `z_reports_accepted_total`, `z_reports_dropped_total{cause="expired"}`).
- **Reading and acknowledging.** `GET /reports` returns what is held (up to
  the first 100) and removes nothing; the operator then sends
  `DELETE /reports` with `{"ids": [...]}` for the ones they have safely
  stored. A reader that fails midway therefore loses nothing.
- **Operator sign-in.** Both need `Authorization: Bearer <REPORTS_TOKEN>`.
  The token is checked first, so a correct token always works. Only wrong
  guesses are counted, per network address (5 per 15 minutes by default,
  `REPORTS_AUTH_FAILURES_PER_15_MIN`); past that, that address's further wrong
  guesses are refused (429) until the window passes. The token must be at
  least 32 characters; **generate it randomly** (for example
  `openssl rand -base64 32`) rather than choosing one, since a length check
  cannot tell a guessable token from a random one.
- **Client addresses.** The per-address limits count the address the relay
  sees. Behind a proxy that is the proxy's, so all clients would share one
  allowance, unless the relay is told which header names the client
  (`CLIENT_IP_HEADER`, the same setting the rest of the relay uses). The relay
  prints a warning at start-up if `REPORTS_TOKEN` is set and
  `CLIENT_IP_HEADER` is not, and once more if it sees a forwarding header
  while that is unset. **Set `CLIENT_IP_HEADER` only to a header the proxy
  overwrites** with the client's address on every request: if the proxy
  passes a client's own value of that header through, a client can choose its
  own address and the per-address limits (and the wrong-guess limit) no longer
  bind it. `docs/SELF_HOSTING.md` says what to set.
- In a deployment with more than one relay instance, each instance holds the
  reports it received; whoever reviews them must read every instance. (Open
  question below.)
- Once a report has been acknowledged it is no longer on the relay. Where
  it goes then, who sees it and for how long is up to the
  operator's moderation process, which is outside this code and must be
  described separately.

## Blocking on linked devices

Blocking is the same block the request screen has (`docs/adr/0011`: an id is
never both a contact and blocked). From the report flow it also works on every
device linked to the reporter's account. The device that blocks deletes the
contact and blocks the id, and tells the others with a `cbd` word ("delete this
contact if you hold it, then block") over the account's private sync channel.
A device applies it to a contact added no later than the block was made, so a
person re-added since is not removed by a late word, and never to the
account's own devices. A contact another device announced is dated with the
time it was added there, not the time this device heard of it, so a device that
was offline and applies the add and then the block in order ends with the
contact deleted and blocked. The two times come from the clocks of the devices
that made them, so a skew of more than a few minutes can go either way. The
words of one account travel in order; a block word delivered out of order
could block a person re-added since, which this page does not rule out.

- A device on an **older build** does not know `cbd`. The device that blocks
  also sends the older `cblock`, which an older device applies only if it does
  not hold the person as a contact; so on an older build the contact may
  remain until it is deleted there. This is a limit of the older build, not
  something this page can promise away.
- The delete and the block are two steps on the device that blocks; a crash
  between them leaves the contact deleted and not yet blocked, and blocking
  again finishes it.

## What happens after a report

The relay cannot read messages and keeps no record of who talked to whom, so
what an operator can do about a reported account is limited to what the relay
itself controls. That is described separately for Legal; this page does not
promise any action, response or response time.

## Open questions

These need a decision before the feature is switched on:

1. **Follow-up channel.** Reports carry no reporter identity, so the operator
   cannot reply. An opt-in "you may contact me about this report" with an
   address the reporter types would allow follow-up at the cost of
   identifying them. **Planned, not built**; the reference shown to the
   reporter is the current answer.
2. **Who reviews, where reports go after the drain, and for how long** they
   are kept there.
3. **Where to send reports** (relay endpoint, a separate service, or an
   email address), and whether to set `Z_REPORTS_EMAIL`.
4. **Multi-instance relays**: draining each instance, or forwarding reports
   to one place, before turning this on for the shared public relay.
5. **Groups**: a group message's sender is reported from their own contact
   screen. **Reporting from inside a group is planned, not built**, because
   the app's group messages do not yet carry a routing id per message that the
   report could name. Until it is, that is a known gap.
6. **Child-safety reports**: the app shows the emergency-number and CEOP help
   above; whether a separate escalation path is needed for the operator's own
   handling of these reports is for the operator.
