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
   says to contact local emergency services if a child is in immediate danger,
   because a report is not seen straight away.
3. They can add a note (optional, up to 1 000 characters), and can choose to
   attach messages. **Attaching is off by default.** When they turn it on,
   they tick which messages to attach, from the last 20 text messages in the
   conversation, at most 10. A message reported from its menu is ticked for
   them, and they can untick it.
4. A review screen lists every field of the report, as it will be sent, and
   says what is not sent. Nothing leaves the device until they press
   **Send report**.
5. Once it is sent they see its reference and can also block the account.
   Blocking deletes the contact and the conversation from their account and
   refuses any further request from that account (the same block the request
   screen has; `docs/adr/0011`).

## What a report contains

Every report is one JSON object with exactly these fields. Nothing else is
sent: no header the app adds identifies the reporter, and the request carries
no cookie, account token or credential.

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
  devices. A report is anonymous to whoever reads it; the reference is how a
  reporter can identify their own report if they follow it up through another
  channel. (See the open question on follow-up below.)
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

## Where a report goes

- **Default:** an HTTPS `POST` to `/reports` on the relay the app already
  connects to (`https://<relay host>/reports` for a `wss://` relay). No new
  party learns that the person uses Z.
- **Build-time override:** a build may name a different HTTPS address with
  `--dart-define=Z_REPORTS_URL=https://…`. Only `https` is accepted.
- **Email fallback:** a build may name an address with
  `--dart-define=Z_REPORTS_EMAIL=…`. If it does and sending fails, the
  reporter is offered a copy of the report's text to paste into an email
  themselves; the app sends no email. **No build names one yet.** If one is
  set, the email (and its sender address) is then held by that mailbox's
  provider under its own terms, which the privacy policy would have to say.

The relay takes reports only when its operator has configured it to
(`REPORTS_TOKEN` set). Unconfigured, `/reports` answers 404 and the app tells
the reporter it could not be sent. **No relay is configured to take reports
yet**; turning it on is an operator decision.

## On the relay: storage, retention, access

The relay keeps reports the way it keeps everything else: in memory only.

| What | Where | Who can read it | How long |
|---|---|---|---|
| Accepted reports, exactly the fields above plus `receivedAt` | The relay process's RAM. Not on disk, not in the shared store, never written to a log. | Whoever holds the operator's `REPORTS_TOKEN`, through `GET /reports` | Until read through `GET /reports` (reading removes them), or `REPORTS_RETENTION_HOURS` after arrival (default **72 hours**), or until the process restarts, whichever comes first. If more than `REPORTS_MAX_STORED` (default 2 000) are waiting, the oldest is dropped. |
| Rate-limit counters | RAM | Nobody: they are keyed by a keyed hash of the sending network address, under a key made when the process starts and never stored or shown | One hour (the window); then the counters and the hashes go together |

- The relay **does not record the reporter's network address** with a report,
  or anywhere else for reports. Like any web server it necessarily sees the
  address while the connection is open, and so may anything in front of it
  (the hosting platform and any CDN in front of the relay, under their own
  terms).
- Limits: 10 reports per address per hour, 120 per minute in total (both
  configurable); a body larger than 48 KB is refused.
- In a deployment with more than one relay instance, each instance holds the
  reports it received; whoever reviews them must read every instance. (Open
  question below.)
- Once a report has been read through `GET /reports` it is no longer on the
  relay. Where it goes then, who sees it and for how long is up to the
  operator's moderation process, which is outside this code and must be
  described separately.

## What happens after a report

The relay cannot read messages and keeps no record of who talked to whom, so
what an operator can do about a reported account is limited to what the relay
itself controls. That is described separately for Legal; this page does not
promise any action, response or response time.

## Open questions

These need a decision before the feature is switched on:

1. **Follow-up channel.** Reports are anonymous, so the operator cannot reply.
   An opt-in "you may contact me about this report" with an address the
   reporter types would allow follow-up at the cost of identifying them. Not
   built; the reference shown to the reporter is the current answer.
2. **Who reviews, where reports go after the drain, and for how long** they
   are kept there.
3. **Where to send reports** (relay endpoint, a separate service, or an
   email address), and whether to set `Z_REPORTS_EMAIL`.
4. **Multi-instance relays**: draining each instance, or forwarding reports
   to one place, before turning this on for the shared public relay.
5. **Groups**: a group message's sender is reported from their own contact
   screen; reporting from inside a group is not built, because the app's
   group messages do not yet carry a routing id per message that the report
   could name.
6. **Child-safety reports**: whether a separate escalation path is required
   (for example to a national hotline), and wording of the emergency note.
