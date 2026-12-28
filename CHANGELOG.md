# Changelog

## 0.3.0 (unreleased)

Orchid 3.6.0, and the findings of the audit of 0.2.1 (C9, C10, C13 to C20).

### Upgrading

- Requires Orchid 3.6.0 or later.  The distribution now also carries
  `orchid-pow` (LGPL 3.0), a jar of its own in `lib/`; see the README.
- `tor_fetch` and `tor_resolve` are no longer marked read-only (C16): a
  client that runs read-only tools without asking now asks before a fetch
  or a lookup.
- `--config` lines that turn off entry guards or padding
  (`UseEntryGuards 0`, `ConnectionPadding 0`, `CircuitPadding 0`) stop the
  server (C10).
- A JVM set to check certificates over the network (`ocsp.enable`,
  `com.sun.net.ssl.checkRevocation`, `com.sun.security.enableCRLDP`,
  `com.sun.security.enableAIAcaIssuers`) stops the server (C17).
- A server that finds its data directory in use by another takes
  `instances/2` to `instances/8` under it (C14).

### Security

- The untrusted-content markers carry an id drawn for each call, and words
  in the page that look like a marker are replaced, whatever their case and
  spacing (C9).
- A content type that the site made up goes inside the markers; outside
  them stands only a known type, or the top-level type and "(other)" (C13).
- Each server running at the same time has a data directory of its own,
  locked: several servers on one directory no longer replace each other's
  entry guards (C14).
- `~/.m2` is used only with `-PuseMavenLocal`, so a local build of Orchid
  cannot go into a release in place of Maven Central's (C15);
  `tools/update-verification-metadata.sh` records the SHA-256 of every
  dependency.
- `tor_fetch` is not marked read-only, its description warns against URLs
  built from confidential information, and `--allow-hosts` limits every
  tool and redirect to given hosts and their subdomains (C16).
- Text hidden by an inline `font-size:0` or `opacity:0` is dropped; the
  README says what is not (C18).

### New

- `tor_onion_info`: what an onion service's descriptor says (online,
  client authorization, single onion service, introduction points, proof
  of work), fetched anew from the directories without contacting the
  service.
- Onion services that ask for proof of work can be reached (Orchid 3.5.0
  with `orchid-pow`); `tor_status` says whether the solver is there.
- A stream to an onion service that fails says at which stage: no
  descriptor, a key needed (ClientOnionAuthDir), the introduction, the
  rendezvous, no server on the port, or the server down.  One that runs
  out of time says what Orchid was waiting for (Orchid 3.6.0).
- Onion addresses with a subdomain (`www.<address>.onion`) reach the
  service (Orchid 3.6.0).
- `tor_resolve` names the exit relay that answered; names in Unicode are
  looked up in their ASCII form (C20).
- `tor_circuits` shows conflux sets.
- `tor_status` says how far the local clock is from the relays', and asks
  to set it when it is an hour or more off.
- A refusal because too many sites have circuits at once (Orchid's limit
  of 64 isolation groups) is told as such.

### Fixed

- A call past its deadline holds its slot until its work ends, so no more
  than `--max-concurrent` requests run, and no call waits in the pool past
  its own deadline (C19).
- A call refused because `--max-concurrent` requests are running no longer
  counts against `--requests-per-minute`.
- The MCP SDK 2.2.1 replaces 2.2.0, which brought reactor-core 3.9.0-RC1,
  a release candidate; OkHttp is 5.5.1, and slf4j-simple matches the
  slf4j-api of the SDK (2.0.20).

### From Orchid 3.4.0 to 3.6.0

- Conflux: the streams of exit circuits go over two linked circuits to one
  exit, as in Tor.
- Guards and directories can be reached over IPv6 (`ClientUseIPv6`,
  `ClientPreferIPv6ORPort` in `--config`), and a relay's other address
  family is tried when the first cannot be reached.
- Proof of work for onion services, client side.
- `ExitNodes`, `ExcludeNodes` and the other node filters in `--config` take
  effect (before 3.6.0 they had none), and an entry that cannot be read
  stops the server instead of being left out.
- Orchid can ask Moat for bridges; Orchid-MCP never does (see the README).
- Many fixes to circuits, guards and streams that hang or fail; see
  Orchid's release notes.

### Known limitations

- Requests do not look like Firefox's to a site that examines TLS and
  HTTP/2 (C6; see the README).
- Text hidden by a style sheet, off the screen or by its colour is kept
  (C18).

## 0.2.1 (2026-12-10)

Orchid 3.3.0.

### Fixed

- `tor_circuits` lists only the circuits that carry this server's requests:
  exit circuits that Orchid built in advance and that no request has used
  are counted in one line, not listed (C11).
- The Tor client that checks a `--config` file at start-up is closed when
  the check is done, and releases what it holds (Orchid 3.3.0).
- A bridge line in `--config` that Orchid cannot use (a transport that is
  not built in, such as snowflake; an obfs4 line without `cert=`) stops the
  server at start-up with the line number, as other bad values do.  Orchid
  takes such a line and leaves it out only when Tor starts, with a warning
  on standard error that an MCP client may never show.

### From Orchid 3.3.0

- With every directory unreachable (no network, a blocked one), Orchid no
  longer asks for the consensus again in a loop: 3.2.0 tried tens of
  thousands of times a second, burnt a core and flooded standard error.
- obfs4 bridges in `--config` (`Bridge obfs4 ... cert=... iat-mode=...`),
  in pure Java, with no name to look up locally.  The README says what a
  WebTunnel bridge's name lookup shows the local network.
- Internal addresses are dropped from an exit's answer to RESOLVE in Orchid
  as well; `tor_resolve` keeps its own, stricter check.
- Unreachable bridges are asked again with a backoff instead of in a loop.

## 0.2.0 (2026-12-08)

The first release.  0.1.0 (Phase 1) was not released: its security audit
found two things to fix before it was (C2, C4), and they are here with
the tools of Phase 2 and 3.

### Security

- Requests to different sites use different circuits, as in Tor Browser:
  the isolation key is a key of the process and the site (the registrable
  domain, or an onion service's address).  An exit relay can no longer tie
  an agent's visits to different sites together (C1).
- The page's title, the final URL and the redirects are inside the
  UNTRUSTED WEB CONTENT markers, with the text; only Orchid-MCP's own
  words are outside.  A Location header that is not a URL is no longer
  repeated in the error (C2).
- Errors do not repeat what the other end sent: a status line that is not
  HTTP, a certificate's names, the host of a refused redirect.  They say
  what kind of failure it was, in Orchid-MCP's words, or Orchid's own when
  Tor could not open the stream (C8).
- At shutdown, a request still running cannot start Tor again, and the
  server waits up to 10 seconds for Orchid's threads (C4).
- IPv6 addresses in errors are hidden as IPv4 addresses were (C7).

### New

- `tor_resolve`: an exit relay looks up a host name (RELAY_RESOLVE).
  Internal addresses in the answer are left out (Orchid 3.2.0 passes them
  on).
- `tor_circuits`: the circuits of this server's requests, with the exit's
  nickname and country and the streams; not the entry guard.
- Public IPv6 addresses can be fetched (C5).
- `--config FILE`: Tor settings from a torrc-like file (bridges,
  `ExitNodes`, `ClientOnionAuthDir`, ...), checked at start-up.
- `tor_status` says how many sites have circuits of their own.

### Build and tests

- Orchid 3.2.0, from Maven Central.
- A unit test starts the server as a process and checks that standard
  output carries JSON-RPC only.
- An integration check against a chutney test network, in CI: fetches
  through an exit and an onion service, and no name looked up outside Tor
  (C3).

### Known limitations

- Requests do not look like Firefox's to a site that examines TLS and
  HTTP/2 (C6; see the README).
- `tor_circuits` also lists circuits that Orchid built in advance and that
  carry no request yet (C11; to be fixed in 0.2.1).
