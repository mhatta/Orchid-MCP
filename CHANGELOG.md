# Changelog

## 0.2.1 (unreleased)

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
