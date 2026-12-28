# Orchid-MCP

[![CI](https://github.com/mhatta/Orchid-MCP/actions/workflows/ci.yml/badge.svg)](https://github.com/mhatta/Orchid-MCP/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mhatta/Orchid-MCP)](https://github.com/mhatta/Orchid-MCP/releases/latest)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)
[![Java 17+](https://img.shields.io/badge/java-17%2B-orange)](#building)

An [MCP](https://modelcontextprotocol.io/) server that lets AI agents fetch
web pages and onion services through the Tor network.  The Tor client is
[Orchid](https://github.com/mhatta/Orchid), embedded in the same Java
process: there is no Tor daemon to install and no local SOCKS port.

Orchid-MCP speaks MCP over stdio (protocol 2025-11-25) and is meant to be
started by an MCP client such as Claude Desktop or Claude Code.

**Status:** 0.3.0.  GET requests, name lookups and onion service descriptors only: nothing is posted or submitted.
See `CHANGELOG.md`.

## Tools

| Tool | What it does | Network |
| --- | --- | --- |
| `tor_status` | Whether Tor is running, how far it is in connecting, and whether the clock is right | none; does not start Tor |
| `tor_fetch` | GET a URL (http, https or a v3 `.onion`) and return its text | through Tor |
| `tor_resolve` | Have an exit relay look up a host name's IPv4 and IPv6 addresses, and name that exit | through Tor |
| `tor_onion_info` | What an onion service's descriptor says: online, client authorization, single onion service, introduction points, proof of work | Tor directories only; nothing is sent to the service |
| `tor_circuits` | The circuits that carry this server's requests: exit nickname and country, streams | none; does not start Tor |
| `tor_check_exit` | Ask check.torproject.org whether requests come through Tor, and from which exit | through Tor |
| `tor_new_identity` | New circuits for later requests (at most once every 10 seconds) | Orchid builds new circuits |

`tor_fetch` returns the status, the final URL, redirects, the content type,
the title, and the text of the page.  HTML is turned into its visible text
(as far as the markup says what is visible), with link targets kept; JSON, XML and other text types are
returned as they are; binary content (images, PDF, archives) is not
downloaded at all.

## Building

Orchid-MCP needs Java 17 or later and Orchid 3.6.0 or later (from Maven
Central).

```sh
./gradlew installDist
```

This makes `build/install/orchid-mcp/bin/orchid-mcp` (and `orchid-mcp.bat`).

To try changes to Orchid that are not released yet, build against an
Orchid checkout:

```sh
./gradlew installDist -PorchidDir=../Orchid
```

## Using it

Claude Code:

```sh
claude mcp add orchid -- /path/to/orchid-mcp/build/install/orchid-mcp/bin/orchid-mcp
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "orchid": {
      "command": "/path/to/orchid-mcp/build/install/orchid-mcp/bin/orchid-mcp",
      "args": []
    }
  }
}
```

Tor starts at the first request that needs it, not when the client starts
the server: a client that starts all its servers at launch does not make
this computer connect to Tor until an agent actually uses it.  The first
request waits for Tor to connect, a few seconds with a warm cache and up to
a minute without one.  `--start eager` connects at once instead.

## Options

| Option (environment variable) | Default | Limit |
| --- | --- | --- |
| `--data-dir DIR` (`ORCHID_MCP_DATA_DIR`) | `~/.local/share/orchid-mcp`, `~/Library/Application Support/orchid-mcp`, `%LOCALAPPDATA%\orchid-mcp` | |
| `--config FILE` | none | see below |
| `--start lazy\|eager` | lazy | |
| `--timeout SECONDS` | 60 | 180 |
| `--max-response-bytes N` | 2 MiB | 16 MiB |
| `--max-text-chars N` | 50,000 | 500,000 |
| `--max-concurrent N` | 4 | 8 |
| `--requests-per-minute N` | 30 | 120 |
| `--allow-ports LIST` | `80,443` | |
| `--allow-hosts LIST` | any public host | |
| `--user-agent STRING` | Firefox ESR 153 on Windows | |
| `--verbose` | warnings only | |

Clients often start a server for each session or window.  The first takes
the data directory; each other server that runs at the same time takes the
first free of `instances/2` to `instances/8` under it, a data directory of
its own with entry guards of its own, kept from one run to the next.  (Two
processes writing one directory would keep replacing each other's guards.)

Each environment variable is `ORCHID_MCP_` and the option name in capitals,
with underscores: `ORCHID_MCP_ALLOW_PORTS=80,443,8080`.  The command line
wins over the environment.

### Tor settings (`--config`)

Bridges, the countries of exits and keys for onion services that need
client authorization are the user's settings, not the agent's: they come
from a torrc-like file, never from a tool's arguments.

```
# Bridges, where the Tor network is blocked
UseBridges 1
Bridge obfs4 192.0.2.2:443 <fingerprint> cert=<cert> iat-mode=0
Bridge webtunnel 192.0.2.1:443 <fingerprint> url=https://example.com/path ver=0.0.1

# Exits in these countries only (a smaller set of exits: easier to watch)
ExitNodes {de},{nl}
StrictNodes 1

# Keys for onion services with client authorization, as Tor keeps them:
# <address>:descriptor:x25519:<key> in each *.auth_private file
ClientOnionAuthDir /home/me/.config/orchid-mcp/onion-auth
```

Bridges are plain, obfs4 (Orchid 3.3.0 and later, built in, in pure Java)
or WebTunnel, as [bridges.torproject.org](https://bridges.torproject.org/)
gives them.  A WebTunnel bridge's server name (in `url=`) is looked up with
the system's resolver, in the clear on most networks, so the network sees
which site the bridge hides behind (not the path, the bridge's secret); an
obfs4 bridge is reached by its address, with no name to look up.  Where the
local network must not see a name, use obfs4.  A bridge line that Orchid
cannot use (another transport, such as snowflake or meek, or an obfs4 line
without `cert=`) stops the server at start-up, with the line's number.

Orchid 3.6.0 can also ask the Tor Project's Moat service for bridges.
Orchid-MCP never does: that request goes around Tor, from this computer's
address, and an agent should not make it unasked.  Get bridge lines with
Tor Browser or bridges.torproject.org and put them in the file.

The options are Orchid's (`TorConfigProperties`), named as in Tor.  An
unknown option or a bad value stops the server at start-up, with the line
number; the value is not repeated, as it may be a bridge or a key.  The
options that keep requests inside Tor and off the local network
(`ClientRejectInternalAddresses`, `EnforceDistinctSubnets`, `SafeLogging`)
cannot be set here, nor `DataDirectory` (use `--data-dir`).  Lines that
turn off what protects anonymity (`UseEntryGuards 0`, `ConnectionPadding 0`,
`CircuitPadding 0`) also stop the server.  Keep the file
and the key directory readable by you only (`chmod 600`); Orchid-MCP warns
if others can read them.

## Security design

An agent that fetches pages is steered by what it reads, and anything it
fetches through Tor leaves through a relay run by a stranger.  Orchid-MCP
is built on these assumptions:

**What leaves the process goes through Tor, and only there.**

- Connections are Orchid streams (`TorClient.getSocketFactory()`); the HTTP
  client is pinned to `Proxy.NO_PROXY`, so the JVM's proxy settings
  (`https.proxyHost`, the system proxy selector) cannot send a request
  around Tor.
- The JDK does not check certificates over the network itself: a JVM set
  to do so (`ocsp.enable`, `com.sun.net.ssl.checkRevocation`,
  `com.sun.security.enableCRLDP` or `com.sun.security.enableAIAcaIssuers`
  true, as in `JAVA_OPTS`) would connect to OCSP and CA servers around Tor,
  and Orchid-MCP refuses to start under it.
- Host names are never resolved locally.  The exit relay resolves them.
  (The one name that is: a WebTunnel bridge's server, before Tor is
  reached; see "Tor settings".)
- Requests to different sites use different circuits, as in Tor Browser:
  the isolation key is a key of the process and the site (the registrable
  domain, such as `example.co.uk` for `www.example.co.uk`; an onion
  service's address).  An exit relay sees one site's requests, and cannot
  tie an agent's visit to one site to its visit to another.  A redirect to
  another site goes on over that site's circuits.  `tor_new_identity`
  replaces the process key: new circuits for every site.
- Orchid's `ClientRejectInternalAddress`, `EnforceDistinctSubnets` and
  `SafeLogging` are set on explicitly, whatever Orchid's defaults.

**Only the public Internet and the onion network can be reached.**  Every
URL, and every redirect, is checked before it is requested:

- http and https only, with no user name or password in the URL;
- only the allowed ports (80 and 443 by default);
- IPv4 addresses only as four decimal numbers, and only public ones (no
  loopback, private, link-local such as 169.254.169.254, CGNAT, test or
  multicast ranges); no other spelling of a number (`2130706433`,
  `0x7f.1`, `127.1`);
- IPv6 addresses only in the global unicast range 2000::/3, and not in
  its documentation (2001:db8::/32, 3fff::/20), 6to4 (2002::/16) or IETF
  assignment (2001::/23, with Teredo) parts;
- no single-label names and no names under `localhost`, `local`,
  `internal`, `lan`, `home.arpa` and other special-use or private suffixes;
- onion addresses of version 3 only; no `.exit` names;
- a redirect from https to plain http is refused (except to an onion
  service, which is encrypted end to end); at most 5 redirects.

**The agent gets text, bounded, and marked as untrusted.**

- At most 2 MiB is read from a response (after decompression, so a
  compression bomb stops there) and at most 50,000 characters are
  returned.
- Binary content is not downloaded.
- Text that the markup itself hides is dropped: scripts, styles, templates
  and hidden elements (`hidden`, `aria-hidden`, and inline `display:none`,
  `visibility:hidden`, `font-size:0` and `opacity:0`).  Text hidden by a
  style sheet's class, placed off the screen or written in the colour of
  the background is not seen without rendering the page, and is kept.
- Characters that do not print are removed: control characters,
  bidirectional overrides, zero-width characters and Unicode tag
  characters, which can spell out instructions that a reader of the page
  never sees.
- The page text is returned between `BEGIN/END UNTRUSTED WEB CONTENT`
  markers that carry an id drawn anew for each call, so a page cannot end
  the frame early with a marker of its own; words in the page that look
  like a marker are replaced as well.

These measures narrow prompt injection; no server can prevent it.  An
agent with other powerful tools should not act on fetched text without the
user's confirmation.

**A fetch also sends something out: its URL.**  An agent that a page or a
document has talked into it can put what it read elsewhere (a file, a
secret) into a URL on a site of the attacker's choice, and Tor only hides
where that request came from.  A lookup sends its name to the name servers
of the name's domain in the same way (`secret.attacker.example`).
`tor_fetch` and `tor_resolve` are therefore not marked read-only, so that
clients that let read-only tools run without asking ask for them; keep it
that way in the client.  `--allow-hosts example.com,onion`
limits every tool, and every redirect, to those hosts and their
subdomains (`onion` allows every onion service).

**The Tor network is not a free resource.**  At most 30 requests a minute
(in bursts of 10) and 4 at a time; every limit has a ceiling that options
cannot raise.  GET only: no forms are submitted, nothing is posted.

**Every call ends.**  Each tool call has a deadline (60 s by default)
covering the wait for Tor, the connection, redirects and reading; at the
deadline the request thread is interrupted and the agent gets an error.

**Standard output carries the protocol only.**  `System.out` is pointed at
standard error before anything else runs, so no library can write to the
protocol stream by mistake; Orchid's messages go to standard error, warnings
only unless `--verbose`, and SafeLogging keeps destinations and relay
addresses out of them.  MCP clients often keep a server's standard error
in a log file.

**What Tor does not do for you.**  Tor hides where a request comes from,
not what it says: an agent that puts a name or an e-mail address in a URL
gives it away.  Orchid is a different implementation from Tor, and its
traffic can be told apart from Tor's by an observer; plain http is visible
to the exit relay, which can also change it.  The `tor_fetch` description
tells the agent the first of these.

Requests say they come from Firefox (the User-Agent of Tor Browser's
Firefox ESR), but they are made by OkHttp and the JDK's TLS: the TLS
ClientHello, the HTTP/2 settings and the order of the headers are not
Firefox's, and a site that looks at them can tell that the request does
not come from a browser.  Orchid-MCP does not try to hide this; it is
not Tor Browser, and a site that must not know it is talking to a
program should be visited with Tor Browser.

## Testing

`./gradlew test` runs the unit tests; they use no network beyond a local
HTTP server.  One of them starts the server as a separate process, as an MCP
client does, and checks that every line on its standard output is a
JSON-RPC message.

The integration check runs the server against a private Tor network made
with [chutney](https://gitlab.torproject.org/tpo/core/chutney) (CI: the
`chutney` job):

```sh
python3 -m venv venv && venv/bin/pip install --require-hashes -r tools/chutney/requirements.txt
PATH="$PWD/venv/bin:$PATH" tools/chutney/run.sh /path/to/chutney
```

It needs `tor`, `tor-gencert` and JDK 21 (the check installs a name resolver
of its own; the server itself stays on Java 17).  `CHUTNEY_IPV4_ONLY=1` is
for machines without IPv6.  The check (`src/chutney`) speaks MCP to the
server (`TestNetworkServer`: the same server with the test network's
authorities) and has it fetch a page through an exit and through the test
network's onion service, list its circuits, and end when standard input
closes.  Standard output must carry JSON-RPC only, and the server's JVM must
never have looked up a name of a request itself; a lookup it makes on
purpose at start-up is the control that the count works.

## License

BSD 3-Clause; see `LICENSE`.  Orchid, the MCP Java SDK, OkHttp and jsoup are
under their own licenses.  The distribution also carries `orchid-pow`, the
solver of the proof of work that onion services under attack ask for, which
is under the LGPL 3.0 (as tevador's Equi-X, which it ports); it is a
separate jar in `lib/`, used through Orchid's `PowSolver` interface, and
can be replaced or removed (onion services that ask for proof of work then
cannot be reached while they do).
