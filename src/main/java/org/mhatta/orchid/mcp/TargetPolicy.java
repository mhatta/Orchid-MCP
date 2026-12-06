package org.mhatta.orchid.mcp;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

import okhttp3.HttpUrl;

/**
 * Which URLs an agent may fetch.  The rules hold for the first URL and for
 * every redirect.
 *
 * <p>Orchid refuses internal IPv4 addresses and "localhost" itself
 * (ClientRejectInternalAddress), and exit relays refuse private addresses
 * after resolving a name.  This class checks again, before anything leaves
 * the process and more strictly, so that a page cannot steer an agent to
 * what is not on the public Internet or the onion network:
 *
 * <ul>
 * <li>http and https only, without a user name or password in the URL;</li>
 * <li>only the configured ports (80 and 443 by default);</li>
 * <li>IPv4 addresses only in the dotted-quad form and only public ones;
 *     no other spelling of a number ("2130706433", "0x7f.1", "127.1");</li>
 * <li>no IPv6 literals (Orchid's exits are IPv4 only);</li>
 * <li>no single-label names and no names under special-use or private
 *     suffixes (localhost, local, internal, lan, home.arpa, ...);</li>
 * <li>onion addresses of version 3 only; no .exit names.</li>
 * </ul>
 */
public final class TargetPolicy {

    /** A URL that may not be fetched; the message says why, for the agent. */
    public static final class RejectedException extends Exception {
        RejectedException(String message) {
            super(message);
        }
    }

    private static final Pattern DOTTED_QUAD =
            Pattern.compile("(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}");
    /* A label that some resolver could read as (part of) a number: decimal, octal or hex */
    private static final Pattern NUMERIC_LABEL = Pattern.compile("(0[xX][0-9a-fA-F]*|[0-9]+)");
    private static final Pattern ONION_V3_LABEL = Pattern.compile("[a-z2-7]{56}");
    private static final Pattern HOST_LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?|xn--[a-z0-9-]{1,59}");

    /* Special-use and private-use names (RFC 6761, RFC 6762, RFC 8375, ICANN's .internal), and common private ones */
    private static final String[] BLOCKED_SUFFIXES = {
        "localhost", "local", "localdomain", "internal", "intranet", "private", "corp", "home", "lan",
        "home.arpa", "test", "invalid", "example", "arpa", "exit", "i2p", "alt"
    };

    private final Set<Integer> allowedPorts;

    public TargetPolicy(Set<Integer> allowedPorts) {
        this.allowedPorts = allowedPorts;
    }

    /** Parses and checks a URL given by the agent. */
    public HttpUrl check(String url) throws RejectedException {
        final HttpUrl parsed = parse(url);
        check(parsed);
        return parsed;
    }

    /** Parses an http or https URL, without checking where it goes. */
    public static HttpUrl parse(String url) throws RejectedException {
        if (url == null || url.isEmpty()) {
            throw new RejectedException("No URL given");
        }
        if (url.length() > 4096) {
            throw new RejectedException("The URL is longer than 4096 characters");
        }
        final String trimmed = url.trim();
        final int colon = trimmed.indexOf(':');
        final String scheme = colon > 0 ? trimmed.substring(0, colon).toLowerCase(Locale.ROOT) : "";
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new RejectedException("Only http and https URLs can be fetched");
        }
        final HttpUrl parsed = HttpUrl.parse(trimmed);
        if (parsed == null) {
            throw new RejectedException("Not a valid URL: " + Text.clip(trimmed, 200));
        }
        return parsed;
    }

    /** Checks a parsed URL, such as the target of a redirect. */
    public void check(HttpUrl url) throws RejectedException {
        if (!url.scheme().equals("http") && !url.scheme().equals("https")) {
            throw new RejectedException("Only http and https URLs can be fetched");
        }
        if (!url.username().isEmpty() || !url.password().isEmpty()) {
            throw new RejectedException("URLs with a user name or password are not fetched");
        }
        if (!allowedPorts.contains(url.port())) {
            throw new RejectedException("Port " + url.port() + " is not allowed (allowed: "
                    + allowedPorts + "; see --allow-ports)");
        }
        checkHost(url.host());
    }

    static void checkHost(String rawHost) throws RejectedException {
        final String host = rawHost.toLowerCase(Locale.ROOT);
        if (host.isEmpty()) {
            throw new RejectedException("The URL has no host");
        }
        if (host.contains(":") || host.startsWith("[")) {
            throw new RejectedException("IPv6 addresses are not supported: Orchid's exits are IPv4 only");
        }
        if (DOTTED_QUAD.matcher(host).matches()) {
            if (!isPublicIPv4(host)) {
                throw new RejectedException("Not a public address: " + host);
            }
            return;
        }
        final String[] labels = host.split("\\.", -1);
        for (String label : labels) {
            if (label.isEmpty()) {
                throw new RejectedException("Malformed host name: " + host);
            }
        }
        // "127.1", "2130706433", "0x7f.0.0.1", "010.0.0.1": numbers that are not a plain dotted quad
        if (NUMERIC_LABEL.matcher(labels[labels.length - 1]).matches()) {
            throw new RejectedException("Addresses are accepted only as four decimal numbers (a.b.c.d): " + host);
        }
        if (host.endsWith(".onion")) {
            checkOnion(labels);
            return;
        }
        if (labels.length < 2) {
            throw new RejectedException("Single-label host names are not fetched: " + host);
        }
        for (String suffix : BLOCKED_SUFFIXES) {
            if (host.equals(suffix) || host.endsWith("." + suffix)) {
                throw new RejectedException("Names under ." + suffix + " are not on the public Internet: " + host);
            }
        }
        for (String label : labels) {
            if (label.length() > 63 || !HOST_LABEL.matcher(label).matches()) {
                throw new RejectedException("Malformed host name: " + Text.clip(host, 100));
            }
        }
        if (host.length() > 253) {
            throw new RejectedException("The host name is too long");
        }
    }

    private static void checkOnion(String[] labels) throws RejectedException {
        // [subdomain.]<56 characters>.onion
        if (labels.length < 2) {
            throw new RejectedException("Malformed onion address");
        }
        final String id = labels[labels.length - 2];
        if (id.length() == 16) {
            throw new RejectedException("Version 2 onion addresses no longer work; only version 3 (56 characters)");
        }
        if (!ONION_V3_LABEL.matcher(id).matches()) {
            throw new RejectedException("Malformed onion address: a version 3 address has 56 characters a-z, 2-7");
        }
        for (int i = 0; i < labels.length - 2; i++) {
            if (!HOST_LABEL.matcher(labels[i]).matches()) {
                throw new RejectedException("Malformed onion address");
            }
        }
    }

    /* Not in a range that RFC 6890 and its successors mark as not globally reachable */
    static boolean isPublicIPv4(String dottedQuad) {
        final String[] p = dottedQuad.split("\\.");
        final int a = Integer.parseInt(p[0]), b = Integer.parseInt(p[1]), c = Integer.parseInt(p[2]);
        if (a == 0 || a == 10 || a == 127 || a >= 224) {
            return false;                               // this network, private, loopback, multicast, reserved
        }
        if (a == 100 && b >= 64 && b <= 127) {
            return false;                               // shared address space (CGNAT)
        }
        if (a == 169 && b == 254) {
            return false;                               // link local
        }
        if (a == 172 && b >= 16 && b <= 31) {
            return false;                               // private
        }
        if (a == 192 && b == 168) {
            return false;                               // private
        }
        if (a == 192 && b == 0 && (c == 0 || c == 2)) {
            return false;                               // IETF protocol assignments, TEST-NET-1
        }
        if (a == 192 && b == 88 && c == 99) {
            return false;                               // 6to4 relay anycast (deprecated)
        }
        if (a == 198 && (b == 18 || b == 19)) {
            return false;                               // benchmarking
        }
        if (a == 198 && b == 51 && c == 100) {
            return false;                               // TEST-NET-2
        }
        if (a == 203 && b == 0 && c == 113) {
            return false;                               // TEST-NET-3
        }
        return true;
    }

    /** Whether a URL is on an onion service (end-to-end encrypted even over http). */
    public static boolean isOnion(HttpUrl url) {
        return url.host().endsWith(".onion");
    }
}
