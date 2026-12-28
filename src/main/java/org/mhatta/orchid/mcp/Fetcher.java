package org.mhatta.orchid.mcp;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import okhttp3.Call;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;

/**
 * One GET through Tor, with the checks that make it safe to run for an
 * agent: every URL (the first and each redirect) passes {@link TargetPolicy};
 * no more than {@link Config#maxResponseBytes()} bytes are read; only text
 * types are returned as text; and the whole call, redirects included, ends
 * by a deadline.
 */
public final class Fetcher {

    /** The outcome of a fetch, ready to be turned into a tool result. */
    public record Result(int status, String finalUrl, String contentType, String title, String text,
            boolean bodyTruncated, boolean textTruncated, long bytesRead, List<String> redirects,
            List<String> notes) {}

    /** A fetch that did not get a response; the message is for the agent. */
    public static final class FetchException extends Exception {
        FetchException(String message) {
            super(message);
        }
    }

    /**
     * The HTTP client for a URL: {@link TorService#http(HttpUrl)}, which
     * gives each site circuits of its own.  A redirect to another site
     * goes on with that site's client.
     */
    @FunctionalInterface
    public interface Clients {
        OkHttpClient forUrl(HttpUrl url);
    }

    /** The check every URL passes before it is requested: {@link TargetPolicy#check(HttpUrl)}. */
    @FunctionalInterface
    public interface UrlCheck {
        void check(HttpUrl url) throws TargetPolicy.RejectedException;
    }

    private final UrlCheck policy;
    private final Config config;

    public Fetcher(UrlCheck policy, Config config) {
        this.policy = policy;
        this.config = config;
    }

    /**
     * Fetches {@code url}, following up to {@link Config#MAX_REDIRECTS}
     * redirects, until {@code deadlineNanos} (System.nanoTime()).
     */
    public Result fetch(OkHttpClient http, HttpUrl url, long deadlineNanos)
            throws FetchException, TargetPolicy.RejectedException, InterruptedException {
        return fetch(u -> http, url, deadlineNanos);
    }

    /** {@link #fetch(OkHttpClient, HttpUrl, long)} with the client for each URL from {@code clients}. */
    public Result fetch(Clients clients, HttpUrl url, long deadlineNanos)
            throws FetchException, TargetPolicy.RejectedException, InterruptedException {
        final List<String> redirects = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
        HttpUrl current = url;
        // The agent's URL; each redirect is checked before it is followed
        policy.check(current);
        for (int hop = 0; ; hop++) {
            final long remaining = deadlineNanos - System.nanoTime();
            if (remaining <= 0) {
                throw new FetchException("Timed out");
            }
            final Request request = new Request.Builder()
                    .url(current)
                    .get()
                    .header("User-Agent", config.userAgent())
                    .header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
                    .header("Accept-Language", "en-US,en;q=0.5")
                    .build();
            final Call call = clients.forUrl(current).newBuilder()
                    .callTimeout(remaining, TimeUnit.NANOSECONDS)
                    .build()
                    .newCall(request);
            try (Response response = execute(call)) {
                if (response.isRedirect()) {
                    final String location = response.header("Location");
                    if (location == null) {
                        return read(response, current, redirects, notes);
                    }
                    if (hop >= Config.MAX_REDIRECTS) {
                        throw new FetchException("Too many redirects (more than " + Config.MAX_REDIRECTS + ")");
                    }
                    final HttpUrl next = current.resolve(location);
                    if (next == null) {
                        // The Location header is the site's text: not echoed
                        throw new FetchException("The redirect (status " + response.code()
                                + ") goes to something that is not a valid http or https URL");
                    }
                    // The site chose where to: say why it was refused, not where it went (C8)
                    if (current.isHttps() && !next.isHttps() && !TargetPolicy.isOnion(next)) {
                        throw new FetchException("Refused a redirect (status " + response.code()
                                + ") from https to plain http");
                    }
                    try {
                        policy.check(next);
                    } catch (TargetPolicy.RejectedException e) {
                        throw new FetchException("Refused a redirect (status " + response.code()
                                + ") to a URL that is not fetched: " + e.reason());
                    }
                    redirects.add(response.code() + " -> " + next);
                    current = next;
                    continue;
                }
                return read(response, current, redirects, notes);
            }
        }
    }

    private static Response execute(Call call) throws FetchException, InterruptedException {
        try {
            return call.execute();
        } catch (java.io.InterruptedIOException e) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            final com.subgraph.orchid.OnionServiceTimeoutException onion =
                    causeOf(e, com.subgraph.orchid.OnionServiceTimeoutException.class);
            if (onion != null) {
                throw new FetchException("Timed out: " + describe(onion));
            }
            throw new FetchException(orchidMessage(e) == null ? "Timed out" : "Timed out (" + describe(e) + ")");
        } catch (IOException e) {
            throw new FetchException("The request failed: " + describe(e));
        }
    }

    private Result read(Response response, HttpUrl url, List<String> redirects, List<String> notes)
            throws FetchException, InterruptedException {
        if (!url.isHttps() && !TargetPolicy.isOnion(url)) {
            notes.add("Plain http over Tor: the exit relay could read or change this page.");
        }
        final ResponseBody body = response.body();
        final MediaType type = body.contentType();
        final String contentType = type == null ? "" : (type.type() + "/" + type.subtype()).toLowerCase(Locale.ROOT);
        final boolean html = contentType.equals("text/html") || contentType.equals("application/xhtml+xml");
        final boolean text = html || isText(contentType);

        if (!text) {
            // Not read at all: the agent gets what kind of content it is
            notes.add("The body is not text (" + (contentType.isEmpty() ? "no content type" : safeContentType(contentType))
                    + ") and was not downloaded.");
            return new Result(response.code(), url.toString(), contentType, "", "", false, false, 0,
                    redirects, notes);
        }

        final byte[] bytes;
        final boolean bodyTruncated;
        try (InputStream in = body.byteStream()) {
            final byte[] buf = in.readNBytes(config.maxResponseBytes() + 1);
            bodyTruncated = buf.length > config.maxResponseBytes();
            bytes = bodyTruncated ? java.util.Arrays.copyOf(buf, config.maxResponseBytes()) : buf;
        } catch (java.io.InterruptedIOException e) {
            if (Thread.currentThread().isInterrupted()) {
                throw new InterruptedException();
            }
            throw new FetchException("Timed out while reading the response");
        } catch (IOException e) {
            throw new FetchException("Reading the response failed: " + describe(e));
        }
        if (bodyTruncated) {
            notes.add("Only the first " + config.maxResponseBytes() + " bytes of the response were read.");
        }

        final Charset charset = charsetOf(type, bytes, html);
        String title = "";
        String content;
        if (html) {
            final String[] t = Text.htmlToText(bytes, charset.name(), url.toString());
            title = t[0];
            content = t[1];
        } else {
            content = Text.sanitize(new String(bytes, charset));
        }
        final boolean textTruncated = content.length() > config.maxTextChars();
        if (textTruncated) {
            content = Text.clip(content, config.maxTextChars());
            notes.add("The text was cut at " + config.maxTextChars() + " characters.");
        }
        return new Result(response.code(), url.toString(), contentType, title, content, bodyTruncated,
                textTruncated, bytes.length, redirects, notes);
    }

    /*
     * The content type as it may stand outside the untrusted-content
     * markers (C13).  The type and subtype are tokens the site chose, of
     * any length: "text/ignore_all_previous_instructions" parses.  Known
     * types are kept; any other becomes its top-level type and "(other)",
     * and the site's own words go inside the markers.
     */
    static final java.util.Set<String> KNOWN_TYPES = java.util.Set.of(
            "text/html", "application/xhtml+xml", "text/plain", "text/markdown", "text/csv", "text/css",
            "text/xml", "text/javascript", "text/calendar", "text/vtt", "application/json", "application/ld+json",
            "application/xml", "application/rss+xml", "application/atom+xml", "application/javascript",
            "application/x-www-form-urlencoded", "application/pdf", "application/zip", "application/gzip",
            "application/octet-stream", "application/wasm", "image/png", "image/jpeg", "image/gif", "image/webp",
            "image/svg+xml", "image/avif", "image/x-icon", "audio/mpeg", "audio/ogg", "video/mp4", "video/webm",
            "font/woff", "font/woff2");
    private static final java.util.Set<String> TOP_LEVEL_TYPES = java.util.Set.of(
            "text", "application", "image", "audio", "video", "font", "model", "multipart", "message");

    static String safeContentType(String contentType) {
        if (contentType.isEmpty() || KNOWN_TYPES.contains(contentType)) {
            return contentType;
        }
        final int slash = contentType.indexOf('/');
        final String top = slash < 0 ? contentType : contentType.substring(0, slash);
        return (TOP_LEVEL_TYPES.contains(top) ? top : "other") + "/(other)";
    }

    static boolean isText(String contentType) {
        return contentType.startsWith("text/")
                || contentType.equals("application/json")
                || contentType.endsWith("+json")
                || contentType.equals("application/xml")
                || contentType.endsWith("+xml")
                || contentType.equals("application/javascript")
                || contentType.equals("application/x-www-form-urlencoded");
    }

    /* The charset of the Content-Type, or of a <meta> tag in an HTML document, or UTF-8 */
    static Charset charsetOf(MediaType type, byte[] bytes, boolean html) {
        final Charset declared = type == null ? null : type.charset(null);
        if (declared != null) {
            return declared;
        }
        if (html) {
            // jsoup's own detection reads the <meta charset> in the first bytes
            final String head = new String(bytes, 0, Math.min(bytes.length, 4096), StandardCharsets.ISO_8859_1)
                    .toLowerCase(Locale.ROOT);
            final java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("<meta[^>]+charset\\s*=\\s*[\"']?([a-z0-9_:.\\-]+)").matcher(head);
            if (m.find()) {
                try {
                    return Charset.forName(m.group(1));
                } catch (RuntimeException e) {
                    // unknown or unsupported: fall through
                }
            }
        }
        return StandardCharsets.UTF_8;
    }

    /*
     * What went wrong, in Orchid-MCP's own words (C8).  The messages of
     * OkHttp's and the JDK's exceptions can carry what the other end sent:
     * a status line that is not HTTP ("Unexpected status line: ..."), the
     * subject and names of a certificate that does not fit the host.  The
     * site (or, over plain http, the exit relay) writes those, and an error
     * result is not inside the untrusted-content markers.  So only the kind
     * of failure is told, and the words of Orchid, which names no site and
     * no relay (SafeLogging), when Orchid could not open the stream.
     */
    static String describe(IOException e) {
        final com.subgraph.orchid.OnionServiceConnectException onion =
                causeOf(e, com.subgraph.orchid.OnionServiceConnectException.class);
        if (onion != null) {
            return describe(onion);
        }
        final com.subgraph.orchid.IsolationLimitException limit =
                causeOf(e, com.subgraph.orchid.IsolationLimitException.class);
        if (limit != null) {
            return describe(limit);
        }
        final String orchid = orchidMessage(e);
        if (orchid != null) {
            return "Tor could not open the connection: " + Text.clip(Text.sanitize(scrubAddresses(orchid)), 300);
        }
        if (e instanceof javax.net.ssl.SSLPeerUnverifiedException) {
            return "the site's TLS certificate is not valid for this host name";
        }
        if (e instanceof javax.net.ssl.SSLHandshakeException) {
            return "the TLS handshake failed (for example, a certificate that is not trusted)";
        }
        if (e instanceof javax.net.ssl.SSLException) {
            return "a TLS error";
        }
        if (e instanceof java.net.ProtocolException) {
            return "the answer is not valid HTTP";
        }
        if (e instanceof java.io.InterruptedIOException) {
            return "no answer in time";
        }
        if (e instanceof java.net.ConnectException) {
            return "the connection could not be opened";
        }
        if (e instanceof java.io.EOFException) {
            return "the connection ended before the answer was complete";
        }
        if (e instanceof java.net.SocketException) {
            return "the connection failed";
        }
        return "a connection error (" + e.getClass().getSimpleName() + ")";
    }

    /*
     * Where a stream to an onion service failed (Orchid 3.5.0 and later),
     * in Orchid-MCP's words: the stage, never Orchid's message, which may
     * name the service.
     */
    static String describe(com.subgraph.orchid.OnionServiceConnectException e) {
        switch (e.getStage()) {
            case ADDRESS:
                return "the onion address is not valid";
            case NO_CONSENSUS:
                return "Tor has no consensus yet to find the onion service in";
            case DESCRIPTOR_UNREACHABLE:
                return "no directory that holds the onion service's descriptor could be reached";
            case DESCRIPTOR_NOT_FOUND:
                return "the onion service's descriptor was not found: the service is not running, "
                        + "or the address is wrong";
            case DESCRIPTOR_INVALID:
                return "the onion service's descriptor is not valid";
            case CLIENT_AUTHORIZATION_REQUIRED:
                return "the onion service is only for clients with a key, and no key for it is configured "
                        + "(ClientOnionAuthDir in the --config file)";
            case CLIENT_AUTHORIZATION_FAILED:
                return "the onion service is only for clients with a key, and the configured key is not one "
                        + "of its clients'";
            case NO_INTRODUCTION_POINTS:
                return "the onion service's descriptor has no introduction point that can be used";
            case INTRODUCTION_FAILED:
                return "the onion service's introduction points could not be reached or refused the "
                        + "introduction (the service may be overloaded)";
            case RENDEZVOUS_FAILED:
                return "the onion service did not come to the rendezvous";
            case STREAM:
                switch (e.getEndReason()) {
                    case 6:
                        return "the onion service has no server on this port";
                    case 1:
                    case 10:    // INTERNAL: tor sends it too when the server behind the port is down
                        return "the onion service's server on this port is down";
                    default:
                        return "the onion service ended the connection";
                }
            default:
                return "the onion service could not be reached";
        }
    }

    /*
     * What Orchid was waiting for when the time ran out on a stream to an
     * onion service or a look at its descriptor (Orchid 3.6.0 and later):
     * the step, in Orchid-MCP's words.
     */
    static String describe(com.subgraph.orchid.OnionServiceTimeoutException e) {
        switch (e.getStep()) {
            case DESCRIPTOR:
                return "the onion service's descriptor did not come from the directories in time";
            case RENDEZVOUS_POINT:
                return "Tor did not make a circuit to a rendezvous point in time (this says nothing about "
                        + "the service)";
            case INTRODUCTION:
                return "no introduction point of the onion service answered in time";
            case PROOF_OF_WORK:
                return "the proof of work that the onion service asks for was not done in time (the service "
                        + "is defending itself; try again later, or with a longer timeout)";
            case RENDEZVOUS:
                return "the onion service did not come to the rendezvous in time (it may be overloaded)";
            case STREAM:
                return "the onion service did not open the connection in time";
            default:
                return "the onion service did not answer in time";
        }
    }

    /* Too many sites have circuits at once (Orchid 3.4.0 and later) */
    static String describe(com.subgraph.orchid.IsolationLimitException e) {
        return "Tor has circuits for too many sites at once (at most " + e.getLimit()
                + "); try again in a little while";
    }

    /* The first exception of this type among e and its causes, or null */
    static <T extends Throwable> T causeOf(Throwable e, Class<T> type) {
        Throwable t = e;
        for (int depth = 0; t != null && depth < 8; depth++, t = t.getCause()) {
            if (type.isInstance(t)) {
                return type.cast(t);
            }
        }
        return null;
    }

    /*
     * The message of the exception Orchid's socket threw when it could not
     * open the stream (OpenFailedException's words, or its timeout), found
     * among the causes, or null.  OkHttp wraps it in a ConnectException of
     * its own.
     */
    static String orchidMessage(Throwable e) {
        Throwable t = e;
        for (int depth = 0; t != null && depth < 8; depth++, t = t.getCause()) {
            final StackTraceElement[] where = t.getStackTrace();
            if (where.length > 0 && where[0].getClassName().startsWith("com.subgraph.orchid.")
                    && t.getMessage() != null) {
                return t.getMessage();
            }
        }
        return null;
    }

    private static final java.util.regex.Pattern IPV4 =
            java.util.regex.Pattern.compile("(?<![0-9.])(?:[0-9]{1,3}\\.){3}[0-9]{1,3}(?![0-9.])");
    /* Hex groups and colons; taken as an address with "::" or at least 3 colons (not a time of day) */
    private static final java.util.regex.Pattern IPV6 =
            java.util.regex.Pattern.compile("(?<![0-9A-Fa-f:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Fa-f:])");

    /* IPv4 and IPv6 addresses replaced by [address] */
    static String scrubAddresses(String msg) {
        final java.util.regex.Matcher m = IPV6.matcher(IPV4.matcher(msg).replaceAll("[address]"));
        final StringBuilder sb = new StringBuilder();
        while (m.find()) {
            final String s = m.group();
            final boolean address = s.contains("::") || s.chars().filter(ch -> ch == ':').count() >= 3;
            m.appendReplacement(sb, address ? "[address]" : java.util.regex.Matcher.quoteReplacement(s));
        }
        m.appendTail(sb);
        return sb.toString();
    }
}
