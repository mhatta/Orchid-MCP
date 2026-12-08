package org.mhatta.orchid.mcp;

import java.net.Proxy;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.HexFormat;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.sockets.OrchidSocketFactory;

import okhttp3.OkHttpClient;

/**
 * The embedded Tor client, and the HTTP client that goes through it.
 *
 * <p>All requests of this server share one isolation key, and so circuits
 * that no other program uses; {@link #newIdentity()} replaces the key, so
 * that later requests cannot be linked to earlier ones by their circuits.
 */
public class TorService {

    /** Where Tor is in starting up. */
    public record Status(boolean started, boolean ready, int percent, String message) {}

    /** Thrown by {@link #start()} once the service has been stopped. */
    public static final class StoppedException extends IllegalStateException {
        StoppedException() {
            super("Orchid-MCP is shutting down");
        }
    }

    private final Config config;
    private final SecureRandom random = new SecureRandom();
    private TorClient client;           // guarded by this
    private String isolationKey;        // guarded by this
    private OkHttpClient http;          // guarded by this
    private boolean stopped;            // guarded by this

    public TorService(Config config) {
        this.config = config;
        this.isolationKey = newKey();
    }

    /**
     * Starts Tor if it has not started (it then bootstraps in the background).
     *
     * @throws StoppedException after {@link #stop()}: a request that was
     *         still running at shutdown does not start a new Tor client
     */
    public synchronized TorClient start() {
        if (stopped) {
            throw new StoppedException();
        }
        if (client == null) {
            final TorClient c = new TorClient();
            final TorConfig tc = c.getConfig();
            tc.setDataDirectory(config.dataDirectory());
            // Defaults that matter here, set explicitly so that a change of
            // Orchid's defaults cannot loosen them:
            tc.setClientRejectInternalAddress(true);
            tc.setEnforceDistinctSubnets(true);
            tc.setSafeLogging(true);
            configure(c);
            c.start();
            client = c;
        }
        return client;
    }

    /**
     * Called with the new Tor client before it starts; nothing by default.
     * The integration tests use it to point Orchid at a private test network.
     */
    protected void configure(TorClient client) {
    }

    public synchronized boolean isStarted() {
        return client != null;
    }

    public synchronized Status status() {
        if (client == null) {
            return new Status(false, false, 0, "Not started (Tor starts at the first request)");
        }
        final int percent = client.getBootstrapPercent();
        return new Status(true, percent >= 100, percent, client.getBootstrapMessage());
    }

    /**
     * Starts Tor if needed and waits until it can open streams, for at most
     * {@code millis}.
     */
    public void awaitReady(long millis) throws InterruptedException, TimeoutException {
        final TorClient c = start();
        c.waitUntilReady(Math.max(1, millis));
    }

    /** The HTTP client for the current isolation key. */
    public synchronized OkHttpClient http() {
        if (http == null) {
            http = buildHttpClient(start(), isolationKey);
        }
        return http;
    }

    /*
     * Everything that could take a request around Tor is pinned here:
     * - proxy(NO_PROXY): OkHttp would otherwise follow the JVM's proxy
     *   settings (https.proxyHost, the system ProxySelector) and send the
     *   request to that proxy directly, not through Tor;
     * - dns(): OkHttp resolves names itself before connecting; the
     *   placeholder addresses carry the name to the exit relay, which
     *   resolves it, so no name reaches the local resolver;
     * - socketFactory(): every connection is a Tor stream on circuits of
     *   this isolation key;
     * - no redirects (each is checked by Fetcher), no cookies, no cache.
     * retryOnConnectionFailure stays on: a pooled connection that the server
     * or the exit relay has closed in the meantime is found out only when it
     * is used, and the request is then sent again on a new one.  Requests
     * are GET only, so sending one again changes nothing.
     */
    static OkHttpClient buildHttpClient(TorClient tor, String isolationKey) {
        return new OkHttpClient.Builder()
                .proxy(Proxy.NO_PROXY)
                .socketFactory(tor.getSocketFactory(isolationKey))
                .dns(host -> Collections.singletonList(OrchidSocketFactory.unresolvedAddress(host)))
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(true)
                .cache(null)
                .connectTimeout(60, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS)
                .writeTimeout(30, TimeUnit.SECONDS)
                .build();
    }

    /**
     * A new isolation key (new circuits for later requests) and Orchid's
     * NEWNYM.  Returns the milliseconds until Orchid's new identity takes
     * effect (Orchid allows one every 10 seconds), 0 if at once.
     */
    public long newIdentity() {
        final TorClient c;
        final OkHttpClient old;
        synchronized (this) {
            isolationKey = newKey();
            old = http;
            http = null;
            c = client;
        }
        if (old != null) {
            old.connectionPool().evictAll();
        }
        return c == null ? 0 : c.newIdentity();
    }

    /**
     * Stops Tor for good and waits up to 10 seconds for Orchid's threads to
     * end ({@link TorClient#close()}).  Later calls of {@link #start()},
     * and so of {@link #http()} and {@link #awaitReady(long)}, throw
     * {@link StoppedException}.
     */
    public void stop() {
        final OkHttpClient h;
        final TorClient c;
        synchronized (this) {
            stopped = true;
            h = http;
            c = client;
            http = null;
            client = null;
        }
        if (h != null) {
            h.connectionPool().evictAll();
            h.dispatcher().executorService().shutdown();
        }
        if (c != null) {
            // Not under the lock: status() answers while this waits
            c.close();
        }
    }

    public synchronized boolean isStopped() {
        return stopped;
    }

    public static String orchidVersion() {
        try {
            return ApplicationProperties.getVersion();
        } catch (RuntimeException e) {
            return "unknown";
        }
    }

    private String newKey() {
        final byte[] b = new byte[16];
        random.nextBytes(b);
        return "orchid-mcp-" + HexFormat.of().formatHex(b);
    }
}
