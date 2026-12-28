package org.mhatta.orchid.mcp;

import java.net.Proxy;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.CircuitInfo;
import com.subgraph.orchid.OpenFailedException;
import com.subgraph.orchid.ResolveResult;
import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;
import com.subgraph.orchid.sockets.OrchidSocketFactory;

import okhttp3.ConnectionPool;
import okhttp3.HttpUrl;
import okhttp3.OkHttpClient;

/**
 * The embedded Tor client, and the HTTP clients that go through it.
 *
 * <p>Requests to different sites use different circuits, as Tor Browser
 * keeps them apart by the site in the URL bar: the isolation key of a
 * request is a key of this process and the site of the URL
 * ({@link #siteOf(HttpUrl)}).  An exit relay then sees the requests to one
 * site only, and cannot link an agent's visit to one site with its visit to
 * another by the circuit they share.  {@link #newIdentity()} replaces the
 * process key, so that later requests to any site cannot be linked to
 * earlier ones by their circuits.
 */
public class TorService {

    /** Where Tor is in starting up. */
    /**
     * Where Tor is in starting up.  {@code clockSkewSeconds}: how far the
     * local clock seems to be from the relays' (positive if ahead), or null
     * until Orchid knows (three relays reached directly).
     */
    public record Status(boolean started, boolean ready, int percent, String message, Long clockSkewSeconds) {}

    /** Thrown by {@link #start()} once the service has been stopped. */
    public static final class StoppedException extends IllegalStateException {
        StoppedException() {
            super("Orchid-MCP is shutting down");
        }
    }

    /*
     * HTTP clients kept, one per site (each with its own connection pool,
     * so that no connection is ever shared between sites).  Orchid closes
     * the circuits of isolation keys that are no longer used on its own.
     */
    static final int MAX_SITES = 64;

    private final Config config;
    private final SecureRandom random = new SecureRandom();
    private TorClient client;           // guarded by this
    private String processKey;          // guarded by this
    private boolean stopped;            // guarded by this
    /* site -> client, least recently used first; guarded by this */
    private final LinkedHashMap<String, OkHttpClient> clients = new LinkedHashMap<>(16, 0.75f, true);

    public TorService(Config config) {
        this.config = config;
        this.processKey = newKey();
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
            // Checked when the server started (Config.parse)
            config.torrc().applyTo(tc);
            // Defaults that matter here, set explicitly so that a change of
            // Orchid's defaults cannot loosen them (and after --config, which
            // cannot set them either):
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
            return new Status(false, false, 0, "Not started (Tor starts at the first request)", null);
        }
        final int percent = client.getBootstrapPercent();
        final java.util.OptionalLong skew = client.getClockSkew();
        return new Status(true, percent >= 100, percent, client.getBootstrapMessage(),
                skew.isPresent() ? skew.getAsLong() : null);
    }

    /**
     * Starts Tor if needed and waits until it can open streams, for at most
     * {@code millis}.
     */
    public void awaitReady(long millis) throws InterruptedException, TimeoutException {
        final TorClient c = start();
        c.waitUntilReady(Math.max(1, millis));
    }

    /** The HTTP client for requests to the site of {@code url}. */
    public OkHttpClient http(HttpUrl url) {
        final List<OkHttpClient> evicted = new ArrayList<>();
        final OkHttpClient h;
        synchronized (this) {
            final TorClient c = start();
            final String site = siteOf(url);
            OkHttpClient found = clients.get(site);
            if (found == null) {
                found = buildHttpClient(c, processKey + "|" + site);
                clients.put(site, found);
                final Iterator<Map.Entry<String, OkHttpClient>> it = clients.entrySet().iterator();
                while (clients.size() > MAX_SITES && it.hasNext()) {
                    evicted.add(it.next().getValue());
                    it.remove();
                }
            }
            h = found;
        }
        for (OkHttpClient e : evicted) {
            e.connectionPool().evictAll();
        }
        return h;
    }

    /**
     * Has an exit relay look up {@code host} (RELAY_RESOLVE), on a circuit
     * of the name's site, so that the lookup and a later fetch of the site
     * can share an exit and the lookup is not tied to other sites.  The
     * caller checks the name first ({@link TargetPolicy#checkHost(String)})
     * and the answer after (see {@link TargetPolicy#isPublic}).
     */
    public ResolveResult resolve(String host, long timeoutMillis)
            throws InterruptedException, TimeoutException, OpenFailedException {
        final TorClient c;
        final String key;
        synchronized (this) {
            c = start();
            key = processKey + "|" + siteOf(new HttpUrl.Builder().scheme("http").host(host).build());
        }
        return c.resolve(host, key, Math.max(1, timeoutMillis));
    }

    /**
     * What an onion service's descriptor says (Orchid 3.5.0 and later),
     * read anew from the directories that hold it (3.6.0); nothing is sent
     * to the service.  The caller checks the address first.
     */
    public com.subgraph.orchid.OnionServiceInfo onionServiceInfo(String onion, long timeoutMillis)
            throws InterruptedException, TimeoutException, OpenFailedException {
        final TorClient c;
        synchronized (this) {
            c = start();
        }
        // Fetched anew (Orchid 3.6.0): the question is whether the service is there now
        return c.getOnionServiceInfo(onion, true, Math.max(1, timeoutMillis));
    }

    /** Orchid's circuits now, or null if Tor has not started (this does not start it). */
    public List<CircuitInfo> circuits() {
        final TorClient c;
        synchronized (this) {
            c = client;
        }
        return c == null ? null : c.getCircuits();
    }

    /** How many sites have their own circuits now. */
    public synchronized int siteCount() {
        return clients.size();
    }

    /**
     * The site a URL belongs to, for its circuits: the registrable domain
     * ("eTLD+1", from the public suffix list: www.example.co.uk and
     * example.co.uk are one site), an onion service's address without
     * subdomains, or an address literal as it is.  A name that is itself a
     * public suffix, or that the list does not know, is its own site.
     */
    static String siteOf(HttpUrl url) {
        final String host = url.host().toLowerCase(Locale.ROOT);
        if (host.endsWith(".onion")) {
            final String[] labels = host.split("\\.");
            return labels.length >= 2 ? labels[labels.length - 2] + ".onion" : host;
        }
        if (host.indexOf(':') >= 0 || host.chars().allMatch(ch -> ch == '.' || (ch >= '0' && ch <= '9'))) {
            return host;
        }
        final String top = url.topPrivateDomain();
        return top != null ? top : host;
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
                .connectionPool(new ConnectionPool(4, 2, TimeUnit.MINUTES))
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
     * A new process key (new circuits for later requests to every site)
     * and Orchid's NEWNYM.  Returns the milliseconds until Orchid's new
     * identity takes effect (Orchid allows one every 10 seconds), 0 if at
     * once.
     */
    public long newIdentity() {
        final TorClient c;
        final List<OkHttpClient> old;
        synchronized (this) {
            processKey = newKey();
            old = new ArrayList<>(clients.values());
            clients.clear();
            c = client;
        }
        for (OkHttpClient h : old) {
            h.connectionPool().evictAll();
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
        final List<OkHttpClient> old;
        final TorClient c;
        synchronized (this) {
            stopped = true;
            old = new ArrayList<>(clients.values());
            clients.clear();
            c = client;
            client = null;
        }
        for (OkHttpClient h : old) {
            h.connectionPool().evictAll();
        }
        if (c != null) {
            // Not under the lock: status() answers while this waits
            c.close();
        }
    }

    public synchronized boolean isStopped() {
        return stopped;
    }

    /**
     * The name of the solver of the proof of work that onion services
     * under attack ask for (orchid-pow, found by Orchid on the class
     * path), or null if there is none.
     */
    public static String powSolverName() {
        try {
            return java.util.ServiceLoader.load(com.subgraph.orchid.pow.PowSolver.class,
                    TorService.class.getClassLoader()).findFirst().map(s -> s.getName()).orElse(null);
        } catch (java.util.ServiceConfigurationError e) {
            return null;
        }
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
