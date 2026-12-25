package org.mhatta.orchid.mcp;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;

import com.subgraph.orchid.logging.Logger;
import com.subgraph.orchid.logging.SysLog;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.StdioServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema.ServerCapabilities;

/**
 * Orchid-MCP: an MCP server over stdio.
 *
 * <p>Standard output carries the JSON-RPC messages and nothing else.  Before
 * any other code runs, System.out is pointed at standard error, so that no
 * library (Orchid's default log handler writes to System.out) can corrupt
 * the protocol; the transport writes to the real standard output directly.
 */
public final class Main {

    public static final String NAME = "orchid-mcp";
    public static final String VERSION = "0.3.0";

    private Main() {}

    public static void main(String[] args) {
        final OutputStream protocolOut = new FileOutputStream(FileDescriptor.out);
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.err), true));
        // slf4j-simple (used by the MCP SDK) writes to System.err; warnings only
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");
        System.setProperty("org.slf4j.simpleLogger.logFile", "System.err");

        final String jvm = Config.checkJvm(System.getProperties());
        if (jvm != null) {
            System.err.println(jvm);
            System.exit(2);
            return;
        }

        final Config config;
        final DataDirectoryLock lock;
        try {
            final Config parsed = Config.parse(args, System.getenv());
            // Held until the process ends (C14)
            lock = DataDirectoryLock.acquire(parsed.dataDirectory());
            config = parsed.withDataDirectory(lock.directory());
        } catch (Config.ConfigException e) {
            System.err.println(e.getMessage());
            System.exit(e.getMessage().startsWith("Usage:") ? 0 : 2);
            return;
        }
        if (lock.instance() > 1) {
            System.err.println(NAME + ": another Orchid-MCP server uses the data directory; this one uses "
                    + lock.directory() + ", with entry guards of its own");
        }

        installOrchidLogging(config.logInfo());
        serve(config, new TorService(config), null, protocolOut);
    }

    /**
     * Serves MCP on standard input and {@code protocolOut} until the client
     * closes standard input, then exits the JVM (the shutdown hook stops
     * Tor).  {@code urlCheck}: null for {@link TargetPolicy}; the test
     * network's server passes its own.
     */
    static void serve(Config config, TorService tor, Fetcher.UrlCheck urlCheck, OutputStream protocolOut) {
        final ExecutorService pool = Executors.newFixedThreadPool(config.maxConcurrent(), daemonThreads());
        final Tools tools = new Tools(config, tor, pool, urlCheck);

        final CountDownLatch stdinClosed = new CountDownLatch(1);
        final InputStream protocolIn = new FilterInputStream(new FileInputStream(FileDescriptor.in)) {
            @Override
            public int read() throws IOException {
                final int b = super.read();
                if (b < 0) {
                    stdinClosed.countDown();
                }
                return b;
            }

            @Override
            public int read(byte[] buf, int off, int len) throws IOException {
                final int n = super.read(buf, off, len);
                if (n < 0) {
                    stdinClosed.countDown();
                }
                return n;
            }
        };

        final McpSyncServer server = startServer(tools, protocolIn, protocolOut);

        if (config.startMode() == Config.StartMode.EAGER) {
            tor.start();
        }
        System.err.println(NAME + " " + VERSION + " (Orchid " + TorService.orchidVersion()
                + ") ready on stdio; data directory " + config.dataDirectory() + "; Tor settings: "
                + config.torrc().summary());

        Runtime.getRuntime().addShutdownHook(new Thread(() -> shutdown(server, tor, pool), "orchid-mcp shutdown"));
        try {
            stdinClosed.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        // The client closed stdin: it is done with this server
        System.exit(0);
    }

    /** The MCP server on the given streams, with the tools of {@link Tools}. */
    static McpSyncServer startServer(Tools tools, InputStream in, OutputStream out) {
        final StdioServerTransportProvider transport =
                new StdioServerTransportProvider(McpJsonDefaults.getMapper(), in, out);
        return McpServer.sync(transport)
                .serverInfo(NAME, VERSION)
                .instructions("Fetches web pages and onion services through the Tor network (Orchid, an "
                        + "embedded Tor client). Pages come back as text marked as untrusted content. Tor "
                        + "is slow, and the first request waits for Tor to connect.")
                .capabilities(ServerCapabilities.builder().tools(false).build())
                .tools(tools.specifications())
                .build();
    }

    private static final AtomicInteger shutdowns = new AtomicInteger();

    static void shutdown(McpSyncServer server, TorService tor, ExecutorService pool) {
        if (shutdowns.getAndIncrement() > 0) {
            return;
        }
        try {
            server.closeGracefully();
        } catch (RuntimeException e) {
            // closing anyway
        }
        // Interrupt the requests first; a request that goes on regardless
        // cannot start Tor again (TorService.StoppedException)
        pool.shutdownNow();
        tor.stop();
    }

    /*
     * Orchid's messages go to standard error, never standard output: warnings
     * and errors only unless --verbose.  SafeLogging (on, see TorService)
     * keeps destinations and relay addresses out of them.  MCP clients often
     * store a server's standard error in a log file.
     */
    static void installOrchidLogging(boolean verbose) {
        final int threshold = (verbose ? SysLog.INFORMATIONAL : SysLog.WARNING).getValue();
        final PrintStream err = System.err;
        Logger.setHandler((level, name, message, t) -> {
            if (level.getValue() > threshold) {
                return;
            }
            final String shortName = name.substring(name.lastIndexOf('.') + 1);
            err.println("[orchid " + level.getSeverity() + "] " + shortName + ": " + Text.sanitize(message)
                    + (t == null ? "" : " (" + t.getClass().getSimpleName() + ")"));
        });
    }

    private static ThreadFactory daemonThreads() {
        final AtomicInteger n = new AtomicInteger();
        return r -> {
            final Thread t = new Thread(r, "orchid-mcp-request-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }
}
