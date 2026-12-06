package org.mhatta.orchid.mcp;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.TorClient;

/**
 * Orchid-MCP on a private Tor network (chutney), for integration tests by
 * hand: the same server, tools and checks as {@link Main}, except that
 * Orchid uses the test network's authorities and the test network's own web
 * server on 127.0.0.1 may be fetched.
 *
 * <pre>
 *   java -cp ... org.mhatta.orchid.mcp.TestNetworkServer AUTHORITIES_FILE [options]
 * </pre>
 *
 * AUTHORITIES_FILE holds the DirAuthority lines of a chutney torrc.  Not
 * part of the distribution: it lives in the test sources.
 */
public final class TestNetworkServer {

    public static void main(String[] args) throws Exception {
        final OutputStream protocolOut = new FileOutputStream(FileDescriptor.out);
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.err), true));
        System.setProperty("org.slf4j.simpleLogger.defaultLogLevel", "warn");

        final List<String> authorities = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of(args[0]))) {
            line = line.trim();
            if (line.startsWith("DirAuthority ")) {
                authorities.add("authority " + line.substring("DirAuthority ".length()).replace(" no-v2", ""));
            }
        }
        ApplicationProperties.setTrustedDirectoryAuthorities(authorities.toArray(new String[0]));

        final String[] rest = java.util.Arrays.copyOfRange(args, 1, args.length);
        final Config config = Config.parse(rest, Map.of());
        Main.installOrchidLogging(config.logInfo());
        final TorService tor = new TorService(config) {
            @Override
            protected void configure(TorClient client) {
                // Every relay of the test network is on 127.0.0.1
                client.getConfig().setEnforceDistinctSubnets(false);
                client.getConfig().setClientRejectInternalAddress(false);
            }
        };
        final TargetPolicy real = new TargetPolicy(config.allowedPorts());
        final Tools tools = new Tools(config, tor, Executors.newFixedThreadPool(config.maxConcurrent()), url -> {
            // The test network's web server (ports still checked); everything else under the real rules
            if (!url.host().equals("127.0.0.1")) {
                real.check(url);
            } else if (!config.allowedPorts().contains(url.port())) {
                throw new TargetPolicy.RejectedException("Port " + url.port() + " is not allowed");
            }
        });
        Main.startServer(tools, new FileInputStream(FileDescriptor.in), protocolOut);
        System.err.println("test network server ready");
        Thread.currentThread().join();
    }
}
