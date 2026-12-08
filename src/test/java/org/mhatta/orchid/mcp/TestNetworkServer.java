package org.mhatta.orchid.mcp;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.subgraph.orchid.ApplicationProperties;
import com.subgraph.orchid.TorClient;

/**
 * Orchid-MCP on a private Tor network (chutney), for the integration check
 * (ChutneyCheck, in src/chutney) and for tests by hand: the same server,
 * tools and checks as {@link Main}, except that Orchid uses the test
 * network's authorities and time periods (TestingTorNetwork), and a web
 * server on 127.0.0.1 may be fetched through the test network's exits.
 *
 * <p>With -Dorchid.mcp.controlLookup=NAME it looks NAME up with the JVM's
 * resolver once at start-up: the control of ChutneyCheck's count of local
 * name lookups.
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

        final String control = System.getProperty("orchid.mcp.controlLookup");
        if (control != null) {
            try {
                java.net.InetAddress.getByName(control);
            } catch (java.net.UnknownHostException e) {
                // expected
            }
        }

        final String[] rest = java.util.Arrays.copyOfRange(args, 1, args.length);
        final Config config = Config.parse(rest, Map.of());
        Main.installOrchidLogging(config.logInfo());
        final TorService tor = new TorService(config) {
            @Override
            protected void configure(TorClient client) {
                // Every relay of the test network is on 127.0.0.1
                client.getConfig().setEnforceDistinctSubnets(false);
                client.getConfig().setClientRejectInternalAddress(false);
                // The test network's time periods, for its onion services
                client.getConfig().setTestingTorNetwork(true);
            }
        };
        final TargetPolicy real = new TargetPolicy(config.allowedPorts());
        // Ends, as Main does, when the client closes standard input
        Main.serve(config, tor, url -> {
            // A web server on 127.0.0.1 (ports still checked); everything else under the real rules
            if (!url.host().equals("127.0.0.1")) {
                real.check(url);
            } else if (!config.allowedPorts().contains(url.port())) {
                throw new TargetPolicy.RejectedException("Port " + url.port() + " is not allowed");
            }
        }, protocolOut);
    }
}
