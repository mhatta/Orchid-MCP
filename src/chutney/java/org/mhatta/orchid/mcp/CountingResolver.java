package org.mhatta.orchid.mcp;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.net.spi.InetAddressResolver;
import java.net.spi.InetAddressResolverProvider;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/**
 * The JVM's name resolver, counting the names it is asked for (tests only;
 * installed through META-INF/services in the test resources).  It answers
 * as the built-in resolver does.  With -Dorchid.mcp.logLookups=true it
 * also writes "[dns-lookup] name" to standard error, for the checks that
 * run the server as a separate process.
 */
public final class CountingResolver extends InetAddressResolverProvider {

    /** Every name looked up in this JVM, in lower case. */
    public static final Set<String> NAMES = ConcurrentHashMap.newKeySet();

    @Override
    public InetAddressResolver get(Configuration configuration) {
        final InetAddressResolver builtin = configuration.builtinResolver();
        final boolean log = Boolean.getBoolean("orchid.mcp.logLookups");
        return new InetAddressResolver() {
            @Override
            public Stream<InetAddress> lookupByName(String host, LookupPolicy policy) throws UnknownHostException {
                NAMES.add(host.toLowerCase(Locale.ROOT));
                if (log) {
                    System.err.println("[dns-lookup] " + host);
                }
                return builtin.lookupByName(host, policy);
            }

            @Override
            public String lookupByAddress(byte[] addr) throws UnknownHostException {
                return builtin.lookupByAddress(addr);
            }
        };
    }

    @Override
    public String name() {
        return "orchid-mcp counting resolver (tests)";
    }
}
