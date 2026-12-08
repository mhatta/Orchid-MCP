package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.net.InetAddress;
import java.net.Proxy;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.sockets.OrchidSocketFactory;

import okhttp3.OkHttpClient;

/**
 * The HTTP client cannot go around Tor: no proxy of the JVM's, no local name
 * lookups, Orchid's sockets.  No network is used: the Tor client is not
 * started.
 */
public class TorServiceTest {

    @Test
    public void theHttpClientGoesThroughTorOnly() throws Exception {
        final TorClient tor = new TorClient();
        final OkHttpClient http = TorService.buildHttpClient(tor, "test-key");
        assertEquals(Proxy.NO_PROXY, http.proxy());
        assertEquals(OrchidSocketFactory.class, http.socketFactory().getClass());
        assertFalse(http.followRedirects());
        assertFalse(http.followSslRedirects());
        assertNull(http.cache());

        // A name passes through unresolved, to be resolved by the exit relay
        final List<InetAddress> a = http.dns().lookup("this-name-does-not-exist.invalid");
        assertEquals(1, a.size());
        assertEquals("this-name-does-not-exist.invalid", a.get(0).getHostName());
    }

    @Test
    public void statusBeforeStartDoesNotStartTor() {
        final TorService s = new TorService(Config.defaults());
        assertFalse(s.status().started());
        assertFalse(s.isStarted());
        assertEquals(0, s.newIdentity());
        assertFalse(s.isStarted());
    }

    @Test
    public void aStoppedServiceDoesNotStartTorAgain() {
        final TorService s = new TorService(Config.defaults());
        s.stop();
        assertTrue(s.isStopped());
        try {
            s.http();
            fail("started Tor after stop()");
        } catch (TorService.StoppedException e) {
            assertFalse(s.isStarted());
        }
        assertFalse(s.status().started());
    }
}
