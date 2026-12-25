package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.net.InetAddress;
import java.net.Proxy;
import java.util.List;

import org.junit.Test;

import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.sockets.OrchidSocketFactory;

import okhttp3.HttpUrl;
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

    /* orchid-pow is a runtime dependency: onion services that ask for proof of work can be reached */
    @Test
    public void aProofOfWorkSolverIsOnTheClassPath() {
        assertTrue(TorService.powSolverName() != null);
    }

    /* A Tor client that is never started: socket factories, no network */
    private static TorService unstarted() {
        final TorClient tor = new TorClient();
        return new TorService(Config.defaults()) {
            @Override
            public synchronized TorClient start() {
                return tor;
            }
        };
    }

    @Test
    public void sitesAreRegistrableDomains() {
        assertEquals("example.co.uk", TorService.siteOf(HttpUrl.get("https://www.example.co.uk/a")));
        assertEquals("example.co.uk", TorService.siteOf(HttpUrl.get("http://example.co.uk/")));
        assertEquals("example.com", TorService.siteOf(HttpUrl.get("https://a.b.example.com/")));
        // Distinct registrants under a public suffix are distinct sites
        assertEquals("alice.github.io", TorService.siteOf(HttpUrl.get("https://alice.github.io/")));
        assertEquals("bob.github.io", TorService.siteOf(HttpUrl.get("https://bob.github.io/")));
        assertEquals("93.184.215.14", TorService.siteOf(HttpUrl.get("https://93.184.215.14/")));
        assertEquals("2606:4700:4700::1111", TorService.siteOf(HttpUrl.get("https://[2606:4700:4700::1111]/")));
        final String onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
        assertEquals(onion + ".onion", TorService.siteOf(HttpUrl.get("http://www." + onion + ".onion/")));
    }

    @Test
    public void eachSiteHasCircuitsOfItsOwn() {
        final TorService s = unstarted();
        final OkHttpClient a1 = s.http(HttpUrl.get("https://www.example.com/1"));
        final OkHttpClient a2 = s.http(HttpUrl.get("https://example.com/2"));
        final OkHttpClient b = s.http(HttpUrl.get("https://example.org/"));
        assertSame(a1, a2);
        assertNotSame(a1, b);
        // Different isolation keys: different socket factories and connection pools
        assertNotSame(a1.socketFactory(), b.socketFactory());
        assertNotSame(a1.connectionPool(), b.connectionPool());
        assertEquals(2, s.siteCount());

        s.newIdentity();
        assertEquals(0, s.siteCount());
        assertNotSame(a1, s.http(HttpUrl.get("https://example.com/")));
    }

    @Test
    public void theSitesKeptAreBounded() {
        final TorService s = unstarted();
        for (int i = 0; i < TorService.MAX_SITES + 10; i++) {
            s.http(HttpUrl.get("https://site" + i + ".example/"));
        }
        assertEquals(TorService.MAX_SITES, s.siteCount());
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
            s.http(HttpUrl.get("https://example.com/"));
            fail("started Tor after stop()");
        } catch (TorService.StoppedException e) {
            assertFalse(s.isStarted());
        }
        assertFalse(s.status().started());
    }
}
