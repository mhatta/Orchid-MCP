package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.util.Set;

import org.junit.Test;

import okhttp3.HttpUrl;

public class TargetPolicyTest {

    private final TargetPolicy policy = new TargetPolicy(Set.of(80, 443));
    private static final String ONION = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";

    private void allowed(String url) {
        try {
            policy.check(url);
        } catch (TargetPolicy.RejectedException e) {
            fail(url + " was rejected: " + e.getMessage());
        }
    }

    private void rejected(String url) {
        try {
            final HttpUrl u = policy.check(url);
            fail(url + " was allowed (" + u + ")");
        } catch (TargetPolicy.RejectedException e) {
            // expected
        }
    }

    @Test
    public void publicHttpAndHttpsAreAllowed() {
        allowed("https://www.torproject.org/");
        allowed("http://example.com/path?q=1");
        allowed("https://check.torproject.org/api/ip");
        allowed("https://93.184.215.14/");
        allowed("https://xn--n3h.example.org/".replace(".example.org", ".com"));
    }

    @Test
    public void otherSchemesAreRejected() {
        rejected("ftp://example.com/");
        rejected("file:///etc/passwd");
        rejected("gopher://example.com/");
        rejected("javascript:alert(1)");
        rejected("data:text/html,hi");
        rejected("example.com");
        rejected("");
    }

    @Test
    public void credentialsInTheUrlAreRejected() {
        rejected("https://user:pass@example.com/");
        rejected("https://user@example.com/");
    }

    @Test
    public void onlyTheAllowedPortsAreUsed() {
        rejected("https://example.com:8443/");
        rejected("http://example.com:22/");
        rejected("http://example.com:25/");
        allowed("http://example.com:443/");
        final TargetPolicy wider = new TargetPolicy(Set.of(80, 443, 8080));
        try {
            wider.check("http://example.com:8080/");
        } catch (TargetPolicy.RejectedException e) {
            fail(e.getMessage());
        }
    }

    @Test
    public void internalIPv4AddressesAreRejected() {
        for (String host : new String[] { "127.0.0.1", "127.255.255.254", "10.0.0.1", "172.16.0.1",
                "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
                "255.255.255.255", "192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1" }) {
            rejected("http://" + host + "/");
        }
    }

    @Test
    public void otherSpellingsOfNumbersAreRejected() {
        rejected("http://2130706433/");          // 127.0.0.1 as one number
        rejected("http://127.1/");
        rejected("http://0x7f.0.0.1/");
        rejected("http://0x7f000001/");
        rejected("http://017700000001/");
        rejected("http://010.0.0.1/");           // octal 8.0.0.1, or 10.0.0.1
        rejected("http://1.2.3.4.5/");
        rejected("http://%31%32%37.0.0.1/");     // percent-encoded
        rejected("http://127\u30020\u30020\u30021/"); // ideographic full stops
        rejected("http://127.0.0.1./");
    }

    @Test
    public void onlyPublicIpv6LiteralsAreAllowed() {
        allowed("https://[2606:4700:4700::1111]/");
        allowed("http://[2a00:1450:4001:80b::200e]/");
        allowed("https://[2001:4860:4860::8888]/");       // 2001:4800::/23 is not 2001::/23
        rejected("http://[::1]/");
        rejected("http://[::]/");
        rejected("http://[::ffff:127.0.0.1]/");
        // OkHttp reads a mapped address as the IPv4 address, checked as such
        allowed("http://[::ffff:8.8.8.8]/");
        assertEquals("8.8.8.8", HttpUrl.get("http://[::ffff:8.8.8.8]/").host());
        rejected("http://[::127.0.0.1]/");                 // IPv4-compatible
        rejected("http://[fe80::1]/");
        rejected("http://[fc00::1]/");
        rejected("http://[fd12:3456::1]/");
        rejected("http://[ff02::1]/");
        rejected("http://[64:ff9b::a00:1]/");              // NAT64 of 10.0.0.1
        rejected("http://[2001:db8::1]/");
        rejected("http://[2001::1]/");                     // Teredo
        rejected("http://[2002:a00:1::1]/");               // 6to4 of 10.0.0.1
        rejected("http://[3fff::1]/");
        rejected("http://[2606:4700:4700::1111]:8080/");   // port still checked
    }

    @Test
    public void localAndSpecialNamesAreRejected() {
        rejected("http://localhost/");
        rejected("http://LOCALHOST./");
        rejected("http://foo.localhost/");
        rejected("http://printer.local/");
        rejected("http://db.internal/");
        rejected("http://router.lan/");
        rejected("http://nas.home.arpa/");
        rejected("http://intranet/");
        rejected("http://metadata/");
        rejected("http://site.test/");
        rejected("http://site.invalid/");
        rejected("http://example/");
        rejected("http://1.0.0.127.in-addr.arpa/");
        rejected("http://www.torproject.org.exit/");
        rejected("http://stats.i2p/");
    }

    @Test
    public void onionAddressesOfVersion3AreAllowed() {
        allowed("http://" + ONION + "/");
        allowed("https://" + ONION + "/");
        allowed("http://www." + ONION + "/");
        allowed("http://" + ONION.toUpperCase(java.util.Locale.ROOT) + "/");
    }

    @Test
    public void otherOnionAddressesAreRejected() {
        rejected("http://3g2upl4pq6kufc4m.onion/");                 // version 2
        rejected("http://onion/");
        rejected("http://notanonionaddress.onion/");
        rejected("http://" + ONION.replace('d', '1') + "/");      // 1 is not base32
    }

    @Test
    public void publicAddressRanges() {
        assertTrue(TargetPolicy.isPublicIPv4("8.8.8.8"));
        assertTrue(TargetPolicy.isPublicIPv4("172.15.255.255"));
        assertTrue(TargetPolicy.isPublicIPv4("172.32.0.0"));
        assertTrue(TargetPolicy.isPublicIPv4("100.63.255.255"));
        assertTrue(TargetPolicy.isPublicIPv4("100.128.0.0"));
        assertTrue(TargetPolicy.isPublicIPv4("223.255.255.255"));
        assertFalse(TargetPolicy.isPublicIPv4("100.127.0.1"));
        assertFalse(TargetPolicy.isPublicIPv4("192.0.0.8"));
    }

    @Test
    public void redirectTargetsAreCheckedTheSameWay() {
        try {
            policy.check(HttpUrl.parse("http://169.254.169.254/latest/meta-data/"));
            fail("allowed");
        } catch (TargetPolicy.RejectedException e) {
            assertTrue(e.getMessage().contains("public"));
        }
    }

    @Test
    public void onionUrlsAreRecognized() {
        assertTrue(TargetPolicy.isOnion(HttpUrl.parse("http://" + ONION + "/")));
        assertFalse(TargetPolicy.isOnion(HttpUrl.parse("http://example.com/")));
        assertEquals(ONION, HttpUrl.parse("http://" + ONION + "/").host());
    }

    /* --allow-hosts: the host or a subdomain of it, for every URL and every redirect */
    @Test
    public void onlyTheAllowedHosts() throws Exception {
        final TargetPolicy only = new TargetPolicy(Set.of(80, 443), java.util.List.of("example.com", "onion"));
        only.check("https://example.com/");
        only.check("https://www.example.com/x");
        only.check("http://" + ONION + "/");
        final TargetPolicy byAddress = new TargetPolicy(Set.of(80, 443), java.util.List.of("215.10"));
        try {
            byAddress.check("http://93.184.215.10/");
            fail("an address is no subdomain");
        } catch (TargetPolicy.RejectedException e) {
            // as it should
        }
        for (String url : new String[] { "https://example.org/", "https://notexample.com/",
                "https://example.com.evil.net/" }) {
            try {
                only.check(url);
                fail(url);
            } catch (TargetPolicy.RejectedException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("--allow-hosts"));
            }
        }
    }
}
