package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

public class ConfigTest {

    private static Config parse(Map<String, String> env, String... args) throws Config.ConfigException {
        return Config.parse(args, env);
    }

    private static void bad(Map<String, String> env, String... args) {
        try {
            Config.parse(args, env);
            fail("accepted " + String.join(" ", args) + " " + env);
        } catch (Config.ConfigException e) {
            // expected
        }
    }

    @Test
    public void defaults() throws Exception {
        final Config c = parse(Map.of());
        assertEquals(Config.StartMode.LAZY, c.startMode());
        assertEquals(Set.of(80, 443), c.allowedPorts());
        assertEquals(Config.DEFAULT_TIMEOUT_SECONDS, c.timeoutSeconds());
        assertEquals(Config.DEFAULT_USER_AGENT, c.userAgent());
    }

    @Test
    public void commandLineOverridesEnvironment() throws Exception {
        final Config c = parse(Map.of("ORCHID_MCP_TIMEOUT", "30", "ORCHID_MCP_ALLOW_PORTS", "80"),
                "--timeout", "90", "--data-dir=/tmp/x");
        assertEquals(90, c.timeoutSeconds());
        assertEquals(Set.of(80), c.allowedPorts());
        assertEquals(new File("/tmp/x"), c.dataDirectory());
    }

    @Test
    public void limitsHaveCeilings() {
        bad(Map.of(), "--timeout", String.valueOf(Config.MAX_TIMEOUT_SECONDS + 1));
        bad(Map.of(), "--max-response-bytes", String.valueOf(Config.MAX_RESPONSE_BYTES_CEILING + 1));
        bad(Map.of(), "--max-concurrent", "100");
        bad(Map.of(), "--requests-per-minute", "100000");
        bad(Map.of("ORCHID_MCP_REQUESTS_PER_MINUTE", "0"));
        bad(Map.of(), "--timeout", "soon");
    }

    @Test
    public void badValuesAreRefused() {
        bad(Map.of(), "--allow-ports", "0");
        bad(Map.of(), "--allow-ports", "70000");
        bad(Map.of(), "--allow-ports", "http");
        bad(Map.of(), "--allow-ports", ",");
        bad(Map.of(), "--start", "now");
        bad(Map.of(), "--user-agent", "a\nX-Injected: 1");
        bad(Map.of(), "--no-such-option", "1");
        bad(Map.of("ORCHID_MCP_NO_SUCH", "1"));
        bad(Map.of(), "stray");
        bad(Map.of(), "--timeout");
    }

    @Test
    public void helpGivesTheUsage() {
        try {
            Config.parse(new String[] { "--help" }, Map.of());
            fail();
        } catch (Config.ConfigException e) {
            assertTrue(e.getMessage().startsWith("Usage:"));
        }
    }

    @Test
    public void dataDirectoryFollowsXdg() {
        if (System.getProperty("os.name", "").toLowerCase().startsWith("linux")) {
            assertEquals(new File("/data/orchid-mcp"), Config.defaultDataDirectory(Map.of("XDG_DATA_HOME", "/data")));
            // A relative XDG_DATA_HOME is ignored, as the specification says
            assertEquals(new File(System.getProperty("user.home"), ".local/share/orchid-mcp"),
                    Config.defaultDataDirectory(Map.of("XDG_DATA_HOME", "relative")));
        }
    }

    /* The JDK must not check certificates over the network itself, around Tor (C17) */
    @Test
    public void jvmSettingsThatGoAroundTorAreRefused() {
        assertNull(Config.checkJvm(new java.util.Properties()));
        for (String p : Config.DIRECT_FETCH_PROPERTIES) {
            final java.util.Properties props = new java.util.Properties();
            props.setProperty(p, "true");
            final String e = Config.checkJvm(props);
            assertTrue(p, e != null && e.contains(p));
        }
        final java.util.Properties off = new java.util.Properties();
        off.setProperty("ocsp.enable", "false");
        assertNull(Config.checkJvm(off));
    }

    @Test
    public void allowedHosts() throws Exception {
        assertTrue(Config.defaults().allowedHosts().isEmpty());
        final Config c = Config.parse(new String[] { "--allow-hosts", " Example.COM, .onion,例え.jp,2001:db8::1" }, Map.of());
        assertEquals(java.util.List.of("example.com", "onion", "xn--r8jz45g.jp", "2001:db8::1"), c.allowedHosts());
        for (String bad : new String[] { ",", "a b", "x/y", "u@h" }) {
            try {
                Config.parse(new String[] { "--allow-hosts", bad }, Map.of());
                fail(bad);
            } catch (Config.ConfigException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("--allow-hosts"));
            }
        }
    }
}
