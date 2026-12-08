package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.nio.file.Files;
import java.util.Map;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.subgraph.orchid.TorClient;
import com.subgraph.orchid.TorConfig;

public class TorrcFileTest {

    @Rule
    public final TemporaryFolder tmp = new TemporaryFolder();

    private static final String ONION = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
    /* 32 bytes, base32 without padding */
    private static final String KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private File file(String text) throws Exception {
        final File f = tmp.newFile();
        Files.writeString(f.toPath(), text);
        return f;
    }

    private static String error(File f) {
        try {
            TorrcFile.read(f);
            fail("accepted");
            return null;
        } catch (Config.ConfigException e) {
            return e.getMessage();
        }
    }

    @Test
    public void optionsAreApplied() throws Exception {
        final TorrcFile t = TorrcFile.read(file("# exits in two countries\n"
                + "ExitNodes {de},{nl}\nStrictNodes 1\n\nIPv6Traffic 0\n"));
        final TorConfig c = new TorClient().getConfig();
        assertTrue(t.applyTo(c).isEmpty());
        assertTrue(c.getStrictNodes());
        assertFalse(c.getIPv6Traffic());
        assertEquals("3 options, 0 onion service keys", t.summary());
    }

    @Test
    public void whatKeepsRequestsInsideTorCannotBeSet() throws Exception {
        for (String line : new String[] { "ClientRejectInternalAddresses 0", "EnforceDistinctSubnets 0",
                "SafeLogging 0", "DataDirectory /tmp/x", "TestingTorNetwork 1", "SocksListenAddress 9050" }) {
            final String e = error(file(line + "\n"));
            assertTrue(e, e.contains("cannot be set here"));
            assertTrue(e, e.contains("line 1"));
        }
    }

    @Test
    public void unknownOptionsAndBadValuesStopTheServer() throws Exception {
        assertTrue(error(file("NoSuchOption 1\n")).contains("line 1"));
        final String e = error(file("UseBridges 1\nBridge not a bridge line secret-value\n"));
        assertTrue(e, e.contains("line 2"));
        assertFalse("the value is not repeated", e.contains("secret-value"));
    }

    @Test
    public void clientAuthorizationKeysAreReadAsTorReadsThem() throws Exception {
        final File dir = tmp.newFolder("auth");
        Files.writeString(new File(dir, "ddg.auth_private").toPath(), ONION + ":descriptor:x25519:" + KEY + "\n");
        Files.writeString(new File(dir, "notes.txt").toPath(), "not read\n");
        final TorrcFile t = TorrcFile.read(file("ClientOnionAuthDir " + dir + "\n"));
        final TorConfig c = new TorClient().getConfig();
        assertTrue(t.applyTo(c).isEmpty());
        assertNotNull(c.getOnionClientAuthKey(ONION + ".onion"));

        Files.writeString(new File(dir, "typo.auth_private").toPath(),
                "a".repeat(56) + ":descriptor:x25519:" + KEY + "\n");
        assertTrue(error(file("ClientOnionAuthDir " + dir + "\n")).contains("is not valid"));
        Files.delete(new File(dir, "typo.auth_private").toPath());

        Files.writeString(new File(dir, "bad.auth_private").toPath(), "not a key\n");
        assertTrue(error(file("ClientOnionAuthDir " + dir + "\n")).contains("bad.auth_private"));
    }

    @Test
    public void theConfigOptionReadsTheFile() throws Exception {
        final File f = file("StrictNodes 1\n");
        assertEquals("1 option, 0 onion service keys",
                Config.parse(new String[] { "--config", f.getPath() }, Map.of()).torrc().summary());
        assertEquals("0 options, 0 onion service keys", Config.defaults().torrc().summary());
        try {
            Config.parse(new String[] { "--config", f.getPath() + ".missing" }, Map.of());
            fail("a missing file was accepted");
        } catch (Config.ConfigException e) {
            assertTrue(e.getMessage().contains("cannot read"));
        }
    }
}
