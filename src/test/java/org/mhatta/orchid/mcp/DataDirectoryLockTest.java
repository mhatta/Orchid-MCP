package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

/** One server to one data directory; the others take instances/N (C14). */
public class DataDirectoryLockTest {

    @Rule
    public TemporaryFolder tmp = new TemporaryFolder();

    @Test
    public void theFirstTakesTheDirectoryAndTheOthersAnInstance() throws Exception {
        final File base = new File(tmp.getRoot(), "data");
        final List<DataDirectoryLock> held = new ArrayList<>();
        try {
            held.add(DataDirectoryLock.acquire(base));
            assertEquals(base, held.get(0).directory());
            assertEquals(1, held.get(0).instance());
            held.add(DataDirectoryLock.acquire(base));
            assertEquals(new File(base, "instances/2"), held.get(1).directory());
            assertTrue(held.get(1).directory().isDirectory());
            for (int n = 3; n <= DataDirectoryLock.MAX_INSTANCES; n++) {
                held.add(DataDirectoryLock.acquire(base));
            }
            try {
                DataDirectoryLock.acquire(base);
                fail("a ninth server");
            } catch (Config.ConfigException e) {
                assertTrue(e.getMessage(), e.getMessage().contains("already use it"));
            }
            // A server that ends frees its directory for the next one
            held.remove(1).close();
            final DataDirectoryLock again = DataDirectoryLock.acquire(base);
            held.add(again);
            assertEquals(2, again.instance());
        } finally {
            held.forEach(DataDirectoryLock::close);
        }
        final DataDirectoryLock first = DataDirectoryLock.acquire(base);
        assertEquals(1, first.instance());
        first.close();
    }

    @Test
    public void theDirectoryIsTheOwnersOnly() throws Exception {
        final File base = new File(tmp.getRoot(), "fresh");
        try (DataDirectoryLock l = DataDirectoryLock.acquire(base)) {
            assertEquals(base, l.directory());
            try {
                assertEquals("rwx------", java.nio.file.attribute.PosixFilePermissions.toString(
                        java.nio.file.Files.getPosixFilePermissions(base.toPath())));
            } catch (UnsupportedOperationException e) {
                // not a POSIX file system
            }
        }
    }

    /* Held even when nothing refers to it any more, as in Main after start-up */
    @Test
    public void theLockOutlivesItsLastReference() throws Exception {
        final File base = new File(tmp.getRoot(), "gc");
        DataDirectoryLock.acquire(base);    // dropped at once
        for (int i = 0; i < 5; i++) {
            System.gc();
            Thread.sleep(100);
        }
        try (DataDirectoryLock next = DataDirectoryLock.acquire(base)) {
            assertEquals(2, next.instance());
        }
    }
}
