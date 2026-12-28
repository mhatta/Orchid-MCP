package org.mhatta.orchid.mcp;

import java.io.File;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;

/**
 * Keeps one Orchid-MCP process to one data directory (C14).
 *
 * <p>MCP clients start a server for each session or window, so several
 * Orchid-MCP processes with the same --data-dir are the ordinary case.
 * Orchid has no lock of its own: each process would rewrite the state
 * file with the entry guards it chose, the last one winning, so that the
 * set of guards keeps changing and grows, and the directory caches would
 * be replaced under each other.
 *
 * <p>The first process takes the data directory itself; the others take
 * the first free of {@code instances/2} to {@code instances/8} under it,
 * each a data directory of its own that keeps its guards from one run to
 * the next.  So as many sets of guards are used as servers run at the
 * same time, and no more.  The lock is a {@link FileLock} on
 * {@code orchid-mcp.lock}, which the operating system releases when the
 * process ends, however it ends, and it is held until then (or until
 * {@link #close()}), whether or not the caller keeps the object.
 */
public final class DataDirectoryLock implements AutoCloseable {

    /** The most servers that can share one --data-dir. */
    static final int MAX_INSTANCES = 8;
    static final String LOCK_FILE = "orchid-mcp.lock";

    /*
     * Every lock not yet closed.  The FileChannel would otherwise be closed
     * by its cleaner once the lock object is no longer reachable, which
     * releases the FileLock: Main keeps no use of it after start-up, so
     * the next garbage collection gave the directory to the next server.
     */
    private static final java.util.Set<DataDirectoryLock> HELD = java.util.concurrent.ConcurrentHashMap.newKeySet();

    private final File directory;
    private final int instance;
    private final FileChannel channel;
    private final FileLock lock;

    private DataDirectoryLock(File directory, int instance, FileChannel channel, FileLock lock) {
        this.directory = directory;
        this.instance = instance;
        this.channel = channel;
        this.lock = lock;
    }

    /** The data directory this process uses. */
    public File directory() {
        return directory;
    }

    /** 1 for the --data-dir itself, 2 to 8 for instances/N. */
    public int instance() {
        return instance;
    }

    /**
     * Takes {@code base}, or the first free instances/N under it.
     *
     * @throws Config.ConfigException if the directory cannot be made or
     *         locked, or all of them are in use
     */
    public static DataDirectoryLock acquire(File base) throws Config.ConfigException {
        for (int n = 1; n <= MAX_INSTANCES; n++) {
            final File dir = n == 1 ? base : new File(new File(base, "instances"), Integer.toString(n));
            final DataDirectoryLock l = tryLock(dir, n);
            if (l != null) {
                return l;
            }
        }
        throw new Config.ConfigException("--data-dir " + base + ": " + MAX_INSTANCES
                + " Orchid-MCP servers already use it; stop one, or give this one another --data-dir");
    }

    private static DataDirectoryLock tryLock(File dir, int instance) throws Config.ConfigException {
        final Path lockFile;
        try {
            makeOwnerOnly(dir.toPath());
            lockFile = dir.toPath().resolve(LOCK_FILE);
        } catch (IOException e) {
            throw new Config.ConfigException("--data-dir: cannot make " + dir + " (" + e.getClass().getSimpleName() + ")");
        }
        FileChannel channel = null;
        try {
            channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            final FileLock lock = channel.tryLock();
            if (lock != null) {
                final DataDirectoryLock held = new DataDirectoryLock(dir, instance, channel, lock);
                HELD.add(held);
                return held;
            }
        } catch (OverlappingFileLockException e) {
            // held by this process (tests): in use all the same
        } catch (IOException e) {
            closeQuietly(channel);
            throw new Config.ConfigException("--data-dir: cannot lock " + lockFile + " (" + e.getClass().getSimpleName() + ")");
        }
        closeQuietly(channel);
        return null;
    }

    /* Made readable by the owner only, as Orchid makes its data directory: it reveals the guards */
    private static void makeOwnerOnly(Path dir) throws IOException {
        if (Files.isDirectory(dir)) {
            return;
        }
        try {
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } catch (UnsupportedOperationException e) {
            Files.createDirectories(dir);
        }
    }

    private static void closeQuietly(FileChannel c) {
        if (c != null) {
            try {
                c.close();
            } catch (IOException e) {
                // nothing to do
            }
        }
    }

    @Override
    public void close() {
        HELD.remove(this);
        try {
            lock.release();
        } catch (IOException e) {
            // released when the channel closes anyway
        }
        closeQuietly(channel);
    }
}
