package org.mhatta.orchid.mcp;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.util.concurrent.TimeUnit;

import org.junit.Test;

public class RateLimiterTest {

    private long now;

    @Test
    public void burstThenSteadyRate() {
        final RateLimiter r = new RateLimiter(30, 3, () -> now);
        assertEquals(0, r.tryAcquire());
        assertEquals(0, r.tryAcquire());
        assertEquals(0, r.tryAcquire());
        final long wait = r.tryAcquire();
        assertTrue("wait " + wait, wait >= 1 && wait <= 2);       // 30 a minute: one every 2 s
        now += TimeUnit.SECONDS.toNanos(2);
        assertEquals(0, r.tryAcquire());
        assertTrue(r.tryAcquire() > 0);
    }

    @Test
    public void tokensDoNotPileUpBeyondTheBurst() {
        final RateLimiter r = new RateLimiter(60, 2, () -> now);
        now += TimeUnit.HOURS.toNanos(1);
        assertEquals(0, r.tryAcquire());
        assertEquals(0, r.tryAcquire());
        assertTrue(r.tryAcquire() > 0);
    }
}
