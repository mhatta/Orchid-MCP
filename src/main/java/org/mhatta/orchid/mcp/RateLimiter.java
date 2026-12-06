package org.mhatta.orchid.mcp;

/**
 * A token bucket: at most {@code perMinute} requests a minute, in bursts of
 * at most {@code burst}.  An agent in a loop should not be able to send
 * hundreds of requests a minute through the Tor network, which volunteers
 * run, nor make one exit relay look like a crawler.
 */
public final class RateLimiter {

    /** Clock in nanoseconds, replaceable for tests. */
    interface Clock {
        long nanoTime();
    }

    private final double perNano;
    private final double burst;
    private final Clock clock;
    private double tokens;
    private long last;

    public RateLimiter(int perMinute, int burst) {
        this(perMinute, burst, System::nanoTime);
    }

    RateLimiter(int perMinute, int burst, Clock clock) {
        this.perNano = perMinute / 60e9;
        this.burst = burst;
        this.clock = clock;
        this.tokens = burst;
        this.last = clock.nanoTime();
    }

    /** Takes a token if there is one; otherwise returns the seconds until there will be. */
    public synchronized long tryAcquire() {
        final long now = clock.nanoTime();
        tokens = Math.min(burst, tokens + (now - last) * perNano);
        last = now;
        if (tokens >= 1) {
            tokens -= 1;
            return 0;
        }
        return (long) Math.ceil((1 - tokens) / perNano / 1e9);
    }
}
