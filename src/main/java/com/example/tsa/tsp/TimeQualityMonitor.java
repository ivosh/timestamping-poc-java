package com.example.tsa.tsp;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

/**
 * Simulates an NTP synchronisation check and exposes the result atomically.
 * Port of tsp/timequality.go.
 *
 * <p>Status is readable without any locking (AtomicInteger.get() → plain load).
 * Background check runs every 30 seconds via a daemon ScheduledExecutorService.
 */
public final class TimeQualityMonitor {

    private static final Logger LOG = Logger.getLogger(TimeQualityMonitor.class.getName());

    public enum Status { OK, DEGRADED, FAILED }

    // Mirrors Go's atomic.Int32: 0=OK, 1=DEGRADED, 2=FAILED
    final AtomicInteger status = new AtomicInteger(0);

    private final ScheduledExecutorService scheduler;

    public TimeQualityMonitor() {
        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "tq-monitor");
            t.setDaemon(true);
            return t;
        });
        scheduler.scheduleAtFixedRate(this::check, 30, 30, TimeUnit.SECONDS);
    }

    /** Returns the current time-quality status without blocking. */
    public Status status() {
        return Status.values()[status.get()];
    }

    /** Simulates an NTP check – extracted so tests can call it directly. */
    void check() {
        double r = ThreadLocalRandom.current().nextDouble();
        Status next;
        if (r < 0.01)       next = Status.FAILED;
        else if (r < 0.05)  next = Status.DEGRADED;
        else                next = Status.OK;

        int prev = status.getAndSet(next.ordinal());
        if (prev != next.ordinal()) {
            LOG.info("[TimeQuality] status changed: " + Status.values()[prev] + " → " + next);
        }
    }

    public void stop() {
        scheduler.shutdownNow();
    }
}
