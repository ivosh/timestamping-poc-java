package com.example.tsa.tsp;

import java.math.BigInteger;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Replay-detection cache for RFC 3161 nonces.
 * Port of tsp/nonce.go.
 *
 * <p>Uses ConcurrentHashMap with putIfAbsent for lock-free check-and-store on the
 * hot path. A background thread cleans up expired entries every ttl/2 ms.
 */
public final class NonceCache {

    private final ConcurrentHashMap<String, Long> entries = new ConcurrentHashMap<>();
    private final long ttlMs;
    private final ScheduledExecutorService scheduler;

    public NonceCache(long ttlMs) {
        this.ttlMs = ttlMs;

        scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "nonce-cleanup");
            t.setDaemon(true);
            return t;
        });
        long intervalMs = Math.max(ttlMs / 2, 1);
        scheduler.scheduleAtFixedRate(this::cleanup, intervalMs, intervalMs, TimeUnit.MILLISECONDS);
    }

    /**
     * Returns true if the nonce is acceptable (first occurrence or null).
     * Returns false if the nonce has been seen within the TTL window.
     * A null nonce is always accepted (client sent no nonce).
     */
    public boolean checkAndStore(BigInteger nonce) {
        if (nonce == null) {
            return true;
        }
        String key    = nonce.toString();
        long   expiry = System.currentTimeMillis() + ttlMs;

        // putIfAbsent returns null if the key was new → accepted
        Long existing = entries.putIfAbsent(key, expiry);
        if (existing == null) {
            return true; // first occurrence
        }
        // Key already present; check if it has actually expired
        if (System.currentTimeMillis() >= existing) {
            // Replace the expired entry and accept
            entries.put(key, expiry);
            return true;
        }
        return false; // duplicate within window
    }

    /** Removes expired entries. Runs as a background daemon task. */
    private void cleanup() {
        long now = System.currentTimeMillis();
        entries.entrySet().removeIf(e -> now >= e.getValue());
    }

    public void stop() {
        scheduler.shutdownNow();
    }
}
