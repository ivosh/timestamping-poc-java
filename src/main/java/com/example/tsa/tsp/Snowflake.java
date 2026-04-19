package com.example.tsa.tsp;

import java.math.BigInteger;
import java.time.Instant;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Lock-free, monotonically increasing serial number generator.
 * Direct port of tsp/snowflake.go.
 *
 * <p>Bit layout of the returned value:
 * <pre>
 *   bits 63..24  tick       (40 bits — ms since epoch / 10)
 *   bits 23.. 8  instanceID (16 bits)
 *   bits  7.. 0  sequence   (8 bits — up to 256/tick)
 * </pre>
 *
 * <p>Thread-safe via a single AtomicLong CAS loop.
 */
public final class Snowflake {

    // 2026-02-01T00:00:00Z in milliseconds – identical to Go's snowflakeEpochMs
    private static final long EPOCH_MS   = Instant.parse("2026-02-01T00:00:00Z").toEpochMilli();
    private static final long TICK_MS    = 10L;
    private static final long MAX_DRIFT  = 100L; // ms

    private final long instanceID;
    // Packed state: (tick << 8) | seq  — mirrors Go's atomic.Int64
    private final AtomicLong state = new AtomicLong(0L);

    public Snowflake() {
        this.instanceID = ThreadLocalRandom.current().nextLong(0xFFFFL + 1);
    }

    private long currentTick() {
        return (System.currentTimeMillis() - EPOCH_MS) / TICK_MS;
    }

    /**
     * Returns a new unique, monotonically increasing serial as a BigInteger.
     * Safe for unlimited concurrent callers (lock-free CAS loop).
     */
    public BigInteger generate() {
        while (true) {
            long snapshot    = state.get();
            long storedTick  = snapshot >> 8;
            long storedSeq   = snapshot & 0xFF;

            long tick = currentTick();

            if (tick < storedTick) {
                long driftMs = (storedTick - tick) * TICK_MS;
                if (driftMs > MAX_DRIFT) {
                    throw new IllegalStateException("snowflake: clock drift exceeds maximum allowed");
                }
                // Busy-wait until caught up – mirrors runtime.Gosched() loop
                while (currentTick() < storedTick) {
                    Thread.yield();
                }
                continue;
            }

            long newTick, newSeq;
            if (tick > storedTick) {
                newTick = tick;
                newSeq  = 0;
            } else {
                if (storedSeq >= 255) {
                    // Sequence exhausted for this tick – wait for next tick
                    while (currentTick() <= storedTick) {
                        Thread.yield();
                    }
                    continue;
                }
                newTick = storedTick;
                newSeq  = storedSeq + 1;
            }

            long newSnapshot = (newTick << 8) | newSeq;
            if (state.compareAndSet(snapshot, newSnapshot)) {
                long value = (newTick << 24) | (instanceID << 8) | newSeq;
                return BigInteger.valueOf(value);
            }
            // CAS failed – another thread won; retry
        }
    }
}
