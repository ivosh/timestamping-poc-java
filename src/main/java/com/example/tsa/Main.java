package com.example.tsa;

import com.example.tsa.tsacrypto.TsaChain;
import com.example.tsa.tsp.TsaApp;
import com.example.tsa.tsp.TsaConfig;

import java.util.logging.Logger;

/**
 * Entry point.
 * Port of main.go.
 *
 * <p>Reads PORT env var (default 8080), starts the Vert.x HTTP server,
 * and registers a shutdown hook for graceful stop.
 *
 * <p>Run:
 * <pre>
 *   java -server -XX:+UseZGC -jar target/timestamping-poc-1.0-SNAPSHOT.jar
 *   PORT=9090 java -server -XX:+UseZGC -jar target/timestamping-poc-1.0-SNAPSHOT.jar
 * </pre>
 */
public final class Main {

    private static final Logger LOG = Logger.getLogger(Main.class.getName());

    public static void main(String[] args) throws Exception {
        TsaChain chain = TsaChain.generate();

        TsaApp app = new TsaApp(chain, TsaConfig.defaultConfig());

        int port = Integer.parseInt(envOrDefault("PORT", "8080"));
        LOG.info("timestamping-poc listening on :" + port);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("shutting down...");
            app.stop();
        }, "shutdown-hook"));

        app.listen(port);
        // Block main thread – Vert.x event loop runs on daemon threads
        Thread.currentThread().join();
    }

    private static String envOrDefault(String key, String def) {
        String v = System.getenv(key);
        return (v != null && !v.isEmpty()) ? v : def;
    }
}
