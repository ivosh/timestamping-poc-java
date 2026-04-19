package com.example.tsa.tsp;

import com.example.tsa.tsacrypto.TsaChain;
import io.vertx.core.Vertx;
import io.vertx.core.http.HttpServer;
import io.vertx.core.http.HttpServerOptions;
import io.vertx.ext.web.Router;
import io.vertx.ext.web.handler.BodyHandler;

/**
 * Vert.x HTTP application factory.
 * Port of tsp/app.go.
 *
 * <p>Registers the single TSP route:
 * POST /api/v1/protocols/tsp/:profileName/sign
 */
public final class TsaApp {

    private final Vertx      vertx;
    private final HttpServer server;
    private final TsaService service;

    public TsaApp(TsaChain chain, TsaConfig cfg) throws Exception {
        this.service = new TsaService(chain, cfg);

        this.vertx  = Vertx.vertx();
        Router router = Router.router(vertx);

        // BodyHandler required to read request body in Vert.x Web
        router.route().handler(BodyHandler.create());

        TsaHandler handler = new TsaHandler(service);
        router.post("/api/v1/protocols/tsp/:profileName/sign").handler(handler);

        HttpServerOptions options = new HttpServerOptions()
                .setCompressionSupported(false)  // no overhead for binary payloads
                .setTcpFastOpen(true)
                .setTcpNoDelay(true)
                .setTcpKeepAlive(true);

        this.server = vertx.createHttpServer(options).requestHandler(router);
    }

    /** Starts listening on the given port. Blocks until server is up. */
    public void listen(int port) throws InterruptedException {
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicReference<Throwable> err =
                new java.util.concurrent.atomic.AtomicReference<>();

        server.listen(port, res -> {
            if (res.failed()) err.set(res.cause());
            latch.countDown();
        });
        latch.await();
        if (err.get() != null) throw new RuntimeException(err.get());
    }

    /** Graceful shutdown. */
    public void stop() {
        service.stop();
        server.close();
        vertx.close();
    }

    /** Exposed for integration tests – allows sending requests via Vert.x web client. */
    public Vertx vertx() { return vertx; }

    public int actualPort() { return server.actualPort(); }
}
