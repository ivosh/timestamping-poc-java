# timestamping-poc-java

A Java port of the [timestamping-poc-golang](https://github.com/ivosh/timestamping-poc-golang) Go service — a lightweight **RFC 3161 Time-Stamp Authority (TSA)** proof-of-concept built on [Vert.x](https://vertx.io/) and [Bouncy Castle](https://www.bouncycastle.org/).

## Overview

The service exposes a single HTTP endpoint that accepts RFC 3161 timestamp requests and returns signed timestamp responses.
On startup, it generates an ephemeral two-level PKI hierarchy (Root CA → TSA leaf) in-memory, so no external certificate infrastructure is required.

```
POST /api/v1/protocols/tsp/:profileName/sign
Content-Type: application/timestamp-query
→ 200 application/timestamp-reply
```

## Features

| Feature | Detail |
|---|---|
| RFC 3161 TSP signing | SHA-256 / SHA-384 / SHA-512 / SHA-1 message imprints |
| Signing algorithm | SHA384withRSA (RSA-2048 key) |
| Replay detection | Nonce cache with 5-minute TTL window |
| Policy enforcement | Configurable allowed policy OIDs |
| Serial generation | Lock-free Snowflake ID (monotonically increasing) |
| Time quality monitoring | Simulated NTP check every 30 s; rejects requests when status is `FAILED` |
| Embedded PKI chain | Both leaf and Root CA certificates are embedded in every token |
| Transport | Vert.x event-loop HTTP (Netty) with TCP Fast Open / TCP No Delay |

## Requirements

- Java 21+
- Maven 3.8+

## Build

```bash
mvn package -q
```

This produces a fat JAR at `target/timestamping-poc-1.0-SNAPSHOT.jar`.

## Run

```bash
# default port 8080
./run.sh

# custom port
PORT=9090 java -server -XX:+UseZGC -jar target/timestamping-poc-1.0-SNAPSHOT.jar
```

## Test

```bash
mvn test
```

The test suite covers:

- Successful signing and token verification
- HTTP endpoint contract (correct content types, status codes)
- Nonce duplicate rejection
- Snowflake serial uniqueness and monotonicity
- Time-quality rejection
- Policy accepted / rejected scenarios

## Send a timestamp request

Using `openssl` (3.x):

```bash
# Create a request for the SHA-256 hash of a file
openssl ts -query -data myfile.txt -sha256 -cert -out request.tsq

# Submit to the server
curl -s \
  -H "Content-Type: application/timestamp-query" \
  --data-binary @request.tsq \
  http://localhost:8080/api/v1/protocols/tsp/default/sign \
  -o response.tsr

# Inspect the response
openssl ts -reply -in response.tsr -text
```

## Project structure

```
src/main/java/com/example/tsa/
├── Main.java                      # Entry point; reads PORT env var
├── tsacrypto/
│   └── TsaChain.java              # Generates ephemeral Root CA + TSA leaf
└── tsp/
    ├── TsaApp.java                # Vert.x HTTP server and router setup
    ├── TsaConfig.java             # Runtime configuration (policy OIDs, nonce TTL)
    ├── TsaHandler.java            # HTTP handler; maps errors to RFC 3161 failInfo bits
    ├── TsaService.java            # Core signing logic; orchestrates all components
    ├── NonceCache.java            # Lock-free replay-detection cache
    ├── PolicyValidator.java       # Policy OID allow-list
    ├── Snowflake.java             # Lock-free monotonic serial number generator
    ├── TimeQualityMonitor.java    # Simulated NTP status monitor
    └── TsaException.java          # Typed business-logic exception
```

## Configuration

Configuration is code-level via `TsaConfig`. Defaults:

| Parameter | Default | Description |
|---|---|---|
| `defaultPolicyOID` | `1.3.6.1.4.1.99999.1` | OID embedded in issued tokens |
| `allowedPolicyOIDs` | `[defaultPolicyOID]` | OIDs accepted from clients |
| `nonceTtlMs` | `300000` (5 min) | Replay-detection window |
| `PORT` env var | `8080` | HTTP listen port |

