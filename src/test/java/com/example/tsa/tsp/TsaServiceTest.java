package com.example.tsa.tsp;

import com.example.tsa.tsacrypto.TsaChain;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampToken;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.security.Security;
import java.util.Collection;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Full test suite mirroring all 8 tests in tsp/service_test.go.
 */
class TsaServiceTest {

    @BeforeAll
    static void installBc() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    // ── Helpers ─────────────────────────────────────────────────────────────

    /** Builds a valid DER TimeStampReq (SHA-256 hash of "hello", random nonce). */
    private static byte[] buildTsq() throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest("hello".getBytes());
        TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
        gen.setCertReq(true);
        // Use nanoseconds as nonce source for uniqueness between test calls
        return gen.generate(NISTObjectIdentifiers.id_sha256, hash,
                BigInteger.valueOf(System.nanoTime())).getEncoded();
    }

    /** Builds a DER TimeStampReq with an explicit policy OID. */
    private static byte[] buildTsqWithPolicy(ASN1ObjectIdentifier policy) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest("hello".getBytes());
        TimeStampRequestGenerator gen = new TimeStampRequestGenerator();
        gen.setCertReq(true);
        gen.setReqPolicy(policy);
        return gen.generate(NISTObjectIdentifiers.id_sha256, hash,
                BigInteger.valueOf(System.nanoTime())).getEncoded();
    }

    // ── TestSign ─────────────────────────────────────────────────────────────

    @Test
    void testSign() throws Exception {
        TsaChain   chain  = TsaChain.generate();
        TsaService svc    = new TsaService(chain, TsaConfig.defaultConfig());
        byte[]     tsqDer = buildTsq();
        byte[]     respDer = svc.sign(tsqDer);

        // a. Parse response
        TimeStampResponse resp = new TimeStampResponse(respDer);
        TimeStampToken    token = resp.getTimeStampToken();
        assertNotNull(token, "TimeStampToken must not be null (status must be 'granted')");

        // b. Serial present
        assertNotNull(token.getTimeStampInfo().getSerialNumber(), "SerialNumber must not be null");

        // c. MessageImprint round-trip
        byte[] expectedHash = MessageDigest.getInstance("SHA-256").digest("hello".getBytes());
        byte[] embeddedHash = token.getTimeStampInfo().getMessageImprintDigest();
        assertArrayEquals(expectedHash, embeddedHash, "HashedMessage mismatch");

        // d. Two certs embedded: leaf + Root CA
        @SuppressWarnings("unchecked")
        Collection<?> certs = token.getCertificates().getMatches(null);
        assertEquals(2, certs.size(), "Expected 2 certificates in token");

        // e. Verify that the leaf was signed by the CA
        chain.leafCert.verify(chain.caCert.getPublicKey(), BouncyCastleProvider.PROVIDER_NAME);

        // f. Validate the token's CMS signature against the leaf cert
        token.validate(new JcaSimpleSignerInfoVerifierBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(chain.leafCert));
    }

    // ── TestHTTP ─────────────────────────────────────────────────────────────

    @Test
    void testHttp() throws Exception {
        TsaChain chain = TsaChain.generate();
        TsaApp   app   = new TsaApp(chain, TsaConfig.defaultConfig());
        app.listen(0); // OS-assigned random port

        int port = app.actualPort();
        try {
            byte[] tsqDer = buildTsq();

            // Valid request → 200 + correct Content-Type
            HttpURLConnection c1 = post(port, tsqDer, "application/timestamp-query");
            assertEquals(200, c1.getResponseCode(), "valid request must return 200");
            String ct = c1.getHeaderField("Content-Type");
            assertTrue(ct != null && ct.contains("application/timestamp-reply"),
                    "expected timestamp-reply, got: " + ct);

            // Wrong Content-Type → 400
            HttpURLConnection c2 = post(port, tsqDer, "application/octet-stream");
            assertEquals(400, c2.getResponseCode(), "wrong content-type must return 400");
        } finally {
            app.stop();
        }
    }

    private static HttpURLConnection post(int port, byte[] body, String contentType)
            throws IOException {
        URL url = new URL("http://localhost:" + port + "/api/v1/protocols/tsp/test/sign");
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setRequestMethod("POST");
        c.setRequestProperty("Content-Type", contentType);
        c.setDoOutput(true);
        c.setConnectTimeout(5_000);
        c.setReadTimeout(5_000);
        try (OutputStream out = c.getOutputStream()) {
            out.write(body);
        }
        c.getResponseCode(); // trigger the request
        return c;
    }

    // ── TestNonceDuplicate ───────────────────────────────────────────────────

    @Test
    void testNonceDuplicate() throws Exception {
        TsaChain   chain  = TsaChain.generate();
        TsaService svc    = new TsaService(chain, TsaConfig.defaultConfig());
        byte[]     tsqDer = buildTsq();

        // First call must succeed
        assertDoesNotThrow(() -> svc.sign(tsqDer), "first sign should succeed");

        // Second call with the same bytes (same nonce) must be rejected
        TsaException ex = assertThrows(TsaException.class, () -> svc.sign(tsqDer));
        assertEquals(TsaException.Kind.DUPLICATE_NONCE, ex.kind());
    }

    // ── TestSnowflakeUniqueness ──────────────────────────────────────────────

    @Test
    void testSnowflakeUniqueness() {
        Snowflake sf   = new Snowflake();
        int       n    = 10_000;
        Set<String> seen = new HashSet<>(n * 2);
        for (int i = 0; i < n; i++) {
            String v = sf.generate().toString();
            assertFalse(seen.contains(v), "duplicate serial at iteration " + i + ": " + v);
            seen.add(v);
        }
    }

    // ── TestSnowflakeMonotonic ───────────────────────────────────────────────

    @Test
    void testSnowflakeMonotonic() {
        Snowflake  sf   = new Snowflake();
        BigInteger prev = sf.generate();
        for (int i = 0; i < 1000; i++) {
            BigInteger next = sf.generate();
            assertTrue(next.compareTo(prev) > 0,
                    "non-monotonic serial: " + prev + " then " + next);
            prev = next;
        }
    }

    // ── TestTimeQualityRejection ─────────────────────────────────────────────

    @Test
    void testTimeQualityRejection() throws Exception {
        TsaChain   chain = TsaChain.generate();
        TsaService svc   = new TsaService(chain, TsaConfig.defaultConfig());

        // Force FAILED status – mirrors svc.tq.status.Store(int32(TQFailed))
        svc.timeQualityMonitor().status.set(TimeQualityMonitor.Status.FAILED.ordinal());

        TsaException ex = assertThrows(TsaException.class, () -> svc.sign(buildTsq()));
        assertEquals(TsaException.Kind.TIME_NOT_AVAILABLE, ex.kind());
    }

    // ── TestPolicyAccepted ───────────────────────────────────────────────────

    @Test
    void testPolicyAccepted() throws Exception {
        TsaChain  chain = TsaChain.generate();
        TsaConfig cfg   = TsaConfig.defaultConfig();
        TsaService svc  = new TsaService(chain, cfg);

        byte[] tsqDer = buildTsqWithPolicy(cfg.defaultPolicyOID);
        assertDoesNotThrow(() -> svc.sign(tsqDer));
    }

    // ── TestPolicyRejected ───────────────────────────────────────────────────

    @Test
    void testPolicyRejected() throws Exception {
        TsaChain   chain   = TsaChain.generate();
        TsaService svc     = new TsaService(chain, TsaConfig.defaultConfig());
        ASN1ObjectIdentifier foreign = new ASN1ObjectIdentifier("1.9.9.9.9");

        byte[] tsqDer = buildTsqWithPolicy(foreign);
        TsaException ex = assertThrows(TsaException.class, () -> svc.sign(tsqDer));
        assertEquals(TsaException.Kind.UNACCEPTED_POLICY, ex.kind());
    }
}
