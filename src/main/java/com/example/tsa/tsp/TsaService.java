package com.example.tsa.tsp;

import com.example.tsa.tsacrypto.TsaChain;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cms.SignerInfoGenerator;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampTokenGenerator;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.Set;

/**
 * Core signing logic for the TSA service.
 * Port of tsp/service.go.
 *
 * <p>All expensive BouncyCastle objects (signer, token generator, digest provider)
 * are built once at construction time and reused for every request.
 */
public final class TsaService {

    // Accepted hash algorithms for incoming requests (mirrors Go's implicit acceptance)
    private static final Set<ASN1ObjectIdentifier> ACCEPTED_ALGORITHMS = new HashSet<>(Arrays.asList(
            TSPAlgorithms.SHA256,
            TSPAlgorithms.SHA384,
            TSPAlgorithms.SHA512,
            TSPAlgorithms.SHA1
    ));

    private final TsaChain              chain;
    private final TimeQualityMonitor    tq;
    private final NonceCache            nonceCache;
    private final Snowflake             snowflake;
    private final PolicyValidator       policy;

    // Pre-built BC objects – thread-safe, built once at startup
    private final TimeStampTokenGenerator    tokenGenerator;
    private final TimeStampResponseGenerator respGenerator;

    public TsaService(TsaChain chain, TsaConfig cfg) throws Exception {
        this.chain      = chain;
        this.tq         = new TimeQualityMonitor();
        this.nonceCache = new NonceCache(cfg.nonceTtlMs);
        this.snowflake  = new Snowflake();
        this.policy     = new PolicyValidator(cfg.defaultPolicyOID, cfg.allowedPolicyOIDs);

        // Build the SignerInfoGenerator once – reused across all requests
        SignerInfoGenerator sig = new JcaSimpleSignerInfoGeneratorBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build("SHA384withRSA", chain.leafKeyPair.getPrivate(), chain.leafCert);

        DigestCalculatorProvider digestProvider = new JcaDigestCalculatorProviderBuilder()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build();

        // SHA-256 digest calculator for the TSTInfo content hash
        DigestCalculator sha256Calc = digestProvider.get(
                new DefaultDigestAlgorithmIdentifierFinder().find("SHA-256"));

        this.tokenGenerator = new TimeStampTokenGenerator(sig, sha256Calc, cfg.defaultPolicyOID);

        // Embed leaf + CA cert in every response token (mirrors AddTSACertificate + Certificates in Go)
        this.tokenGenerator.addCertificates(new JcaCertStore(
                Arrays.asList(chain.leafCert, chain.caCert)));

        this.respGenerator = new TimeStampResponseGenerator(tokenGenerator, ACCEPTED_ALGORITHMS);
    }

    /**
     * Parses a DER-encoded TimeStampReq, validates it, and returns a
     * DER-encoded TimeStampResp. Mirrors Service.Sign() in Go.
     *
     * <p>Parse/crypto errors propagate as raw exceptions so the handler can map
     * them to failBadDataFormat (same as Go's handler).
     *
     * @throws TsaException on business-logic rejection
     * @throws Exception    on crypto/encoding failure (bad DER, bad algorithm, etc.)
     */
    public byte[] sign(byte[] tsqBytes) throws Exception {
        // 1. Time quality gate
        if (tq.status() == TimeQualityMonitor.Status.FAILED) {
            throw new TsaException(TsaException.Kind.TIME_NOT_AVAILABLE);
        }

        // 2. Parse request – raw exceptions propagate to handler → FAIL_BAD_DATA_FORMAT
        TimeStampRequest req = new TimeStampRequest(tsqBytes);
        req.validate(ACCEPTED_ALGORITHMS, null, null);

        // 3. Replay detection
        BigInteger nonce = req.getNonce();
        if (!nonceCache.checkAndStore(nonce)) {
            throw new TsaException(TsaException.Kind.DUPLICATE_NONCE);
        }

        // 4. Policy validation
        ASN1ObjectIdentifier reqPolicy = req.getReqPolicy();
        policy.validate(reqPolicy);

        // 5. Generate serial
        BigInteger serial = snowflake.generate();

        // 6. Sign – current time truncated to whole seconds (mirrors Go's Truncate(time.Second))
        Date now = new Date((System.currentTimeMillis() / 1000) * 1000);

        TimeStampResponse resp = respGenerator.generate(req, serial, now);
        return resp.getEncoded();
    }

    /** Package-private: allows tests to force the TQ status. */
    TimeQualityMonitor timeQualityMonitor() { return tq; }

    public void stop() {
        tq.stop();
        nonceCache.stop();
    }
}
