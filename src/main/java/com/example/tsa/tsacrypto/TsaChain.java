package com.example.tsa.tsacrypto;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;

/**
 * Holds a two-level PKI hierarchy (Root CA + TSA leaf) generated at startup.
 * Port of tsacrypto/chain.go.
 */
public final class TsaChain {

    static {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }

    /** Root CA key pair – kept only to sign the leaf; never sent to clients. */
    public final KeyPair caKeyPair;
    public final X509Certificate caCert;

    /** TSA leaf – used for all signing operations. */
    public final KeyPair leafKeyPair;
    public final X509Certificate leafCert;

    private TsaChain(KeyPair caKeyPair, X509Certificate caCert,
                     KeyPair leafKeyPair, X509Certificate leafCert) {
        this.caKeyPair  = caKeyPair;
        this.caCert     = caCert;
        this.leafKeyPair = leafKeyPair;
        this.leafCert   = leafCert;
    }

    /**
     * Generates a fresh Root CA and a TSA leaf certificate signed by it.
     * Both are RSA-2048. The leaf carries id-kp-timeStamping (RFC 3161 §2.3).
     */
    public static TsaChain generate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BouncyCastleProvider.PROVIDER_NAME);
        kpg.initialize(2048, new SecureRandom());

        // ── Root CA ──────────────────────────────────────────────────────────
        KeyPair caKP = kpg.generateKeyPair();

        Instant now = Instant.now();
        Date caNotBefore = Date.from(now.minus(1, ChronoUnit.MINUTES));
        Date caNotAfter  = Date.from(now.plus(20L * 365 * 24 * 60, ChronoUnit.MINUTES));

        X500Name caName = new X500Name("CN=TSA-PoC Root CA");

        ContentSigner caSigner = new JcaContentSignerBuilder("SHA384withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(caKP.getPrivate());

        X509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(
                caName, randomSerial(), caNotBefore, caNotAfter, caName, caKP.getPublic());
        caBuilder.addExtension(Extension.basicConstraints, true,  new BasicConstraints(true));
        caBuilder.addExtension(Extension.keyUsage,         true,
                new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign));

        X509Certificate caCert = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(caBuilder.build(caSigner));

        // ── TSA Leaf ─────────────────────────────────────────────────────────
        KeyPair leafKP = kpg.generateKeyPair();

        Date leafNotBefore = Date.from(now.minus(1, ChronoUnit.MINUTES));
        Date leafNotAfter  = Date.from(now.plus(10L * 365 * 24 * 60, ChronoUnit.MINUTES));

        X500Name leafName = new X500Name("CN=TSA-PoC Timestamping");

        ContentSigner leafSigner = new JcaContentSignerBuilder("SHA384withRSA")
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .build(caKP.getPrivate()); // signed by CA

        X509v3CertificateBuilder leafBuilder = new JcaX509v3CertificateBuilder(
                caName, randomSerial(), leafNotBefore, leafNotAfter, leafName, leafKP.getPublic());
        leafBuilder.addExtension(Extension.basicConstraints,   true,  new BasicConstraints(false));
        leafBuilder.addExtension(Extension.keyUsage,           true,
                new KeyUsage(KeyUsage.digitalSignature));
        leafBuilder.addExtension(Extension.extendedKeyUsage,   true,
                new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));

        X509Certificate leafCert = new JcaX509CertificateConverter()
                .setProvider(BouncyCastleProvider.PROVIDER_NAME)
                .getCertificate(leafBuilder.build(leafSigner));

        return new TsaChain(caKP, caCert, leafKP, leafCert);
    }

    /** 128-bit random serial – mirrors randomSerial() in Go. */
    private static BigInteger randomSerial() {
        return new BigInteger(128, new SecureRandom());
    }
}
