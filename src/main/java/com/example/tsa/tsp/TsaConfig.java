package com.example.tsa.tsp;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Runtime configuration for the TSP service.
 * Port of tsp/config.go.
 */
public final class TsaConfig {

    /** Default policy OID – same PoC OID as in Go: 1.3.6.1.4.1.99999.1 */
    public static final ASN1ObjectIdentifier DEFAULT_POLICY_OID =
            new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1").intern();

    public final ASN1ObjectIdentifier   defaultPolicyOID;
    public final ASN1ObjectIdentifier[] allowedPolicyOIDs;
    /** Replay-detection window in milliseconds. */
    public final long nonceTtlMs;

    public TsaConfig(ASN1ObjectIdentifier defaultPolicyOID,
                     ASN1ObjectIdentifier[] allowedPolicyOIDs,
                     long nonceTtlMs) {
        this.defaultPolicyOID  = defaultPolicyOID;
        this.allowedPolicyOIDs = allowedPolicyOIDs;
        this.nonceTtlMs        = nonceTtlMs;
    }

    /** Production-oriented defaults – mirrors DefaultConfig() in Go. */
    public static TsaConfig defaultConfig() {
        return new TsaConfig(
                DEFAULT_POLICY_OID,
                new ASN1ObjectIdentifier[]{ DEFAULT_POLICY_OID },
                5 * 60 * 1000L  // 5 minutes
        );
    }
}
