package com.example.tsa.tsp;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Validates and resolves TSA policy OIDs.
 * Port of tsp/policy.go.
 */
public final class PolicyValidator {

    private final ASN1ObjectIdentifier   defaultOID;
    private final ASN1ObjectIdentifier[] allowed;

    public PolicyValidator(ASN1ObjectIdentifier defaultOID, ASN1ObjectIdentifier[] allowed) {
        // Ensure defaultOID is always in the allowed set
        boolean found = false;
        for (ASN1ObjectIdentifier oid : allowed) {
            if (oid.equals(defaultOID)) { found = true; break; }
        }
        if (!found) {
            ASN1ObjectIdentifier[] extended = new ASN1ObjectIdentifier[allowed.length + 1];
            System.arraycopy(allowed, 0, extended, 0, allowed.length);
            extended[allowed.length] = defaultOID;
            this.allowed = extended;
        } else {
            this.allowed = allowed;
        }
        this.defaultOID = defaultOID;
    }

    /**
     * Returns normally if the requested OID is acceptable.
     * Throws TsaException.UnacceptedPolicy if it is not.
     * A null OID (client did not specify a policy) is always accepted.
     */
    public void validate(ASN1ObjectIdentifier requested) throws TsaException {
        if (requested == null) return;
        for (ASN1ObjectIdentifier oid : allowed) {
            if (oid.equals(requested)) return;
        }
        throw new TsaException(TsaException.Kind.UNACCEPTED_POLICY);
    }

    /**
     * Returns the OID to embed in the token: the requested OID if supplied
     * and valid, otherwise the default.
     */
    public ASN1ObjectIdentifier resolve(ASN1ObjectIdentifier requested) {
        return (requested != null) ? requested : defaultOID;
    }
}
