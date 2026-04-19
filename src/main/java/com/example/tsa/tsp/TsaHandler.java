package com.example.tsa.tsp;

import io.vertx.core.Handler;
import io.vertx.core.buffer.Buffer;
import io.vertx.ext.web.RoutingContext;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DERSequence;

import java.util.logging.Logger;

/**
 * Vert.x HTTP handler for POST /api/v1/protocols/tsp/:profileName/sign.
 * Port of tsp/handler.go.
 *
 * <p>RFC 3161 fail-bit constants match the Go handler exactly.
 */
public final class TsaHandler implements Handler<RoutingContext> {

    private static final Logger LOG = Logger.getLogger(TsaHandler.class.getName());

    // RFC 3161 failInfo bit positions
    static final int FAIL_BAD_DATA_FORMAT    = 5;
    static final int FAIL_BAD_REQUEST        = 2;
    static final int FAIL_UNACCEPTED_POLICY  = 15;
    static final int FAIL_TIME_NOT_AVAILABLE = 14;
    static final int FAIL_SYSTEM_FAILURE     = 25;

    private static final String CT_QUERY = "application/timestamp-query";
    private static final String CT_REPLY = "application/timestamp-reply";

    private final TsaService service;

    public TsaHandler(TsaService service) {
        this.service = service;
    }

    @Override
    public void handle(RoutingContext ctx) {
        // Content-Type check – 400 on mismatch (mirrors Go handler)
        String ct = ctx.request().getHeader("Content-Type");
        if (ct == null || !ct.contains(CT_QUERY)) {
            ctx.response()
               .setStatusCode(400)
               .end("expected application/timestamp-query");
            return;
        }

        ctx.response().putHeader("Content-Type", CT_REPLY);

        byte[] body = ctx.body().buffer().getBytes();

        byte[] resp;
        try {
            resp = service.sign(body);
        } catch (TsaException e) {
            int failBit = switch (e.kind()) {
                case DUPLICATE_NONCE    -> FAIL_BAD_REQUEST;
                case UNACCEPTED_POLICY  -> FAIL_UNACCEPTED_POLICY;
                case TIME_NOT_AVAILABLE -> FAIL_TIME_NOT_AVAILABLE;
                default                 -> FAIL_SYSTEM_FAILURE;
            };
            resp = buildRejection(failBit);
            if (resp == null) resp = new byte[0];
        } catch (Exception e) {
            LOG.warning("sign failed: " + e.getMessage());
            resp = buildRejection(FAIL_BAD_DATA_FORMAT);
            if (resp == null) resp = new byte[0];
        }

        ctx.response().setStatusCode(200).end(Buffer.buffer(resp));
    }

    /**
     * Builds a minimal DER-encoded TimeStampResp with PKIStatus=2 (rejection)
     * and the given failBit set. Mirrors buildRejection() in Go handler.
     *
     * <p>ASN.1 structure:
     * <pre>
     * TimeStampResp ::= SEQUENCE {
     *   status PKIStatusInfo }
     *
     * PKIStatusInfo ::= SEQUENCE {
     *   status   PKIStatus,       -- INTEGER 2 = rejection
     *   failInfo PKIFailureInfo } -- BIT STRING
     * </pre>
     */
    static byte[] buildRejection(int failBit) {
        try {
            // Build a 32-bit failure info bit string, setting only failBit
            byte[] failBytes = new byte[4];
            failBytes[failBit / 8] |= (byte) (1 << (7 - (failBit % 8)));

            // DERBitString: trailing unused bits = 0 (all 32 bits valid)
            DERBitString failInfo = new DERBitString(failBytes, 0);

            // PKIStatusInfo SEQUENCE { status INTEGER 2, failInfo BIT STRING }
            ASN1EncodableVector pkiStatusVec = new ASN1EncodableVector();
            pkiStatusVec.add(new ASN1Integer(2));
            pkiStatusVec.add(failInfo);
            DERSequence pkiStatus = new DERSequence(pkiStatusVec);

            // TimeStampResp SEQUENCE { status PKIStatusInfo }
            ASN1EncodableVector respVec = new ASN1EncodableVector();
            respVec.add(pkiStatus);
            DERSequence tsResp = new DERSequence(respVec);

            return tsResp.getEncoded();
        } catch (Exception e) {
            LOG.severe("buildRejection failed: " + e.getMessage());
            return new byte[0];
        }
    }
}
