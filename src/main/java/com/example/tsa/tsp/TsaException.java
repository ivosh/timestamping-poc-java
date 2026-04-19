package com.example.tsa.tsp;

/**
 * Typed business-logic errors from the TSA service.
 * Replaces Go's sentinel error variables (ErrDuplicateNonce, etc.).
 */
public final class TsaException extends Exception {

    public enum Kind {
        DUPLICATE_NONCE,
        UNACCEPTED_POLICY,
        TIME_NOT_AVAILABLE,
        SYSTEM_FAILURE
    }

    private final Kind kind;

    public TsaException(Kind kind) {
        super(kind.name().toLowerCase().replace('_', ' '));
        this.kind = kind;
    }

    public TsaException(Kind kind, Throwable cause) {
        super(kind.name().toLowerCase().replace('_', ' '), cause);
        this.kind = kind;
    }

    public Kind kind() { return kind; }
}
