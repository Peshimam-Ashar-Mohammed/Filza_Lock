package com.filza.lock.crypto;

public class VaultCryptoException extends RuntimeException {
    public VaultCryptoException(String message) {
        super(message);
    }

    public VaultCryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
