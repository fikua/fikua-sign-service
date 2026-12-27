package com.fikua.dss.service;

import com.fikua.dss.web.InvalidRequestException;

/**
 * The credential is the caller's and is unlocked, but its certificate has expired or is
 * not yet valid: 400 invalid_request, as CSC v2.2 answers "Expired credential" to a signature.
 */
public class CertificateNotInForceException extends InvalidRequestException {

    public CertificateNotInForceException(String message) {
        super(message);
    }
}
