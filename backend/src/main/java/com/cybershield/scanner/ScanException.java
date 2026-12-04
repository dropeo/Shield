package com.cybershield.scanner;

import org.springframework.http.HttpStatus;

public class ScanException extends RuntimeException {

    private final HttpStatus status;

    public ScanException(String message, HttpStatus status) {
        super(message);
        this.status = status;
    }

    public ScanException(String message) { this(message, HttpStatus.BAD_REQUEST); }

    public HttpStatus getStatus() { return status; }
}
