package com.cybershield.scanner;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.Map;

@RestControllerAdvice
public class ScannerExceptionHandler {

    @ExceptionHandler(ScanException.class)
    ResponseEntity<Map<String, String>> handle(ScanException ex) {
        return ResponseEntity.status(ex.getStatus()).body(Map.of("error", ex.getMessage()));
    }
}
