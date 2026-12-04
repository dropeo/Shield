package com.cybershield.scanner;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** {@code authorized} = a pessoa confirma que o site é dela ou que tem autorização para o analisar. */
public record ScanRequest(@NotBlank @Size(max = 2048) String url, boolean authorized) {}
