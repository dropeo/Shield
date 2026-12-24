package com.cybershield.auth;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/** Limites iguais aos da criação: o nome é guardado na contagem de tentativas falhadas. */
public record LoginRequest(@NotBlank @Size(max = 50) String username, @NotBlank @Size(max = 100) String password) {}
