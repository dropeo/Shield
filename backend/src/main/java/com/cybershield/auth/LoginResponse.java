package com.cybershield.auth;

import com.cybershield.user.Role;

public record LoginResponse(String token, String username, Role role, long expiresInMs) {}
