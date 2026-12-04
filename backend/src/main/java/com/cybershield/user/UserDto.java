package com.cybershield.user;

public record UserDto(Long id, String username, Role role, boolean enabled) {
    public static UserDto from(User u) {
        return new UserDto(u.getId(), u.getUsername(), u.getRole(), u.isEnabled());
    }
}
