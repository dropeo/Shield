package com.cybershield.user;

import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

@Service
public class UserService {

    private final UserRepository repository;
    private final PasswordEncoder encoder;

    public UserService(UserRepository repository, PasswordEncoder encoder) {
        this.repository = repository;
        this.encoder = encoder;
    }

    public UserDto create(CreateUserRequest req) {
        if (repository.existsByUsername(req.username())) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username já existe");
        }
        User saved = repository.save(new User(req.username(), encoder.encode(req.password()), req.role()));
        return UserDto.from(saved);
    }

    public List<UserDto> findAll() {
        return repository.findAll().stream().map(UserDto::from).toList();
    }
}
