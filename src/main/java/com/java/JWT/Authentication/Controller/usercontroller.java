package com.java.JWT.Authentication.Controller;



import com.java.JWT.Authentication.model.User;
import com.java.JWT.Authentication.Repository.UserRepository;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "*", maxAge = 3600)
public class usercontroller {

    private final UserRepository userRepository;

    public usercontroller(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    /**
     * GET /api/profile
     * Returns profile of the currently authenticated user.
     * Requires valid JWT token.
     */
    @GetMapping("/profile")
    public ResponseEntity<?> getProfile() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        String username = auth.getName();

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        return ResponseEntity.ok(Map.of(
                "id",        user.getId(),
                "name",      user.getEmail(),
                "username",  user.getUsername(),
                "role",      user.getRole(),
                "createdAt", user.getCreatedAt().toString(),
                "note",      "Password field is BCrypt-encrypted in the database!"
        ));
    }

    /**
     * GET /api/admin/users
     * Returns all users (admin only, shows encrypted passwords in DB).
     */
    @GetMapping("/admin/users")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<?> getAllUsers() {
        List<Map<String, Object>> users = userRepository.findAll().stream()
                .map(u -> Map.<String, Object>of(
                        "id",              u.getId(),
                        "name",            u.getEmail(),
                        "username",        u.getUsername(),
                        "encryptedPassword", u.getPassword(), // BCrypt hash visible here
                        "role",            u.getRole(),
                        "createdAt",       u.getCreatedAt().toString()
                ))
                .toList();

        return ResponseEntity.ok(Map.of(
                "users", users,
                "note",  "All passwords are BCrypt-encrypted ($2a$10$...)"
        ));
    }

    /**
     * GET /api/dashboard
     * Sample protected dashboard endpoint.
     */
    @GetMapping("/dashboard")
    public ResponseEntity<?> dashboard() {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        return ResponseEntity.ok(Map.of(
                "message",  "Welcome to the dashboard, " + auth.getName() + "!",
                "roles",    auth.getAuthorities().toString(),
                "secured",  true
        ));
    }
}
