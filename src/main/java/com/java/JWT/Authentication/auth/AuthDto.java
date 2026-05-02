package com.java.JWT.Authentication.auth;



import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.Data;

public class AuthDto {

    // ─── Signup Request ───────────────────────────────────────────────────────

    @Data
    public static class SignupRequest {

        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 20, message = "Username must be 3–20 characters")
        private String username;

        @NotBlank(message = "Email is required")
        @Email(message = "Email must be valid")
        private String email;



        @NotBlank(message = "Password is required")
        @Size(min = 6, max = 40, message = "Password must be 6–40 characters")
        private String password;
    }

    // ─── Login Request ────────────────────────────────────────────────────────

    @Data
    public static class LoginRequest {

        @NotBlank(message = "Username is required")
        private String username;

        @NotBlank(message = "Password is required")
        private String password;
    }

    // ─── Auth Response ────────────────────────────────────────────────────────

    @Data
    public static class AuthResponse {
        private String token;
        private String type = "Bearer";
        private Long id;
        private String email;
        //private String name;
        private String role;
        private String message;

        public AuthResponse(String token, Long id, String username, String email, String role) {
            this.token    = token;
            this.id       = id;
            this.email = email;
            //this.name    = name;
            this.role     = role;
            this.message  = "Authentication successful";
        }
    }

    // ─── Generic Message Response ─────────────────────────────────────────────

    @Data
    public static class MessageResponse {
        private String message;
        private boolean success;

        public MessageResponse(String message, boolean success) {
            this.message = message;
            this.success = success;
        }
    }
}
