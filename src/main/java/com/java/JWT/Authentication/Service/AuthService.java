package com.java.JWT.Authentication.Service;



import com.java.JWT.Authentication.auth.AuthDto;
import com.java.JWT.Authentication.model.User;
import com.java.JWT.Authentication.Repository.UserRepository;
import com.java.JWT.Authentication.Security.Jwtutils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private static final Logger logger = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository        userRepository;
    private final PasswordEncoder       passwordEncoder;
    private final AuthenticationManager authManager;
    private final Jwtutils              jwtUtils;

    public AuthService(UserRepository userRepository,
                       PasswordEncoder passwordEncoder,
                       AuthenticationManager authManager,
                       Jwtutils jwtUtils) {
        this.userRepository  = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authManager     = authManager;
        this.jwtUtils        = jwtUtils;
    }

    // ─── SIGNUP ───────────────────────────────────────────────────────────────

    /**
     * Registers a new user.
     *
     * Key security step: passwordEncoder.encode(request.getPassword())
     * converts the plain-text password into a BCrypt hash before saving.
     *
     * Plain text  : "mySecret123"
     * Stored in DB: "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"
     */
    @Transactional
    public AuthDto.MessageResponse signup(AuthDto.SignupRequest request) {
        // Check username uniqueness
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new IllegalArgumentException(
                    "Username '" + request.getUsername() + "' is already taken.");
        }

        // Check email uniqueness
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new IllegalArgumentException(
                    "Email '" + request.getEmail() + "' is already registered.");
        }

        // Encrypt password with BCrypt before persisting
        String encryptedPassword = passwordEncoder.encode(request.getPassword());

        logger.info("Registering user '{}' — password encrypted with BCrypt", request.getUsername());
        logger.debug("BCrypt hash preview: {}...", encryptedPassword.substring(0, 20));

        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                .password(encryptedPassword)   // ← BCrypt hash stored, NOT plain text
                .role(User.Role.USER)
                        .build();

        userRepository.save(user);

        logger.info("User '{}' registered successfully (id={})", user.getUsername(), user.getId());
        return new AuthDto.MessageResponse(
                "User registered successfully! You can now login.", true);
    }

    // ─── LOGIN ────────────────────────────────────────────────────────────────

    /**
     * Authenticates a user and returns a JWT token.
     *
     * Spring Security's AuthenticationManager calls BCryptPasswordEncoder.matches()
     * internally to verify the submitted password against the stored hash.
     */
    public AuthDto.AuthResponse login(AuthDto.LoginRequest request) {
        // Authenticate — Spring verifies BCrypt hash internally
        Authentication authentication = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        request.getUsername(),
                        request.getPassword()
                )
        );

        SecurityContextHolder.getContext().setAuthentication(authentication);

        // Generate JWT
        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String jwt = jwtUtils.generateToken(userDetails);

        // Load full user for response
        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found after authentication"));

        logger.info("User '{}' logged in successfully", user.getUsername());

        return new AuthDto.AuthResponse(
                jwt,
                user.getId(),
                user.getUsername(),
                user.getEmail(),
                user.getRole().name()
        );
    }
}
