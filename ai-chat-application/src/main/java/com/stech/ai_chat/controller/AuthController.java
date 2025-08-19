package com.stech.ai_chat.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import com.stech.ai_chat.dto.request.LoginRequest;
import com.stech.ai_chat.dto.request.PermissionValidationRequest;
import com.stech.ai_chat.dto.request.RefreshTokenRequest;
import com.stech.ai_chat.dto.request.SignupRequest;
import com.stech.ai_chat.dto.response.JwtResponse;
import com.stech.ai_chat.dto.response.PermissionValidationResponse;
import com.stech.ai_chat.dto.response.UserResponse;
import com.stech.ai_chat.helper.ApiResponse;
import com.stech.ai_chat.helper.JwtTokenProvider;
import com.stech.ai_chat.service.AuthService;

import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;

@RestController
@RequestMapping("/api/v1/auth")
@Slf4j
public class AuthController {

    private final AuthService authService;
    private final JwtTokenProvider tokenProvider;

    AuthController(AuthService authService, JwtTokenProvider tokenProvider){
        this.authService = authService;
        this.tokenProvider = tokenProvider;
    }

    @PostMapping("/login")
    public ResponseEntity<ApiResponse.ApiResult<Object>> authenticateUser(@Valid @RequestBody LoginRequest loginRequest, HttpServletResponse response) {
        try {
            JwtResponse jwtResponse = authService.authenticateUser(loginRequest, response);
            return ResponseEntity.ok().body(ApiResponse.success(jwtResponse, "Login successful"));
        } catch (Exception e) {
            return ResponseEntity.status(401).body(ApiResponse.error(e.getMessage(), "Login failed"));
        }
    }

    @PostMapping("/register")
    public ResponseEntity<ApiResponse.ApiResult<Object>> registerUser(@Valid @RequestBody SignupRequest signUpRequest, HttpServletResponse response) {
        try {
            JwtResponse jwtResponse = authService.registerUser(signUpRequest, response);
            return ResponseEntity.ok(ApiResponse.success(jwtResponse, "User registered successfully"));
        } catch (Exception e) {
            return ResponseEntity.status(400).body(ApiResponse.error(e.getMessage(), "User registration failed"));
        }
    }

    @PostMapping("/validate-token")
    public ResponseEntity<PermissionValidationResponse> validateTokenAndPermissions(
            @RequestBody PermissionValidationRequest request) {
        PermissionValidationResponse response = authService.validateTokenAndPermissions(request);
        if (!response.isValid()) {
            return ResponseEntity.status(403).body(response); // Forbidden
        }
        return ResponseEntity.ok(response);
    }
    
    @PostMapping("/refresh-token")
    public ResponseEntity<JwtResponse> refreshToken(@RequestBody(required = false) RefreshTokenRequest request, 
                                                  HttpServletRequest httpRequest) {
        String refreshToken = null;
        
        // Try to get refresh token from request body
        if (request != null && request.getRefreshToken() != null && !request.getRefreshToken().isEmpty()) {
            refreshToken = request.getRefreshToken();
        } else {
            // Try to get refresh token from cookies
            refreshToken = tokenProvider.getTokenFromCookies(httpRequest, "refresh_token");
        }
        
        if (refreshToken == null || refreshToken.isEmpty()) {
            return ResponseEntity.badRequest().build();
        }
        
        return ResponseEntity.ok(authService.refreshToken(refreshToken));
    }
}
