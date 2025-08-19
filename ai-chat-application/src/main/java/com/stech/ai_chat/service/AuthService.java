package com.stech.ai_chat.service;

import com.stech.ai_chat.dto.request.LoginRequest;
import com.stech.ai_chat.dto.request.PermissionValidationRequest;
import com.stech.ai_chat.dto.request.SignupRequest;
import com.stech.ai_chat.dto.response.JwtResponse;
import com.stech.ai_chat.dto.response.PermissionValidationResponse;

import jakarta.servlet.http.HttpServletResponse;

public interface AuthService {
    JwtResponse authenticateUser(LoginRequest loginRequest, HttpServletResponse response);
    JwtResponse registerUser(SignupRequest signUpRequest, HttpServletResponse response);
    PermissionValidationResponse validateTokenAndPermissions(PermissionValidationRequest request);
    JwtResponse refreshToken(String refreshToken);
}
