package com.stech.ai_chat.dto.response;

import java.util.List;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class JwtResponse {
    // String accessToken; // Access token
    // String refreshToken; // Refresh token
    Long id;
    String username;
    String email;
    List<String> permissions;
}

