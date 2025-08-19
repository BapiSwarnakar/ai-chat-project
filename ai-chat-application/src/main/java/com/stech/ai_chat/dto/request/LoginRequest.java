package com.stech.ai_chat.dto.request;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class LoginRequest {
    String username; 
    String password;
}

