package com.stech.ai_chat.dto.response;

import java.util.Set;

import lombok.Builder;
import lombok.Data;

@Data
@Builder
public class UserResponse {
    Long id; 
    String username; 
    String email; 
    Set<String> permissions;
}
