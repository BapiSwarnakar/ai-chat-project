package com.stech.ai_chat.service;

import java.util.Set;

import com.stech.ai_chat.entity.PermissionEntity;

public interface UserService {
    
    public Set<PermissionEntity> getAllPermissions(Long userId);
    public void assignDirectPermission(Long userId, Long permissionId);
}
