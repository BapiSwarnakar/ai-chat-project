package com.stech.ai_chat.service;

import java.util.List;

import com.stech.ai_chat.dto.request.PermissionRequest;
import com.stech.ai_chat.entity.PermissionEntity;

public interface PermissionService {
    PermissionEntity createPermission(PermissionRequest request);
    PermissionEntity getPermissionById(Long id);
    List<PermissionEntity> getAllPermissions();
    PermissionEntity updatePermission(Long id, PermissionRequest request);
    void deletePermission(Long id);
}
