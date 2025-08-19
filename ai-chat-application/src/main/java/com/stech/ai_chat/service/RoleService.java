package com.stech.ai_chat.service;

import java.util.List;

import com.stech.ai_chat.dto.request.RoleRequest;
import com.stech.ai_chat.entity.RoleEntity;

public interface RoleService {
    RoleEntity createRole(RoleRequest request);
    RoleEntity getRoleById(Long id);
    List<RoleEntity> getAllRoles();
    RoleEntity updateRole(Long id, RoleRequest request);
    void deleteRole(Long id);
    RoleEntity addPermissionToRole(Long roleId, Long permissionId);
    RoleEntity removePermissionFromRole(Long roleId, Long permissionId);
}   
