package com.aegisai.gateway.auth;

import java.util.Collection;
import java.util.List;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

public class AegisUserDetails implements UserDetails {

    private final Long userId;
    private final String username;
    private final String displayName;
    private final String passwordHash;
    private final Role role;
    private final boolean enabled;

    public AegisUserDetails(UserEntity entity) {
        this.userId = entity.getId();
        this.username = entity.getUsername();
        this.displayName = entity.getDisplayName();
        this.passwordHash = entity.getPasswordHash();
        this.role = entity.getRole();
        this.enabled = entity.isEnabled();
    }

    public Long getUserId() {
        return userId;
    }

    public String getDisplayName() {
        return displayName;
    }

    public Role getRole() {
        return role;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return List.of(new SimpleGrantedAuthority("ROLE_" + role.name()));
    }

    @Override
    public String getPassword() {
        return passwordHash;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }
}
