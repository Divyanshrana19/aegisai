package com.aegisai.gateway.auth;

import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.aegisai.gateway.admin.AdminPolicyController;
import com.aegisai.gateway.common.EntityCategory;
import com.aegisai.gateway.common.HealthController;
import com.aegisai.gateway.common.PolicyAction;
import com.aegisai.gateway.policy.PolicyRuleEntity;
import com.aegisai.gateway.policy.PolicyRuleRepository;
import com.aegisai.gateway.policy.RestrictedTermRepository;
import jakarta.servlet.http.Cookie;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@WebMvcTest(controllers = {AuthController.class, HealthController.class, AdminPolicyController.class})
@Import({SecurityConfig.class, AegisUserDetailsService.class})
class AuthAndRbacTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @MockBean
    private UserRepository userRepository;

    @MockBean
    private PolicyRuleRepository policyRuleRepository;

    @MockBean
    private RestrictedTermRepository restrictedTermRepository;

    private AegisUserDetails buildUser(long id, String username, String rawPassword, Role role) {
        UserEntity entity = new UserEntity(username, username + " Display", passwordEncoder.encode(rawPassword), role, true);
        ReflectionTestUtils.setField(entity, "id", id);
        return new AegisUserDetails(entity);
    }

    private Cookie fetchCsrfCookie() throws Exception {
        MvcResult csrfResult = mockMvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andExpect(cookie().exists("XSRF-TOKEN"))
                .andReturn();
        return csrfResult.getResponse().getCookie("XSRF-TOKEN");
    }

    @Test
    void healthAndCsrfArePublic() throws Exception {
        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"));

        mockMvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(cookie().exists("XSRF-TOKEN"));
    }

    @Test
    void unauthenticatedMeAndAdminEndpointsReturn401() throws Exception {
        mockMvc.perform(get("/api/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/admin/policies")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/admin/restricted-terms")).andExpect(status().isUnauthorized());
    }

    @Test
    void loginWithoutCsrfIsRejectedWith403() throws Exception {
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"employee\",\"password\":\"pass\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void loginFlowWithCookieCsrfAndSessionWorksAndNeverExposesPasswordHash() throws Exception {
        UserEntity employee = new UserEntity(
                "employee", "Aarav Mehta", passwordEncoder.encode("SecretPass123!"), Role.EMPLOYEE, true);
        ReflectionTestUtils.setField(employee, "id", 1L);
        when(userRepository.findByUsername("employee")).thenReturn(Optional.of(employee));

        MvcResult csrfResult = mockMvc.perform(get("/api/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie xsrfCookie = csrfResult.getResponse().getCookie("XSRF-TOKEN");

        MvcResult loginResult = mockMvc.perform(post("/api/auth/login")
                        .cookie(xsrfCookie)
                        .header("X-XSRF-TOKEN", xsrfCookie.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"employee\",\"password\":\"SecretPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("employee"))
                .andExpect(jsonPath("$.role").value("EMPLOYEE"))
                .andExpect(jsonPath("$.passwordHash").doesNotExist())
                .andExpect(jsonPath("$.password").doesNotExist())
                .andReturn();

        MockHttpSession session = (MockHttpSession) loginResult.getRequest().getSession(false);

        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("employee"))
                .andExpect(jsonPath("$.role").value("EMPLOYEE"));

        mockMvc.perform(get("/api/admin/policies").session(session))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/api/auth/logout")
                        .session(session)
                        .cookie(xsrfCookie)
                        .header("X-XSRF-TOKEN", xsrfCookie.getValue()))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/api/auth/me").session(session))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void invalidPasswordReturns401() throws Exception {
        UserEntity employee = new UserEntity(
                "employee", "Aarav Mehta", passwordEncoder.encode("RightPass!"), Role.EMPLOYEE, true);
        ReflectionTestUtils.setField(employee, "id", 1L);
        when(userRepository.findByUsername("employee")).thenReturn(Optional.of(employee));

        Cookie xsrf = fetchCsrfCookie();
        mockMvc.perform(post("/api/auth/login")
                        .cookie(xsrf)
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"employee\",\"password\":\"WrongPass!\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));
    }

    @Test
    void employeeCannotAccessAdminButSecurityAdminCan() throws Exception {
        AegisUserDetails emp = buildUser(1L, "employee", "Pass1!", Role.EMPLOYEE);
        AegisUserDetails admin = buildUser(2L, "secadmin", "Pass2!", Role.SECURITY_ADMIN);

        PolicyRuleEntity rule = new PolicyRuleEntity(
                EntityCategory.AADHAAR_LIKE, PolicyAction.MASK, 90, true, "Aadhaar-like rule");
        ReflectionTestUtils.setField(rule, "id", 10L);
        when(policyRuleRepository.findAllByOrderByPriorityDescCategoryAsc()).thenReturn(List.of(rule));
        when(restrictedTermRepository.findAllByOrderByIdAsc()).thenReturn(List.of());

        Cookie xsrf = fetchCsrfCookie();

        mockMvc.perform(get("/api/admin/policies").with(user(emp)))
                .andExpect(status().isForbidden());

        mockMvc.perform(put("/api/admin/policies/10")
                        .with(user(emp))
                        .cookie(xsrf)
                        .header("X-XSRF-TOKEN", xsrf.getValue())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"action\":\"ALLOW\",\"priority\":90,\"enabled\":true,\"description\":\"x\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/api/admin/policies").with(user(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].category").value("AADHAAR_LIKE"))
                .andExpect(jsonPath("$[0].action").value("MASK"));

        mockMvc.perform(get("/api/admin/restricted-terms").with(user(admin)))
                .andExpect(status().isOk());
    }
}
