package com.cybershield.scanner;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** Só testa recusas: nenhum destes casos chega a fazer ligações à internet. */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class ScannerIntegrationTest {

    @Autowired MockMvc mvc;

    private String login(String user, String pwd) throws Exception {
        String body = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + user + "\",\"password\":\"" + pwd + "\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        int i = body.indexOf("\"token\":\"") + 9;
        return "Bearer " + body.substring(i, body.indexOf('"', i));
    }

    @Test
    void requiresAuthentication() throws Exception {
        mvc.perform(post("/api/scanner/scan").contentType(MediaType.APPLICATION_JSON)
                .content("{\"url\":\"https://exemplo.pt\",\"authorized\":true}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refusesWithoutAuthorizationConfirmation() throws Exception {
        mvc.perform(post("/api/scanner/scan").header("Authorization", login("admin", "admin123"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"https://exemplo.pt\",\"authorized\":false}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
    }

    @Test
    void refusesInternalTargets() throws Exception {
        mvc.perform(post("/api/scanner/scan").header("Authorization", login("analyst", "analyst123"))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\":\"http://127.0.0.1:8080\",\"authorized\":true}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").exists());
    }
}
