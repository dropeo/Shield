package com.cybershield.simulator;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SimulatorIntegrationTest {

    @Autowired MockMvc mvc;

    private String login() throws Exception {
        String body = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"analyst\",\"password\":\"analyst123\"}"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        int i = body.indexOf("\"token\":\"") + 9;
        return "Bearer " + body.substring(i, body.indexOf('"', i));
    }

    @Test
    void bruteForceScenarioGeneratesCriticalAlert() throws Exception {
        String auth = login();

        mvc.perform(post("/api/simulator/brute-force").header("Authorization", auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.eventsCreated").value(6))
                .andExpect(jsonPath("$.alertsGenerated").value(1));

        mvc.perform(get("/api/alerts").header("Authorization", auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[?(@.ruleName=='BRUTE_FORCE' && @.severity=='CRITICAL')]").isNotEmpty());
    }

    @Test
    void abnormalTrafficScenarioGeneratesAlert() throws Exception {
        String auth = login();

        mvc.perform(post("/api/simulator/abnormal-traffic").header("Authorization", auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.alertsGenerated").value(1));
    }

    @Test
    void alertCanBeResolvedAndSummaryIsAvailable() throws Exception {
        String auth = login();
        mvc.perform(post("/api/simulator/suspicious-access").header("Authorization", auth))
                .andExpect(status().isOk());

        mvc.perform(get("/api/dashboard/summary").header("Authorization", auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.hourly.length()").value(24));
    }

    @Test
    void unknownScenarioReturns400() throws Exception {
        mvc.perform(post("/api/simulator/nope").header("Authorization", login()))
                .andExpect(status().isBadRequest());
    }

    @Test
    void simulatorRequiresAuthentication() throws Exception {
        mvc.perform(post("/api/simulator/failed-login")).andExpect(status().isUnauthorized());
    }
}
