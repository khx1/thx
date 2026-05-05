package ai.pentix.thx.service;

import ai.pentix.thx.model.SecurityFinding;
import ai.pentix.thx.repository.SecurityFindingRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.ZonedDateTime;

@Slf4j
@Service
@RequiredArgsConstructor
public class GitHubAdvisoryService {

    private final SecurityFindingRepository repo;
    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    @Value("${thx.github.advisory-url}")
    private String advisoryUrl;

    @Value("${thx.github.token:}")
    private String githubToken;

    public void fetch() {
        try {
            String url = UriComponentsBuilder.fromHttpUrl(advisoryUrl)
                .queryParam("type", "reviewed")
                .queryParam("per_page", 30)
                .queryParam("sort", "published")
                .queryParam("direction", "desc")
                .toUriString();

            HttpHeaders headers = new HttpHeaders();
            headers.set("Accept", "application/vnd.github+json");
            headers.set("X-GitHub-Api-Version", "2022-11-28");
            if (githubToken != null && !githubToken.isBlank()) {
                headers.set("Authorization", "Bearer " + githubToken);
            }

            var response = restTemplate.exchange(url, HttpMethod.GET, new HttpEntity<>(headers), String.class);
            JsonNode advisories = objectMapper.readTree(response.getBody());

            int saved = 0;
            for (JsonNode adv : advisories) {
                String ghsaId = adv.path("ghsa_id").asText();
                if (repo.findByExternalId(ghsaId).isPresent()) continue;

                SecurityFinding finding = new SecurityFinding();
                finding.setExternalId(ghsaId);
                finding.setSource(SecurityFinding.Source.GITHUB_ADVISORY);
                finding.setTitle(adv.path("summary").asText("No summary"));
                finding.setDescription(adv.path("description").asText());
                finding.setUrl(adv.path("html_url").asText());

                String severityStr = adv.path("severity").asText("unknown").toUpperCase();
                try {
                    finding.setSeverity(SecurityFinding.Severity.valueOf(severityStr));
                } catch (IllegalArgumentException e) {
                    finding.setSeverity(SecurityFinding.Severity.UNKNOWN);
                }

                // CVSS score
                JsonNode cvss = adv.path("cvss");
                if (!cvss.isMissingNode() && cvss.path("score").isNumber()) {
                    finding.setCvssScore(cvss.path("score").asDouble());
                }

                // Affected ecosystem/package
                JsonNode vulns = adv.path("vulnerabilities");
                if (vulns.isArray() && !vulns.isEmpty()) {
                    String pkg = vulns.get(0).path("package").path("name").asText();
                    String eco = vulns.get(0).path("package").path("ecosystem").asText();
                    if (!pkg.isBlank()) {
                        finding.setAffectedProduct(eco + "/" + pkg);
                    }
                }

                String published = adv.path("published_at").asText();
                if (!published.isBlank()) {
                    finding.setPublishedAt(ZonedDateTime.parse(published).toInstant());
                }

                repo.save(finding);
                saved++;
            }
            log.info("GitHub Advisory: saved {} new findings", saved);
        } catch (Exception e) {
            log.error("GitHub Advisory fetch failed: {}", e.getMessage());
        }
    }
}
