package ai.pentix.thx.service;

import ai.pentix.thx.model.SecurityFinding;
import ai.pentix.thx.repository.SecurityFindingRepository;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.util.UriComponentsBuilder;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;

@Slf4j
@Service
@RequiredArgsConstructor
public class NvdFeedService {

    private final SecurityFindingRepository repo;
    private final RestTemplate restTemplate;
    private final ObjectMapper objectMapper;

    @Value("${thx.nvd.api-url}")
    private String apiUrl;

    @Value("${thx.nvd.api-key:}")
    private String apiKey;

    @Value("${thx.feed.initial-days-back:3}")
    private int daysBack;

    public void fetch() {
        try {
            String start = DateTimeFormatter.ISO_INSTANT.format(
                Instant.now().minus(daysBack, ChronoUnit.DAYS));
            String end = DateTimeFormatter.ISO_INSTANT.format(Instant.now());

            UriComponentsBuilder uri = UriComponentsBuilder.fromHttpUrl(apiUrl)
                .queryParam("pubStartDate", start)
                .queryParam("pubEndDate", end)
                .queryParam("resultsPerPage", 50);

            org.springframework.http.HttpHeaders headers = new org.springframework.http.HttpHeaders();
            if (apiKey != null && !apiKey.isBlank()) {
                headers.set("apiKey", apiKey);
            }

            var request = new org.springframework.http.HttpEntity<>(headers);
            var response = restTemplate.exchange(
                uri.toUriString(),
                org.springframework.http.HttpMethod.GET,
                request,
                String.class
            );

            JsonNode root = objectMapper.readTree(response.getBody());
            JsonNode vulns = root.path("vulnerabilities");

            int saved = 0;
            for (JsonNode item : vulns) {
                JsonNode cve = item.path("cve");
                String cveId = cve.path("id").asText();
                if (repo.findByExternalId(cveId).isPresent()) continue;

                SecurityFinding finding = new SecurityFinding();
                finding.setExternalId(cveId);
                finding.setSource(SecurityFinding.Source.NVD);

                JsonNode descs = cve.path("descriptions");
                String desc = "";
                for (JsonNode d : descs) {
                    if ("en".equals(d.path("lang").asText())) {
                        desc = d.path("value").asText();
                        break;
                    }
                }
                finding.setTitle(cveId + ": " + desc.substring(0, Math.min(desc.length(), 120)));
                finding.setDescription(desc);
                finding.setUrl("https://nvd.nist.gov/vuln/detail/" + cveId);

                // CVSS v3.1 score
                JsonNode metrics = cve.path("metrics");
                JsonNode cvssV31 = metrics.path("cvssMetricV31");
                if (cvssV31.isArray() && !cvssV31.isEmpty()) {
                    double score = cvssV31.get(0).path("cvssData").path("baseScore").asDouble(0);
                    finding.setCvssScore(score);
                    finding.setSeverity(SecurityFinding.Severity.fromCvss(score));
                } else {
                    JsonNode cvssV30 = metrics.path("cvssMetricV30");
                    if (cvssV30.isArray() && !cvssV30.isEmpty()) {
                        double score = cvssV30.get(0).path("cvssData").path("baseScore").asDouble(0);
                        finding.setCvssScore(score);
                        finding.setSeverity(SecurityFinding.Severity.fromCvss(score));
                    } else {
                        finding.setSeverity(SecurityFinding.Severity.UNKNOWN);
                    }
                }

                String published = cve.path("published").asText();
                if (!published.isBlank()) {
                    finding.setPublishedAt(ZonedDateTime.parse(published).toInstant());
                }

                // Affected products (first CPE match)
                JsonNode configs = cve.path("configurations");
                if (configs.isArray() && !configs.isEmpty()) {
                    JsonNode nodes = configs.get(0).path("nodes");
                    if (nodes.isArray() && !nodes.isEmpty()) {
                        JsonNode cpeMatch = nodes.get(0).path("cpeMatch");
                        if (cpeMatch.isArray() && !cpeMatch.isEmpty()) {
                            String criteria = cpeMatch.get(0).path("criteria").asText();
                            String[] parts = criteria.split(":");
                            if (parts.length > 4) {
                                finding.setAffectedProduct(parts[3] + " " + parts[4]);
                            }
                        }
                    }
                }

                repo.save(finding);
                saved++;
            }
            log.info("NVD: saved {} new findings", saved);
        } catch (Exception e) {
            log.error("NVD fetch failed: {}", e.getMessage());
        }
    }
}
