package ai.pentix.thx.model;

import jakarta.persistence.*;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.Instant;

@Entity
@Table(name = "security_findings", indexes = {
    @Index(columnList = "source"),
    @Index(columnList = "severity"),
    @Index(columnList = "publishedAt")
})
@Data
@NoArgsConstructor
public class SecurityFinding {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 512)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Source source;

    @Enumerated(EnumType.STRING)
    private Severity severity;

    /** CVE-ID, EDB-ID, GHSA-ID, or article slug — used for dedup */
    @Column(unique = true, nullable = false, length = 256)
    private String externalId;

    @Column(length = 1024)
    private String url;

    /** CVSS score (0-10), null if not applicable */
    private Double cvssScore;

    @Column(length = 512)
    private String affectedProduct;

    @Column(length = 128)
    private String tags;

    private Instant publishedAt;

    @Column(nullable = false)
    private Instant fetchedAt = Instant.now();

    public enum Source {
        NVD, EXPLOIT_DB, HACKER_NEWS, GITHUB_ADVISORY;

        public String displayName() {
            return switch (this) {
                case NVD -> "NVD";
                case EXPLOIT_DB -> "Exploit-DB";
                case HACKER_NEWS -> "The Hacker News";
                case GITHUB_ADVISORY -> "GitHub Advisory";
            };
        }

        public String badgeClass() {
            return switch (this) {
                case NVD -> "badge-nvd";
                case EXPLOIT_DB -> "badge-exploitdb";
                case HACKER_NEWS -> "badge-hackernews";
                case GITHUB_ADVISORY -> "badge-github";
            };
        }
    }

    public enum Severity {
        CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL, UNKNOWN;

        public String cssClass() {
            return switch (this) {
                case CRITICAL -> "sev-critical";
                case HIGH -> "sev-high";
                case MEDIUM -> "sev-medium";
                case LOW -> "sev-low";
                case INFORMATIONAL -> "sev-info";
                case UNKNOWN -> "sev-unknown";
            };
        }

        public static Severity fromCvss(Double score) {
            if (score == null) return UNKNOWN;
            if (score >= 9.0) return CRITICAL;
            if (score >= 7.0) return HIGH;
            if (score >= 4.0) return MEDIUM;
            return LOW;
        }
    }
}
