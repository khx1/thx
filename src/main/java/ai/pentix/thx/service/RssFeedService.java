package ai.pentix.thx.service;

import ai.pentix.thx.model.SecurityFinding;
import ai.pentix.thx.repository.SecurityFindingRepository;
import com.rometools.rome.feed.synd.SyndEntry;
import com.rometools.rome.io.SyndFeedInput;
import com.rometools.rome.io.XmlReader;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URL;
import java.time.Instant;

@Slf4j
@Service
@RequiredArgsConstructor
public class RssFeedService {

    private final SecurityFindingRepository repo;

    @Value("${thx.feeds.exploit-db}")
    private String exploitDbUrl;

    @Value("${thx.feeds.hackernews}")
    private String hackerNewsUrl;

    public void fetchExploitDb() {
        fetchRss(exploitDbUrl, SecurityFinding.Source.EXPLOIT_DB, "EDB");
    }

    public void fetchHackerNews() {
        fetchRss(hackerNewsUrl, SecurityFinding.Source.HACKER_NEWS, "THN");
    }

    private void fetchRss(String feedUrl, SecurityFinding.Source source, String prefix) {
        try {
            var input = new SyndFeedInput();
            var feed = input.build(new XmlReader(new URL(feedUrl)));
            int saved = 0;

            for (SyndEntry entry : feed.getEntries()) {
                String externalId = prefix + ":" + entry.getUri();
                if (externalId.length() > 255) {
                    externalId = externalId.substring(0, 255);
                }

                if (repo.findByExternalId(externalId).isPresent()) continue;

                SecurityFinding finding = new SecurityFinding();
                finding.setExternalId(externalId);
                finding.setSource(source);
                finding.setTitle(entry.getTitle() != null
                    ? entry.getTitle().substring(0, Math.min(entry.getTitle().length(), 512)) : "Untitled");
                finding.setUrl(entry.getLink());

                if (entry.getDescription() != null) {
                    String raw = entry.getDescription().getValue()
                        .replaceAll("<[^>]+>", "")   // strip HTML tags
                        .trim();
                    finding.setDescription(raw.substring(0, Math.min(raw.length(), 2000)));
                }

                finding.setSeverity(source == SecurityFinding.Source.EXPLOIT_DB
                    ? SecurityFinding.Severity.HIGH
                    : SecurityFinding.Severity.INFORMATIONAL);

                finding.setPublishedAt(entry.getPublishedDate() != null
                    ? entry.getPublishedDate().toInstant()
                    : Instant.now());

                repo.save(finding);
                saved++;
            }
            log.info("{}: saved {} new findings", source.displayName(), saved);
        } catch (Exception e) {
            log.error("{} RSS fetch failed: {}", source.displayName(), e.getMessage());
        }
    }
}
