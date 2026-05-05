package ai.pentix.thx.scheduler;

import ai.pentix.thx.service.GitHubAdvisoryService;
import ai.pentix.thx.service.NvdFeedService;
import ai.pentix.thx.service.RssFeedService;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@RequiredArgsConstructor
public class FeedScheduler {

    private final NvdFeedService nvdFeedService;
    private final RssFeedService rssFeedService;
    private final GitHubAdvisoryService gitHubAdvisoryService;

    @PostConstruct
    public void fetchOnStartup() {
        log.info("THX: running initial feed fetch...");
        fetchAll();
    }

    @Scheduled(cron = "${thx.feed.cron}")
    public void fetchAll() {
        log.info("THX: scheduled feed refresh starting");
        nvdFeedService.fetch();
        rssFeedService.fetchExploitDb();
        rssFeedService.fetchHackerNews();
        gitHubAdvisoryService.fetch();
        log.info("THX: feed refresh complete");
    }
}
