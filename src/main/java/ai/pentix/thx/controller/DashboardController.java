package ai.pentix.thx.controller;

import ai.pentix.thx.model.SecurityFinding;
import ai.pentix.thx.repository.SecurityFindingRepository;
import ai.pentix.thx.service.GitHubAdvisoryService;
import ai.pentix.thx.service.NvdFeedService;
import ai.pentix.thx.service.RssFeedService;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.util.EnumMap;
import java.util.Map;

@Controller
@RequiredArgsConstructor
public class DashboardController {

    private final SecurityFindingRepository repo;
    private final NvdFeedService nvdFeedService;
    private final RssFeedService rssFeedService;
    private final GitHubAdvisoryService gitHubAdvisoryService;

    @GetMapping({"/", "/dashboard"})
    public String dashboard(
        @RequestParam(defaultValue = "0") int page,
        @RequestParam(defaultValue = "20") int size,
        @RequestParam(required = false) String source,
        @RequestParam(required = false) String severity,
        @RequestParam(required = false) String q,
        Model model
    ) {
        PageRequest pageable = PageRequest.of(page, size, Sort.by("publishedAt").descending());

        Page<SecurityFinding> findings;
        if (q != null && !q.isBlank()) {
            findings = repo.search(q.trim(), pageable);
        } else if (source != null && !source.isBlank()) {
            try {
                findings = repo.findBySourceOrderByPublishedAtDesc(
                    SecurityFinding.Source.valueOf(source), pageable);
            } catch (IllegalArgumentException e) {
                findings = repo.findAllByOrderByPublishedAtDesc(pageable);
            }
        } else if (severity != null && !severity.isBlank()) {
            try {
                findings = repo.findBySeverityOrderByPublishedAtDesc(
                    SecurityFinding.Severity.valueOf(severity), pageable);
            } catch (IllegalArgumentException e) {
                findings = repo.findAllByOrderByPublishedAtDesc(pageable);
            }
        } else {
            findings = repo.findAllByOrderByPublishedAtDesc(pageable);
        }

        // Stats
        Map<SecurityFinding.Source, Long> sourceCounts = new EnumMap<>(SecurityFinding.Source.class);
        for (SecurityFinding.Source s : SecurityFinding.Source.values()) {
            sourceCounts.put(s, repo.countBySource(s));
        }

        Map<SecurityFinding.Severity, Long> severityCounts = new EnumMap<>(SecurityFinding.Severity.class);
        for (SecurityFinding.Severity sev : SecurityFinding.Severity.values()) {
            severityCounts.put(sev, repo.countBySeverity(sev));
        }

        model.addAttribute("findings", findings);
        model.addAttribute("sourceCounts", sourceCounts);
        model.addAttribute("severityCounts", severityCounts);
        model.addAttribute("totalFindings", repo.count());
        model.addAttribute("recentFindings", repo.findTop5Recent());
        model.addAttribute("sources", SecurityFinding.Source.values());
        model.addAttribute("severities", SecurityFinding.Severity.values());
        model.addAttribute("currentSource", source);
        model.addAttribute("currentSeverity", severity);
        model.addAttribute("currentQ", q);
        model.addAttribute("currentPage", page);

        return "dashboard";
    }

    @PostMapping("/dashboard/refresh")
    public String triggerRefresh(RedirectAttributes redirectAttributes) {
        nvdFeedService.fetch();
        rssFeedService.fetchExploitDb();
        rssFeedService.fetchHackerNews();
        gitHubAdvisoryService.fetch();
        redirectAttributes.addFlashAttribute("message", "Feed refresh triggered successfully.");
        return "redirect:/dashboard";
    }
}
