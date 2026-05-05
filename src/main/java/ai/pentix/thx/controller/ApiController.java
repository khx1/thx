package ai.pentix.thx.controller;

import ai.pentix.thx.model.SecurityFinding;
import ai.pentix.thx.repository.SecurityFindingRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/v1")
@RequiredArgsConstructor
public class ApiController {

    private final SecurityFindingRepository repo;

    @GetMapping("/findings")
    public ResponseEntity<Page<SecurityFinding>> getFindings(
        @RequestParam(defaultValue = "0") int page,
        @RequestParam(defaultValue = "20") int size,
        @RequestParam(required = false) String source,
        @RequestParam(required = false) String severity,
        @RequestParam(required = false) String q
    ) {
        PageRequest pageable = PageRequest.of(page, size, Sort.by("publishedAt").descending());
        Page<SecurityFinding> result;

        if (q != null && !q.isBlank()) {
            result = repo.search(q, pageable);
        } else if (source != null && !source.isBlank()) {
            result = repo.findBySourceOrderByPublishedAtDesc(
                SecurityFinding.Source.valueOf(source), pageable);
        } else if (severity != null && !severity.isBlank()) {
            result = repo.findBySeverityOrderByPublishedAtDesc(
                SecurityFinding.Severity.valueOf(severity), pageable);
        } else {
            result = repo.findAllByOrderByPublishedAtDesc(pageable);
        }

        return ResponseEntity.ok(result);
    }

    @GetMapping("/findings/{id}")
    public ResponseEntity<SecurityFinding> getFinding(@PathVariable Long id) {
        return repo.findById(id)
            .map(ResponseEntity::ok)
            .orElse(ResponseEntity.notFound().build());
    }

    @GetMapping("/stats")
    public ResponseEntity<Map<String, Object>> getStats() {
        long total = repo.count();
        Map<String, Long> bySeverity = new java.util.LinkedHashMap<>();
        for (SecurityFinding.Severity sev : SecurityFinding.Severity.values()) {
            bySeverity.put(sev.name(), repo.countBySeverity(sev));
        }
        Map<String, Long> bySource = new java.util.LinkedHashMap<>();
        for (SecurityFinding.Source src : SecurityFinding.Source.values()) {
            bySource.put(src.name(), repo.countBySource(src));
        }
        return ResponseEntity.ok(Map.of(
            "total", total,
            "bySeverity", bySeverity,
            "bySource", bySource
        ));
    }
}
