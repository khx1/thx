package ai.pentix.thx.repository;

import ai.pentix.thx.model.SecurityFinding;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.Optional;

public interface SecurityFindingRepository extends JpaRepository<SecurityFinding, Long> {

    Optional<SecurityFinding> findByExternalId(String externalId);

    Page<SecurityFinding> findAllByOrderByPublishedAtDesc(Pageable pageable);

    Page<SecurityFinding> findBySourceOrderByPublishedAtDesc(SecurityFinding.Source source, Pageable pageable);

    Page<SecurityFinding> findBySeverityOrderByPublishedAtDesc(SecurityFinding.Severity severity, Pageable pageable);

    long countBySource(SecurityFinding.Source source);

    long countBySeverity(SecurityFinding.Severity severity);

    @Query("SELECT f FROM SecurityFinding f WHERE " +
           "LOWER(f.title) LIKE LOWER(CONCAT('%', :q, '%')) OR " +
           "LOWER(f.description) LIKE LOWER(CONCAT('%', :q, '%')) OR " +
           "LOWER(f.affectedProduct) LIKE LOWER(CONCAT('%', :q, '%')) " +
           "ORDER BY f.publishedAt DESC")
    Page<SecurityFinding> search(String q, Pageable pageable);

    @Query("SELECT f FROM SecurityFinding f ORDER BY f.publishedAt DESC LIMIT 5")
    List<SecurityFinding> findTop5Recent();
}
