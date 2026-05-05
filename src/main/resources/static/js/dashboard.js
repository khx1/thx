// Auto-refresh stats every 60 seconds
(function () {
  function updateStats() {
    fetch('/api/v1/stats')
      .then(r => r.json())
      .then(data => {
        const total = document.querySelector('.stat-card:first-child .stat-value');
        if (total) total.textContent = data.total;
      })
      .catch(() => {});
  }

  setInterval(updateStats, 60000);

  // Highlight rows with critical severity on load
  document.querySelectorAll('.sev-badge.sev-critical').forEach(badge => {
    badge.closest('tr').style.borderLeft = '2px solid #ef4444';
  });

  // Flash message auto-dismiss
  const flash = document.querySelector('.flash-message');
  if (flash) {
    setTimeout(() => {
      flash.style.transition = 'opacity 0.5s';
      flash.style.opacity = '0';
      setTimeout(() => flash.remove(), 500);
    }, 4000);
  }
})();
