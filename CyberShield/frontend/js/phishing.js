/**
 * CYBERSHIELD – Phishing Detection Module Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  const scanForm = document.getElementById('phishing-scan-form');
  const contentInput = document.getElementById('scan-content');
  const senderGroup = document.getElementById('email-sender-group');
  const senderInput = document.getElementById('scan-sender');
  const typeSelect = document.getElementById('scan-type');
  const clearBtn = document.getElementById('btn-clear-scan');
  const resultCard = document.getElementById('scan-result-card');
  const historyTableBody = document.getElementById('scan-history-tbody');

  loadHistory();

  // Tab switching
  const tabs = document.querySelectorAll('.phishing-tab');
  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      const selectedType = tab.getAttribute('data-type');
      if (typeSelect) typeSelect.value = selectedType;

      if (senderGroup) {
        senderGroup.style.display = selectedType === 'email' ? 'block' : 'none';
      }
      if (resultCard) {
        resultCard.style.display = 'none';
      }

      if (contentInput) {
        if (selectedType === 'url') {
          contentInput.placeholder = 'Enter target website URL (e.g. https://secure-login.paypal.account-verify.com)...';
        } else if (selectedType === 'email') {
          contentInput.placeholder = 'Paste email headers (From:, Subject:) and email body text for phishing analysis...';
        } else {
          contentInput.placeholder = 'Paste SMS or instant message content (e.g. DHL package delivery fee / OTP alert)...';
        }
      }
    });
  });

  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      if (contentInput) contentInput.value = '';
      if (senderInput) senderInput.value = '';
      if (resultCard) resultCard.style.display = 'none';
    });
  }

  // Handle Form Submission
  if (scanForm) {
    scanForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const content = contentInput ? contentInput.value.trim() : '';
      const type = typeSelect ? typeSelect.value : 'url';
      const sender = (type === 'email' && senderInput) ? senderInput.value.trim() : '';
      const scanBtn = document.getElementById('btn-analyze-content');

      if (!content) {
        CyberShieldApp.showToast('Please enter content to inspect.', 'error');
        return;
      }

      if (scanBtn) {
        scanBtn.disabled = true;
        scanBtn.textContent = 'Analyzing Threat Vectors...';
      }

      try {
        const result = await CyberShieldApp.apiFetch('/api/phishing/analyze', {
          method: 'POST',
          body: JSON.stringify({ content, type, sender })
        });

        renderResult(result);
        CyberShieldApp.showToast('Threat analysis completed and saved.', 'success');
        loadHistory();
      } catch (err) {
        CyberShieldApp.showToast(err.message || 'Scan failed.', 'error');
      } finally {
        if (scanBtn) {
          scanBtn.disabled = false;
          scanBtn.textContent = 'Analyze Content';
        }
      }
    });
  }

  function renderResult(res) {
    if (!resultCard) return;
    resultCard.style.display = 'block';

    const scoreEl = document.getElementById('result-score');
    const classBadgeEl = document.getElementById('result-badge');
    const httpsBadgeEl = document.getElementById('result-https-badge');
    const targetEl = document.getElementById('result-target');
    const warningsList = document.getElementById('result-warnings');
    const recommendationsList = document.getElementById('result-recommendations');
    const disclaimerEl = document.getElementById('result-disclaimer');
    const senderPanel = document.getElementById('result-sender-panel');
    const senderText = document.getElementById('result-sender-text');
    const linksPanel = document.getElementById('result-links-panel');
    const linksList = document.getElementById('result-links-list');
    const breakdownPanel = document.getElementById('result-breakdown-panel');
    const breakdownList = document.getElementById('result-breakdown-list');

    if (scoreEl) {
      scoreEl.textContent = res.risk_score;
      if (res.risk_score >= 71) scoreEl.style.color = 'var(--accent-danger)';
      else if (res.risk_score >= 31) scoreEl.style.color = 'var(--accent-warning)';
      else scoreEl.style.color = 'var(--accent-safe)';
    }

    if (httpsBadgeEl) {
      if (res.submitted_content_type === 'url' && res.live_scan) {
        httpsBadgeEl.style.display = 'inline-block';
        if (res.live_scan.uses_https) {
          httpsBadgeEl.className = 'badge badge-safe';
          httpsBadgeEl.textContent = 'HTTPS PRESENT';
        } else {
          httpsBadgeEl.className = 'badge badge-suspicious';
          httpsBadgeEl.textContent = 'NO HTTPS (HTTP)';
        }
      } else {
        httpsBadgeEl.style.display = 'none';
      }
    }

    if (classBadgeEl) {
      classBadgeEl.className = 'badge';
      if (res.classification === 'high_risk') {
        classBadgeEl.classList.add('badge-high-risk');
        classBadgeEl.textContent = 'HIGH RISK THREAT';
      } else if (res.classification === 'suspicious') {
        classBadgeEl.classList.add('badge-suspicious');
        classBadgeEl.textContent = 'SUSPICIOUS ANOMALY';
      } else {
        classBadgeEl.classList.add('badge-safe');
        classBadgeEl.textContent = 'LOW RISK (HEURISTIC)';
      }
    }

    if (targetEl) targetEl.textContent = res.submitted_content;
    if (disclaimerEl) disclaimerEl.textContent = res.educational_disclaimer;

    if (warningsList) {
      warningsList.innerHTML = '';
      if (!res.warning_indicators || res.warning_indicators.length === 0) {
        warningsList.innerHTML = '<li>No prominent security warning indicators triggered.</li>';
      } else {
        res.warning_indicators.forEach(w => {
          const li = document.createElement('li');
          li.textContent = w;
          warningsList.appendChild(li);
        });
      }
    }

    if (senderPanel && senderText) {
      if (res.sender_analysis) {
        senderPanel.style.display = 'block';
        senderText.textContent = res.sender_analysis;
      } else {
        senderPanel.style.display = 'none';
      }
    }

    if (linksPanel && linksList) {
      if (res.extracted_links && res.extracted_links.length > 0) {
        linksPanel.style.display = 'block';
        linksList.innerHTML = '';
        res.extracted_links.forEach(link => {
          const li = document.createElement('li');
          const bClass = link.classification === 'high_risk' ? 'badge-high-risk' : (link.classification === 'suspicious' ? 'badge-suspicious' : 'badge-safe');
          li.innerHTML = `<span class="badge ${bClass}" style="margin-right:0.5rem;">${link.risk_score}/100</span><code style="word-break:break-all;">${CyberShieldApp.escapeHtml(link.url)}</code> — <span style="color:var(--text-muted);">${CyberShieldApp.escapeHtml(link.summary)}</span>`;
          linksList.appendChild(li);
        });
      } else {
        linksPanel.style.display = 'none';
      }
    }

    if (breakdownPanel && breakdownList) {
      if (res.score_breakdown && res.score_breakdown.length > 0) {
        breakdownPanel.style.display = 'block';
        breakdownList.innerHTML = '';
        res.score_breakdown.forEach(b => {
          const li = document.createElement('li');
          li.innerHTML = `<strong style="color:${b.points > 0 ? 'var(--accent-warning)' : 'var(--accent-cyan)'};">+${b.points} pts</strong> — ${CyberShieldApp.escapeHtml(b.indicator)}`;
          breakdownList.appendChild(li);
        });
      } else {
        breakdownPanel.style.display = 'none';
      }
    }

    if (recommendationsList) {
      recommendationsList.innerHTML = '';
      if (res.security_recommendations) {
        res.security_recommendations.forEach(r => {
          const li = document.createElement('li');
          li.textContent = r;
          recommendationsList.appendChild(li);
        });
      }
    }

    resultCard.scrollIntoView({ behavior: 'smooth' });
  }

  async function loadHistory() {
    if (!historyTableBody) return;
    try {
      const data = await CyberShieldApp.apiFetch('/api/phishing/history');
      renderHistoryTable(data.scans || []);
    } catch (err) {
      console.warn('Failed to load scan history:', err);
      historyTableBody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding: 1.5rem; color: var(--accent-danger);">Unable to load scan history from backend.</td></tr>';
    }
  }

  function renderHistoryTable(scans) {
    historyTableBody.innerHTML = '';
    if (scans.length === 0) {
      historyTableBody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding: 1.5rem; color: var(--text-muted);">No scan logs found.</td></tr>';
      return;
    }

    scans.forEach(s => {
      const tr = document.createElement('tr');
      const badgeClass = s.classification === 'high_risk' ? 'badge-high-risk' : (s.classification === 'suspicious' ? 'badge-suspicious' : 'badge-safe');

      tr.innerHTML = `
        <td>#${s.scan_id}</td>
        <td><span class="badge badge-cyan">${CyberShieldApp.escapeHtml(s.submitted_content_type.toUpperCase())}</span></td>
        <td style="max-width: 260px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" title="${CyberShieldApp.escapeHtml(s.submitted_content)}">
          ${CyberShieldApp.escapeHtml(s.submitted_content)}
        </td>
        <td><strong>${s.risk_score}</strong>/100</td>
        <td><span class="badge ${badgeClass}">${CyberShieldApp.escapeHtml(s.classification.replace('_', ' ').toUpperCase())}</span></td>
        <td style="font-size: 0.78rem; color: var(--text-muted); white-space: nowrap;">${CyberShieldApp.escapeHtml(s.scan_date || '-')}</td>
        <td>
          <button class="btn btn-secondary btn-sm delete-scan-btn" data-id="${s.scan_id}">Delete</button>
        </td>
      `;
      historyTableBody.appendChild(tr);
    });

    document.querySelectorAll('.delete-scan-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        const id = btn.getAttribute('data-id');
        if (confirm('Delete this scan entry from audit history?')) {
          try {
            await CyberShieldApp.apiFetch(`/api/phishing/history/${id}`, { method: 'DELETE' });
            CyberShieldApp.showToast('Scan history deleted.', 'info');
            loadHistory();
          } catch (err) {
            CyberShieldApp.showToast('Failed to delete scan.', 'error');
          }
        }
      });
    });
  }
});
