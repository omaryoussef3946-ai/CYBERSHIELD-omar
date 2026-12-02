/**
 * CYBERSHIELD – Classical Cryptography Lab Controller
 * Supports 6 Sections:
 *   1. Caesar Cipher
 *   2. Monoalphabetic (Simple Substitution) Cipher
 *   3. Playfair Cipher (with 5x5 key matrix & pair inspection)
 *   4. Zigzag (Rail Fence) Cipher (with visual rail grid)
 *   5. Vigenere Cipher
 *   6. Educational Guide
 */

document.addEventListener('DOMContentLoaded', () => {
  const cryptoTabs = document.querySelectorAll('.crypto-nav-btn');
  const cryptoSections = document.querySelectorAll('.crypto-section');

  cryptoTabs.forEach(tab => {
    tab.addEventListener('click', () => {
      cryptoTabs.forEach(t => t.classList.remove('active'));
      cryptoSections.forEach(s => s.classList.remove('active'));
      tab.classList.add('active');
      const targetId = tab.getAttribute('data-target');
      const targetSec = document.getElementById(targetId);
      if (targetSec) targetSec.classList.add('active');
    });
  });

  function showStatus(boxId, isOk, html) {
    const box = document.getElementById(boxId);
    if (!box) return;
    box.style.display = 'block';
    box.className = isOk ? 'status-box-safe' : 'status-box-danger';
    box.innerHTML = html;
  }

  function hideStatus(boxId) {
    const box = document.getElementById(boxId);
    if (box) box.style.display = 'none';
  }

  // ==========================================================================
  // 1. CAESAR CIPHER
  // ==========================================================================
  async function runCaesar(mode) {
    const inputEl = document.getElementById('caesar-input');
    const encOutEl = document.getElementById('caesar-encrypted-out');
    const decOutEl = document.getElementById('caesar-decrypted-out');
    const shiftRaw = document.getElementById('caesar-shift').value.trim();

    if (!/^-?\d+$/.test(shiftRaw)) {
      showStatus('caesar-status-box', false, '<strong>[INVALID SHIFT KEY]</strong> Shift key must be a valid integer (e.g. 3 or -3).');
      CyberShieldApp.showToast('Shift key must be a valid integer.', 'error');
      return;
    }

    const text = (mode === 'decrypt')
      ? (encOutEl.value || inputEl.value)
      : inputEl.value;

    if (!text) {
      showStatus('caesar-status-box', false, '<strong>[INPUT ERROR]</strong> Please enter text to process.');
      CyberShieldApp.showToast('Input text cannot be empty.', 'error');
      return;
    }

    const shift = parseInt(shiftRaw, 10);
    try {
      const res = await CyberShieldApp.apiFetch('/api/crypto/classical/caesar', {
        method: 'POST',
        body: JSON.stringify({ mode, text, shift })
      });
      if (mode === 'encrypt') {
        encOutEl.value = res.result;
        decOutEl.value = '';
      } else {
        decOutEl.value = res.result;
      }
      const eff = ((shift % 26) + 26) % 26;
      showStatus('caesar-status-box', true, `<strong>[${mode.toUpperCase()}ED]</strong> Caesar shift = ${shift} (effective mod 26: ${eff}). Case, spaces, and punctuation preserved.`);
      CyberShieldApp.showToast(`Caesar ${mode}ion complete.`, 'success');
    } catch (err) {
      showStatus('caesar-status-box', false, `<strong>[ERROR]</strong> ${CyberShieldApp.escapeHtml(err.message)}`);
      CyberShieldApp.showToast(err.message, 'error');
    }
  }

  document.getElementById('btn-caesar-encrypt')?.addEventListener('click', () => runCaesar('encrypt'));
  document.getElementById('btn-caesar-decrypt')?.addEventListener('click', () => runCaesar('decrypt'));
  document.getElementById('btn-caesar-clear')?.addEventListener('click', () => {
    document.getElementById('caesar-input').value = '';
    document.getElementById('caesar-encrypted-out').value = '';
    document.getElementById('caesar-decrypted-out').value = '';
    hideStatus('caesar-status-box');
  });
  document.getElementById('btn-caesar-copy-enc')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('caesar-encrypted-out').value, 'Caesar Encrypted Output'));
  document.getElementById('btn-caesar-copy-dec')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('caesar-decrypted-out').value, 'Caesar Decrypted Output'));

  // ==========================================================================
  // 2. MONOALPHABETIC (SIMPLE SUBSTITUTION) CIPHER
  // ==========================================================================
  const monoKeyInput = document.getElementById('mono-key');
  const monoKeyBadge = document.getElementById('mono-key-badge');

  function validateMonoKeyUi() {
    if (!monoKeyInput || !monoKeyBadge) return false;
    const raw = monoKeyInput.value.replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z]*$/.test(raw)) {
      monoKeyBadge.className = 'badge badge-high-risk';
      monoKeyBadge.textContent = 'Letters A-Z Only';
      return false;
    }
    const unique = new Set(raw.split(''));
    if (raw.length !== 26 || unique.size !== 26) {
      monoKeyBadge.className = 'badge badge-suspicious';
      monoKeyBadge.textContent = `${unique.size}/26 Unique (Len: ${raw.length})`;
      return false;
    }
    monoKeyBadge.className = 'badge badge-safe';
    monoKeyBadge.textContent = '26/26 Valid';
    return true;
  }

  if (monoKeyInput) {
    validateMonoKeyUi();
    monoKeyInput.addEventListener('input', validateMonoKeyUi);
  }

  document.getElementById('btn-mono-random-key')?.addEventListener('click', () => {
    const letters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('');
    const rand = new Uint32Array(letters.length);
    window.crypto.getRandomValues(rand);
    for (let i = letters.length - 1; i > 0; i--) {
      const j = rand[i] % (i + 1);
      [letters[i], letters[j]] = [letters[j], letters[i]];
    }
    monoKeyInput.value = letters.join('');
    validateMonoKeyUi();
    CyberShieldApp.showToast('Generated random 26-letter substitution key.', 'info');
  });

  async function runMono(mode) {
    const inputEl = document.getElementById('mono-input');
    const encOutEl = document.getElementById('mono-encrypted-out');
    const decOutEl = document.getElementById('mono-decrypted-out');
    const key_alphabet = monoKeyInput.value.trim();

    if (!validateMonoKeyUi()) {
      showStatus('mono-status-box', false, '<strong>[INVALID KEY]</strong> Substitution alphabet must contain exactly 26 unique English letters (A&ndash;Z).');
      CyberShieldApp.showToast('Invalid 26-letter substitution alphabet.', 'error');
      return;
    }

    const text = (mode === 'decrypt')
      ? (encOutEl.value || inputEl.value)
      : inputEl.value;

    if (!text) {
      showStatus('mono-status-box', false, '<strong>[INPUT ERROR]</strong> Please enter text to process.');
      CyberShieldApp.showToast('Input text cannot be empty.', 'error');
      return;
    }

    try {
      const res = await CyberShieldApp.apiFetch('/api/crypto/classical/monoalphabetic', {
        method: 'POST',
        body: JSON.stringify({ mode, text, key_alphabet })
      });
      if (mode === 'encrypt') {
        encOutEl.value = res.result;
        decOutEl.value = '';
      } else {
        decOutEl.value = res.result;
      }
      showStatus('mono-status-box', true, `<strong>[${mode.toUpperCase()}ED]</strong> Applied ${mode === 'encrypt' ? 'forward' : 'inverse'} monoalphabetic mapping.`);
      CyberShieldApp.showToast(`Monoalphabetic ${mode}ion complete.`, 'success');
    } catch (err) {
      showStatus('mono-status-box', false, `<strong>[ERROR]</strong> ${CyberShieldApp.escapeHtml(err.message)}`);
      CyberShieldApp.showToast(err.message, 'error');
    }
  }

  document.getElementById('btn-mono-encrypt')?.addEventListener('click', () => runMono('encrypt'));
  document.getElementById('btn-mono-decrypt')?.addEventListener('click', () => runMono('decrypt'));
  document.getElementById('btn-mono-clear')?.addEventListener('click', () => {
    document.getElementById('mono-input').value = '';
    document.getElementById('mono-encrypted-out').value = '';
    document.getElementById('mono-decrypted-out').value = '';
    hideStatus('mono-status-box');
  });
  document.getElementById('btn-mono-copy-enc')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('mono-encrypted-out').value, 'Encrypted Output'));
  document.getElementById('btn-mono-copy-dec')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('mono-decrypted-out').value, 'Decrypted Output'));

  // ==========================================================================
  // 3. PLAYFAIR CIPHER
  // ==========================================================================
  function renderPlayfairMatrix(matrix) {
    const grid = document.getElementById('playfair-matrix-grid');
    if (!grid || !matrix) return;
    grid.innerHTML = '';
    matrix.forEach(row => {
      row.forEach(cell => {
        const div = document.createElement('div');
        div.className = 'playfair-cell';
        div.textContent = cell;
        grid.appendChild(div);
      });
    });
  }

  function renderPlayfairPairs(pairs) {
    const container = document.getElementById('playfair-pairs-out');
    if (!container) return;
    container.innerHTML = '';
    if (!pairs || pairs.length === 0) {
      container.innerHTML = '<span style="font-size:0.8rem;color:var(--text-muted);">No digraph pairs yet.</span>';
      return;
    }
    pairs.forEach(p => {
      const span = document.createElement('span');
      span.className = 'pair-pill';
      span.textContent = p;
      container.appendChild(span);
    });
  }

  // Render initial default Playfair matrix preview
  function buildDefaultMatrixPreview(keyword) {
    const clean = (keyword || 'MONARCHY').toUpperCase().replace(/[^A-Z]/g, '').replace(/J/g, 'I');
    const seen = new Set(['J']);
    const chars = [];
    for (const c of clean + 'ABCDEFGHIKLMNOPQRSTUVWXYZ') {
      if (!seen.has(c)) {
        seen.add(c);
        chars.push(c === 'I' ? 'I/J' : c);
      }
    }
    const mat = [];
    for (let r = 0; r < 5; r++) mat.push(chars.slice(r * 5, r * 5 + 5));
    renderPlayfairMatrix(mat);
  }
  buildDefaultMatrixPreview(document.getElementById('playfair-keyword')?.value);

  async function runPlayfair(mode) {
    const kwEl = document.getElementById('playfair-keyword');
    const inputEl = document.getElementById('playfair-input');
    const encOutEl = document.getElementById('playfair-encrypted-out');
    const decOutEl = document.getElementById('playfair-decrypted-out');

    const keyword = kwEl.value.trim();
    const text = (mode === 'decrypt')
      ? (encOutEl.value.trim() || inputEl.value.trim())
      : inputEl.value;

    if (!keyword || !/^[A-Za-z\s]+$/.test(keyword)) {
      showStatus('playfair-status-box', false, '<strong>[INVALID KEYWORD]</strong> Keyword must contain only English letters (A&ndash;Z).');
      CyberShieldApp.showToast('Invalid Playfair keyword.', 'error');
      return;
    }
    if (!text) {
      showStatus('playfair-status-box', false, '<strong>[INPUT ERROR]</strong> Please enter text to process.');
      CyberShieldApp.showToast('Input text cannot be empty.', 'error');
      return;
    }

    try {
      const res = await CyberShieldApp.apiFetch('/api/crypto/classical/playfair', {
        method: 'POST',
        body: JSON.stringify({ mode, text, keyword })
      });
      renderPlayfairMatrix(res.matrix);
      renderPlayfairPairs(res.prepared_pairs);
      if (mode === 'encrypt') {
        encOutEl.value = res.result;
        decOutEl.value = '';
      } else {
        decOutEl.value = res.result;
      }
      showStatus('playfair-status-box', true, `<strong>[${mode.toUpperCase()}ED]</strong> Applied 5&times;5 Playfair rules across ${res.prepared_pairs.length} letter pair(s).`);
      CyberShieldApp.showToast(`Playfair ${mode}ion complete.`, 'success');
    } catch (err) {
      showStatus('playfair-status-box', false, `<strong>[ERROR]</strong> ${CyberShieldApp.escapeHtml(err.message)}`);
      CyberShieldApp.showToast(err.message, 'error');
    }
  }

  document.getElementById('btn-playfair-encrypt')?.addEventListener('click', () => runPlayfair('encrypt'));
  document.getElementById('btn-playfair-decrypt')?.addEventListener('click', () => runPlayfair('decrypt'));
  document.getElementById('btn-playfair-clear')?.addEventListener('click', () => {
    document.getElementById('playfair-input').value = '';
    document.getElementById('playfair-encrypted-out').value = '';
    document.getElementById('playfair-decrypted-out').value = '';
    renderPlayfairPairs([]);
    hideStatus('playfair-status-box');
  });
  document.getElementById('btn-playfair-copy-enc')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('playfair-encrypted-out').value, 'Playfair Encrypted Output'));
  document.getElementById('btn-playfair-copy-dec')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('playfair-decrypted-out').value, 'Playfair Decrypted Output'));

  // ==========================================================================
  // 4. ZIGZAG (RAIL FENCE) CIPHER
  // ==========================================================================
  function renderRailFenceVisual(rows) {
    const grid = document.getElementById('rail-visual-grid');
    if (!grid) return;
    if (!rows || rows.length === 0) {
      grid.textContent = 'No visual pattern to display.';
      return;
    }
    grid.innerHTML = '';
    rows.forEach((rowStr, idx) => {
      const rowDiv = document.createElement('div');
      rowDiv.className = 'zigzag-row';
      const label = document.createElement('span');
      label.className = 'zigzag-rail-label';
      label.textContent = `Rail ${idx + 1}:`;
      const content = document.createElement('span');
      content.textContent = rowStr.replace(/ /g, '·');
      rowDiv.appendChild(label);
      rowDiv.appendChild(content);
      grid.appendChild(rowDiv);
    });
  }

  async function runRailFence(mode) {
    const inputEl = document.getElementById('rail-input');
    const encOutEl = document.getElementById('rail-encrypted-out');
    const decOutEl = document.getElementById('rail-decrypted-out');
    const rawRails = document.getElementById('rail-count').value.trim();

    if (!/^\d+$/.test(rawRails) || parseInt(rawRails, 10) < 2 || parseInt(rawRails, 10) > 100) {
      showStatus('rail-status-box', false, '<strong>[INVALID RAILS]</strong> Number of rails must be an integer between 2 and 100.');
      CyberShieldApp.showToast('Number of rails must be >= 2.', 'error');
      return;
    }

    const rails = parseInt(rawRails, 10);
    const text = (mode === 'decrypt')
      ? (encOutEl.value || inputEl.value)
      : inputEl.value;

    if (!text) {
      showStatus('rail-status-box', false, '<strong>[INPUT ERROR]</strong> Please enter text to process.');
      CyberShieldApp.showToast('Input text cannot be empty.', 'error');
      return;
    }

    try {
      const res = await CyberShieldApp.apiFetch('/api/crypto/classical/railfence', {
        method: 'POST',
        body: JSON.stringify({ mode, text, rails })
      });
      if (mode === 'encrypt') {
        encOutEl.value = res.result;
        decOutEl.value = '';
      } else {
        decOutEl.value = res.result;
      }
      renderRailFenceVisual(res.visual_rows || []);
      showStatus('rail-status-box', true, `<strong>[${mode.toUpperCase()}ED]</strong> Rail Fence transposition with ${rails} rails completed.`);
      CyberShieldApp.showToast(`Zigzag ${mode}ion complete.`, 'success');
    } catch (err) {
      showStatus('rail-status-box', false, `<strong>[ERROR]</strong> ${CyberShieldApp.escapeHtml(err.message)}`);
      CyberShieldApp.showToast(err.message, 'error');
    }
  }

  document.getElementById('btn-rail-encrypt')?.addEventListener('click', () => runRailFence('encrypt'));
  document.getElementById('btn-rail-decrypt')?.addEventListener('click', () => runRailFence('decrypt'));
  document.getElementById('btn-rail-clear')?.addEventListener('click', () => {
    document.getElementById('rail-input').value = '';
    document.getElementById('rail-encrypted-out').value = '';
    document.getElementById('rail-decrypted-out').value = '';
    document.getElementById('rail-visual-grid').textContent = 'Click Encrypt or Decrypt to render the zigzag rail pattern...';
    hideStatus('rail-status-box');
  });
  document.getElementById('btn-rail-copy-enc')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('rail-encrypted-out').value, 'Zigzag Encrypted Output'));
  document.getElementById('btn-rail-copy-dec')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('rail-decrypted-out').value, 'Zigzag Decrypted Output'));

  // ==========================================================================
  // 5. VIGENERE CIPHER
  // ==========================================================================
  const vigKeyInput = document.getElementById('vigenere-key');
  const vigKeyBadge = document.getElementById('vigenere-key-badge');

  function validateVigenereKeyUi() {
    if (!vigKeyInput || !vigKeyBadge) return false;
    const raw = vigKeyInput.value.replace(/\s+/g, '');
    if (!raw || !/^[A-Za-z]+$/.test(raw)) {
      vigKeyBadge.className = 'badge badge-high-risk';
      vigKeyBadge.textContent = 'Letters A-Z Only';
      return false;
    }
    vigKeyBadge.className = 'badge badge-safe';
    vigKeyBadge.textContent = `Valid (${raw.length} chars)`;
    return true;
  }

  if (vigKeyInput) {
    validateVigenereKeyUi();
    vigKeyInput.addEventListener('input', validateVigenereKeyUi);
  }

  async function runVigenere(mode) {
    const inputEl = document.getElementById('vigenere-input');
    const encOutEl = document.getElementById('vigenere-encrypted-out');
    const decOutEl = document.getElementById('vigenere-decrypted-out');
    const keyword = vigKeyInput.value.trim();

    if (!validateVigenereKeyUi()) {
      showStatus('vigenere-status-box', false, '<strong>[INVALID KEYWORD]</strong> Vigen&egrave;re keyword must be non-empty and contain only English letters (A&ndash;Z).');
      CyberShieldApp.showToast('Invalid Vigenere keyword.', 'error');
      return;
    }

    const text = (mode === 'decrypt')
      ? (encOutEl.value || inputEl.value)
      : inputEl.value;

    if (!text) {
      showStatus('vigenere-status-box', false, '<strong>[INPUT ERROR]</strong> Please enter text to process.');
      CyberShieldApp.showToast('Input text cannot be empty.', 'error');
      return;
    }

    try {
      const res = await CyberShieldApp.apiFetch('/api/crypto/classical/vigenere', {
        method: 'POST',
        body: JSON.stringify({ mode, text, keyword })
      });
      if (mode === 'encrypt') {
        encOutEl.value = res.result;
        decOutEl.value = '';
      } else {
        decOutEl.value = res.result;
      }
      showStatus('vigenere-status-box', true, `<strong>[${mode.toUpperCase()}ED]</strong> Applied Vigen&egrave;re keyword <code>${CyberShieldApp.escapeHtml(res.normalized_keyword)}</code>. Case, spaces, and punctuation preserved.`);
      CyberShieldApp.showToast(`Vigenere ${mode}ion complete.`, 'success');
    } catch (err) {
      showStatus('vigenere-status-box', false, `<strong>[ERROR]</strong> ${CyberShieldApp.escapeHtml(err.message)}`);
      CyberShieldApp.showToast(err.message, 'error');
    }
  }

  document.getElementById('btn-vigenere-encrypt')?.addEventListener('click', () => runVigenere('encrypt'));
  document.getElementById('btn-vigenere-decrypt')?.addEventListener('click', () => runVigenere('decrypt'));
  document.getElementById('btn-vigenere-clear')?.addEventListener('click', () => {
    document.getElementById('vigenere-input').value = '';
    document.getElementById('vigenere-encrypted-out').value = '';
    document.getElementById('vigenere-decrypted-out').value = '';
    hideStatus('vigenere-status-box');
  });
  document.getElementById('btn-vigenere-copy-enc')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('vigenere-encrypted-out').value, 'Vigenere Encrypted Output'));
  document.getElementById('btn-vigenere-copy-dec')?.addEventListener('click', () =>
    CyberShieldApp.copyToClipboard(document.getElementById('vigenere-decrypted-out').value, 'Vigenere Decrypted Output'));
});
