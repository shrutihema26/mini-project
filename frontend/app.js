// ============ State ============
let currentUser = null;
let currentFolder = 'inbox';
let currentEmail = null;
let emails = [];

// ============ DOM Elements ============
const loginScreen = document.getElementById('loginScreen');
const mainApp = document.getElementById('mainApp');
const logoutBtn = document.getElementById('logoutBtn');
const userEmail = document.getElementById('userEmail');
const composeBtn = document.getElementById('composeBtn');
const closeComposeBtn = document.getElementById('closeComposeBtn');
const composeModal = document.getElementById('composeModal');
const composeForm = document.getElementById('composeForm');
const cancelBtn = document.getElementById('cancelBtn');
const draftBtn = document.getElementById('draftBtn');
const emailList = document.getElementById('emailList');
const emailViewer = document.getElementById('emailViewer');
const emptyState = document.getElementById('emptyState');
const backBtn = document.getElementById('backBtn');
const deleteBtn = document.getElementById('deleteBtn');
const starBtn = document.getElementById('starBtn');
const replyBtn = document.getElementById('replyBtn');
const searchInput = document.getElementById('searchInput');
const folderBtns = document.querySelectorAll('.folder-btn');
const googleSignInBtn = document.getElementById('googleSignInBtn');
const refreshBtn = document.getElementById('refreshBtn');
const userAvatar = document.getElementById('userAvatar');
const userMenu = document.getElementById('userMenu');
const userDropdown = document.getElementById('userDropdown');
const toast = document.getElementById('toast');
const toastMessage = document.getElementById('toastMessage');
const emailListContainer = document.getElementById('emailListContainer');
const loadingSpinner = document.getElementById('loadingSpinner');

// Avatar color palette
const avatarColors = ['#1a73e8','#ea4335','#34a853','#fbbc04','#ff6d01','#46bdc6','#7b1fa2','#c2185b'];
function getAvatarColor(name) {
  let hash = 0;
  for (let i = 0; i < (name || '').length; i++) hash = name.charCodeAt(i) + ((hash << 5) - hash);
  return avatarColors[Math.abs(hash) % avatarColors.length];
}
function getInitial(name) {
  if (!name) return '?';
  const clean = name.replace(/<.*?>/g, '').replace(/"/g, '').trim();
  return (clean[0] || '?').toUpperCase();
}

// ============ Toast ============
function showToast(msg, type = 'success') {
  const icon = toast.querySelector('.toast-icon');
  if (type === 'error') {
    icon.textContent = 'error';
    icon.style.color = '#f28b82';
  } else {
    icon.textContent = 'check_circle';
    icon.style.color = '#81c995';
  }
  toastMessage.textContent = msg;
  toast.classList.remove('hidden');
  toast.classList.add('show');
  setTimeout(() => {
    toast.classList.remove('show');
    setTimeout(() => toast.classList.add('hidden'), 300);
  }, 3000);
}

// ============ Init ============
document.addEventListener('DOMContentLoaded', () => {
  if (googleSignInBtn) googleSignInBtn.addEventListener('click', handleGoogleSignIn);
  logoutBtn.addEventListener('click', handleLogout);
  composeBtn.addEventListener('click', openCompose);
  closeComposeBtn.addEventListener('click', closeCompose);
  cancelBtn.addEventListener('click', closeCompose);
  composeForm.addEventListener('submit', handleSendEmail);
  draftBtn.addEventListener('click', handleSaveDraft);
  backBtn.addEventListener('click', backToList);
  deleteBtn.addEventListener('click', handleDeleteEmail);
  starBtn.addEventListener('click', handleToggleStar);
  if (replyBtn) replyBtn.addEventListener('click', handleReply);
  searchInput.addEventListener('input', handleSearch);
  if (refreshBtn) refreshBtn.addEventListener('click', () => loadEmails());
  const refreshBtn2 = document.getElementById('refreshBtn2');
  if (refreshBtn2) refreshBtn2.addEventListener('click', () => loadEmails());

  // Bind ALL folder buttons (including dynamically added ones)
  document.querySelectorAll('.folder-btn:not(.more-toggle)').forEach(btn => {
    btn.addEventListener('click', handleFolderChange);
  });

  // More toggle in sidebar
  const moreToggle = document.getElementById('moreToggle');
  const moreFolders = document.getElementById('moreFolders');
  if (moreToggle && moreFolders) {
    moreToggle.addEventListener('click', () => {
      moreFolders.classList.toggle('hidden');
      moreToggle.classList.toggle('expanded');
    });
  }

  // Forward button
  const forwardBtn = document.getElementById('forwardBtn');
  if (forwardBtn) forwardBtn.addEventListener('click', handleForward);

  // User menu toggle
  if (userAvatar) {
    userAvatar.addEventListener('click', (e) => {
      e.stopPropagation();
      userDropdown.classList.toggle('hidden');
    });
  }
  document.addEventListener('click', () => {
    if (userDropdown) userDropdown.classList.add('hidden');
  });

  // Check saved session
  const savedUser = localStorage.getItem('currentUser');
  if (savedUser) {
    currentUser = JSON.parse(savedUser);
    showMainApp();
    loadEmails();
  }

  checkOAuthCallback();
});

// ============ OAuth ============
function checkOAuthCallback() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token');
  const userStr = params.get('user');
  const emailCount = params.get('emailCount');
  const errorMsg = params.get('error');

  if (errorMsg) {
    window.history.replaceState({}, document.title, '/');
    showLoginMessage('Google Sign-In error: ' + errorMsg, 'error');
    return;
  }

  if (token && userStr) {
    try {
      const user = JSON.parse(userStr);
      currentUser = user;
      localStorage.setItem('currentUser', JSON.stringify(currentUser));
      localStorage.setItem('jwtToken', token);
      window.history.replaceState({}, document.title, '/');
      showMainApp();
      loadEmails();
      showToast(`Welcome, ${user.name}! Loaded ${emailCount || '?'} emails`);
    } catch (e) {
      console.error('Error processing OAuth callback:', e);
    }
  }
}

async function handleGoogleSignIn() {
  try {
    showLoginMessage('Redirecting to Google Sign-In...', 'info');
    const response = await fetch('/api/auth/google-url');
    if (!response.ok) throw new Error(`Failed to get sign-in URL (${response.status})`);
    const data = await response.json();
    if (!data.url) {
      showLoginMessage('Google Sign-In not configured: ' + (data.error || 'No URL'), 'error');
      return;
    }
    window.location.href = data.url;
  } catch (error) {
    showLoginMessage('Sign-in error: ' + error.message, 'error');
  }
}

function showLoginMessage(message, type) {
  const el = document.getElementById('loginMessage');
  el.textContent = message;
  el.className = `login-message ${type}`;
  el.classList.remove('hidden');
  if (type === 'error') setTimeout(() => el.classList.add('hidden'), 4000);
}

// ============ Auth ============
async function handleLogout() {
  try { await fetch('/api/logout', { method: 'POST' }); } catch (e) {}
  localStorage.removeItem('currentUser');
  localStorage.removeItem('jwtToken');
  currentUser = null;
  currentEmail = null;
  showLoginScreen();
}

function showLoginScreen() {
  loginScreen.classList.remove('hidden');
  mainApp.classList.add('hidden');
}

function showMainApp() {
  loginScreen.classList.add('hidden');
  mainApp.classList.remove('hidden');

  // Set user info
  if (userEmail) userEmail.textContent = currentUser.email;
  const initial = getInitial(currentUser.name || currentUser.email);
  if (userAvatar) userAvatar.textContent = initial;

  const dropdownAvatar = document.getElementById('dropdownAvatar');
  const dropdownName = document.getElementById('dropdownName');
  const dropdownEmail = document.getElementById('dropdownEmail');
  if (dropdownAvatar) dropdownAvatar.textContent = initial;
  if (dropdownName) dropdownName.textContent = currentUser.name || '';
  if (dropdownEmail) dropdownEmail.textContent = currentUser.email || '';

  showEmailList();
}

function showEmailList() {
  emailListContainer.classList.remove('hidden');
  emailViewer.classList.add('hidden');
}

function showEmailViewer() {
  emailListContainer.classList.add('hidden');
  emailViewer.classList.remove('hidden');
}

// ============ Load Emails ============
async function loadEmails() {
  try {
    // Show loading spinner
    if (loadingSpinner) loadingSpinner.classList.remove('hidden');
    emailList.innerHTML = '';
    emptyState.classList.add('hidden');

    const jwtToken = localStorage.getItem('jwtToken');
    const headers = {};
    if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;

    const response = await fetch(`/api/emails/${currentFolder}`, { headers });
    if (response.status === 401) { showLoginScreen(); return; }
    const data = await response.json();
    emails = Array.isArray(data) ? data : [];

    // Hide loading spinner
    if (loadingSpinner) loadingSpinner.classList.add('hidden');

    renderEmailList();
    updateUnreadCount();
    showEmailList();

    // Update folder title in sidebar (active button shows which folder)
    const countEl = document.getElementById('emailCount');
    if (countEl) {
      const total = emails.length;
      countEl.textContent = total > 0 ? `1–${Math.min(total, 50)} of ${total}` : '';
    }

  } catch (error) {
    console.error('Error loading emails:', error);
    if (loadingSpinner) loadingSpinner.classList.add('hidden');
  }
}

// ============ Render Email List ============
function renderEmailList() {
  emailList.innerHTML = '';

  if (emails.length === 0) {
    emptyState.classList.remove('hidden');
    return;
  }
  emptyState.classList.add('hidden');

  emails.forEach(email => {
    const isUnread = email.unread || email.read === false;
    const div = document.createElement('div');
    div.className = `email-item${isUnread ? ' unread' : ''}${email.id === currentEmail?.id ? ' selected' : ''}`;

    const fromName = (email.from || '').replace(/<.*?>/g, '').replace(/"/g, '').trim() || 'Unknown';
    const subject = email.subject || '(No Subject)';
    const snippet = email.preview || email.snippet || (email.body ? email.body.substring(0, 120) : '');

    div.innerHTML = `
      <input type="checkbox" class="email-item-checkbox" onclick="event.stopPropagation()">
      <span class="material-icons-outlined email-item-star${email.starred ? ' starred' : ''}" data-id="${email.id}">${email.starred ? 'star' : 'star_border'}</span>
      <span class="email-item-from">${fromName}</span>
      <div class="email-item-content">
        <span class="email-item-subject">${subject}</span>
        <span class="email-item-separator"> - </span>
        <span class="email-item-snippet">${snippet}</span>
      </div>
      <span class="scam-list-badge hidden" data-email-id="${email.id}" title="Scam warning"></span>
      <span class="email-item-date">${formatDate(email.date)}</span>
      <div class="email-item-hover-actions">
        <button class="hover-action-btn" title="Archive" data-action="archive"><span class="material-icons-outlined">archive</span></button>
        <button class="hover-action-btn" title="Delete" data-action="delete"><span class="material-icons-outlined">delete</span></button>
        <button class="hover-action-btn" title="Mark as read" data-action="read"><span class="material-icons-outlined">drafts</span></button>
        <button class="hover-action-btn" title="Snooze" data-action="snooze"><span class="material-icons-outlined">schedule</span></button>
      </div>
    `;

    // Star click
    const starEl = div.querySelector('.email-item-star');
    starEl.addEventListener('click', async (e) => {
      e.stopPropagation();
      try {
        const res = await fetch(`/api/email/${email.id}/star`, { method: 'PUT' });
        const data = await res.json();
        email.starred = data.starred;
        starEl.textContent = email.starred ? 'star' : 'star_border';
        starEl.classList.toggle('starred', email.starred);
        showToast(email.starred ? 'Starred' : 'Unstarred');
      } catch (err) { console.error(err); }
    });

    // Hover action buttons
    div.querySelectorAll('.hover-action-btn').forEach(btn => {
      btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const action = btn.dataset.action;
        if (action === 'delete') {
          handleQuickDelete(email.id);
        } else if (action === 'archive') {
          showToast('Archived');
        } else if (action === 'read') {
          showToast('Marked as read');
        } else if (action === 'snooze') {
          showToast('Snoozed');
        }
      });
    });

    div.addEventListener('click', () => openEmail(email.id));
    emailList.appendChild(div);
  });

  // Scan visible emails for scam badges in background
  scanVisibleEmails(emails);
}

// ============ Open Email ============
async function openEmail(id) {
  try {
    const jwtToken = localStorage.getItem('jwtToken');
    const headers = {};
    if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;

    const response = await fetch(`/api/email/${id}`, { headers });
    currentEmail = await response.json();

    document.getElementById('emailSubject').textContent = currentEmail.subject || '(No Subject)';
    document.getElementById('emailFrom').textContent = currentEmail.from || '';
    document.getElementById('emailTo').textContent = currentEmail.to || '';
    document.getElementById('emailDate').textContent = formatDate(currentEmail.date);

    // Sender avatar
    const fromName = (currentEmail.from || '').replace(/<.*?>/g, '').replace(/"/g, '').trim();
    const senderAvatarEl = document.getElementById('senderAvatar');
    if (senderAvatarEl) {
      senderAvatarEl.textContent = getInitial(fromName);
      senderAvatarEl.style.background = getAvatarColor(fromName);
    }

    // Body
    const emailBodyEl = document.getElementById('emailBody');
    if (currentEmail.bodyHtml) {
      emailBodyEl.innerHTML = currentEmail.bodyHtml;
    } else {
      emailBodyEl.textContent = currentEmail.body;
    }

    // Star button
    const starIcon = starBtn.querySelector('.material-icons-outlined');
    if (starIcon) {
      starIcon.textContent = currentEmail.starred ? 'star' : 'star_border';
      starIcon.style.color = currentEmail.starred ? '#f4b400' : '';
    }

    showEmailViewer();
    renderEmailList();

    // Run scam detection in background
    scanEmailForScam(currentEmail.id);
  } catch (error) {
    console.error('Error loading email:', error);
  }
}

// ============ Scam Detection ============
const scamCache = {};

async function scanEmailForScam(emailId) {
  const banner = document.getElementById('scamBanner');
  const scamIcon = document.getElementById('scamIcon');
  const scamLevel = document.getElementById('scamLevel');
  const scamScoreBadge = document.getElementById('scamScoreBadge');
  const scamSummary = document.getElementById('scamSummary');
  const scamDetails = document.getElementById('scamDetails');
  const scamIndicators = document.getElementById('scamIndicators');
  const scamRecommendations = document.getElementById('scamRecommendations');
  const scamToggleBtn = document.getElementById('scamToggleBtn');

  // Reset state
  banner.classList.add('hidden');
  scamDetails.classList.add('hidden');
  banner.className = 'scam-banner hidden';

  try {
    // Check cache first
    let result = scamCache[emailId];
    if (!result) {
      const jwtToken = localStorage.getItem('jwtToken');
      const headers = {};
      if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;

      const res = await fetch(`/api/email/${emailId}/scan`, { headers });
      result = await res.json();
      scamCache[emailId] = result;
    }

    // Only show banner if there are indicators
    if (result.level === 'safe') {
      banner.classList.add('hidden');
      return;
    }

    // Show banner
    banner.classList.remove('hidden');
    banner.classList.add(`scam-${result.level}`);

    // Set icon
    const iconMap = {
      low: 'info',
      medium: 'warning',
      high: 'gpp_maybe',
      critical: 'gpp_bad'
    };
    scamIcon.textContent = iconMap[result.level] || 'shield';

    // Set level text
    const levelText = {
      low: 'Low Risk',
      medium: 'Suspicious',
      high: 'High Risk',
      critical: 'Likely Scam'
    };
    scamLevel.textContent = levelText[result.level] || result.level;
    scamScoreBadge.textContent = `Score: ${result.score}/100`;

    // Summary
    scamSummary.textContent = result.summary;

    // Indicators
    scamIndicators.innerHTML = result.indicators.map(ind => `
      <div class="scam-indicator scam-indicator-${ind.severity}">
        <span class="material-icons-outlined">${ind.icon}</span>
        <div>
          <strong>${ind.category}</strong>
          <p>${ind.detail}</p>
        </div>
      </div>
    `).join('');

    // Recommendations
    if (result.recommendations.length > 0) {
      scamRecommendations.innerHTML = `
        <h4><span class="material-icons-outlined">tips_and_updates</span> Recommendations</h4>
        <ul>${result.recommendations.map(r => `<li>${r}</li>`).join('')}</ul>
      `;
    } else {
      scamRecommendations.innerHTML = '';
    }

    // Toggle details button
    scamToggleBtn.onclick = () => {
      scamDetails.classList.toggle('hidden');
      const icon = scamToggleBtn.querySelector('.material-icons-outlined');
      icon.textContent = scamDetails.classList.contains('hidden') ? 'expand_more' : 'expand_less';
    };

    // Also update list badge
    updateListBadge(emailId, result);

  } catch (err) {
    console.error('Scam scan error:', err);
  }
}

function updateListBadge(emailId, result) {
  const badge = document.querySelector(`.scam-list-badge[data-email-id="${emailId}"]`);
  if (badge && result.level !== 'safe') {
    badge.classList.remove('hidden');
    const icons = { low: '🔵', medium: '🟡', high: '🟠', critical: '🔴' };
    const labels = { low: 'Low risk', medium: 'Suspicious', high: 'High risk', critical: 'Scam' };
    badge.textContent = icons[result.level] || '';
    badge.title = `${labels[result.level]}: Score ${result.score}/100`;
    badge.classList.add(`scam-badge-${result.level}`);
  }
}

// Background scan visible emails for list badges
async function scanVisibleEmails(emails) {
  const jwtToken = localStorage.getItem('jwtToken');
  const headers = {};
  if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;

  for (const email of emails.slice(0, 50)) {
    if (scamCache[email.id]) {
      updateListBadge(email.id, scamCache[email.id]);
      continue;
    }
    try {
      const res = await fetch(`/api/email/${email.id}/scan`, { headers });
      const result = await res.json();
      scamCache[email.id] = result;
      updateListBadge(email.id, result);
    } catch (err) { /* silent */ }
  }
}

// ============ Back to List ============
function backToList() {
  currentEmail = null;
  showEmailList();
  renderEmailList();
}

// ============ Delete Email ============
async function handleDeleteEmail() {
  if (!currentEmail) return;
  try {
    const jwtToken = localStorage.getItem('jwtToken');
    const headers = {};
    if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;

    const response = await fetch(`/api/email/${currentEmail.id}`, { method: 'DELETE', headers });
    if (response.ok) {
      showToast('Moved to trash');
      backToList();
      loadEmails();
    } else {
      showToast('Failed to delete', 'error');
    }
  } catch (error) {
    console.error('Error deleting email:', error);
    showToast('Delete failed', 'error');
  }
}

// ============ Toggle Star ============
async function handleToggleStar() {
  if (!currentEmail) return;
  try {
    const response = await fetch(`/api/email/${currentEmail.id}/star`, { method: 'PUT' });
    const data = await response.json();
    currentEmail.starred = data.starred;
    const starIcon = starBtn.querySelector('.material-icons-outlined');
    if (starIcon) {
      starIcon.textContent = currentEmail.starred ? 'star' : 'star_border';
      starIcon.style.color = currentEmail.starred ? '#f4b400' : '';
    }
    showToast(currentEmail.starred ? 'Starred' : 'Unstarred');
  } catch (error) {
    console.error('Error toggling star:', error);
  }
}

// ============ Reply ============
function handleReply() {
  if (!currentEmail) return;
  openCompose();
  document.getElementById('composeTo').value = currentEmail.from || '';
  document.getElementById('composeSubject').value = 'Re: ' + (currentEmail.subject || '');
  document.getElementById('composeBody').value = `\n\n--- Original Message ---\nFrom: ${currentEmail.from}\nDate: ${formatDate(currentEmail.date)}\n\n${currentEmail.body || ''}`;
}

// ============ Compose ============
function openCompose() {
  composeForm.reset();
  composeModal.classList.remove('hidden');
}

function closeCompose() {
  composeModal.classList.add('hidden');
}

async function handleSendEmail(e) {
  e.preventDefault();
  const to = document.getElementById('composeTo').value;
  const subject = document.getElementById('composeSubject').value;
  const body = document.getElementById('composeBody').value;

  const sendBtn = composeForm.querySelector('.send-btn');
  sendBtn.disabled = true;
  const orig = sendBtn.innerHTML;
  sendBtn.innerHTML = '<span class="material-icons-outlined" style="animation:spin 1s linear infinite">refresh</span> Sending...';

  try {
    const response = await fetch('/api/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to, subject, body })
    });
    const data = await response.json();
    if (response.ok && data.success) {
      showToast('Email sent successfully!');
      closeCompose();
      if (currentFolder === 'sent') loadEmails();
    } else {
      showToast('Failed to send: ' + (data.error || 'Unknown error'), 'error');
    }
  } catch (error) {
    showToast('Send failed: ' + error.message, 'error');
  } finally {
    sendBtn.disabled = false;
    sendBtn.innerHTML = orig;
  }
}

async function handleSaveDraft() {
  const to = document.getElementById('composeTo').value;
  const subject = document.getElementById('composeSubject').value;
  const body = document.getElementById('composeBody').value;
  if (!to && !subject && !body) { showToast('Draft is empty', 'error'); return; }
  try {
    const response = await fetch('/api/draft', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ to, subject, body })
    });
    if (response.ok) {
      showToast('Draft saved');
      closeCompose();
      if (currentFolder === 'drafts') loadEmails();
    }
  } catch (error) {
    showToast('Failed to save draft', 'error');
  }
}

// ============ Folder Change ============
function handleFolderChange(e) {
  const btn = e.target.closest('.folder-btn');
  if (!btn || btn.classList.contains('more-toggle')) return;
  document.querySelectorAll('.folder-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  currentFolder = btn.dataset.folder;
  currentEmail = null;
  showEmailList();
  loadEmails();
}

// ============ Search ============
async function handleSearch() {
  const query = searchInput.value.trim();
  if (!query) { loadEmails(); return; }
  try {
    const response = await fetch(`/api/search?q=${encodeURIComponent(query)}`);
    emails = await response.json();
    renderEmailList();
  } catch (error) {
    console.error('Error searching:', error);
  }
}

// ============ Unread Count ============
function updateUnreadCount() {
  const unread = emails.filter(e => e.unread || e.read === false).length;
  const badge = document.getElementById('inboxBadge');
  if (badge && currentFolder === 'inbox') {
    badge.textContent = unread > 0 ? unread : '';
  }
}

// ============ Format Date (Gmail-style) ============
function formatDate(dateString) {
  const date = new Date(dateString);
  const now = new Date();
  const isToday = date.toDateString() === now.toDateString();
  const yesterday = new Date(now);
  yesterday.setDate(yesterday.getDate() - 1);
  const isYesterday = date.toDateString() === yesterday.toDateString();
  const isThisYear = date.getFullYear() === now.getFullYear();

  if (isToday) {
    return date.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', hour12: true });
  }
  if (isYesterday) {
    return 'Yesterday';
  }
  if (isThisYear) {
    return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
  }
  return date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
}

// ============ Quick Delete from list ============
async function handleQuickDelete(emailId) {
  try {
    const jwtToken = localStorage.getItem('jwtToken');
    const headers = {};
    if (jwtToken) headers['Authorization'] = `Bearer ${jwtToken}`;
    const response = await fetch(`/api/email/${emailId}`, { method: 'DELETE', headers });
    if (response.ok) {
      showToast('Moved to trash');
      loadEmails();
    } else {
      showToast('Failed to delete', 'error');
    }
  } catch (error) {
    showToast('Delete failed', 'error');
  }
}

// ============ Forward ============
function handleForward() {
  if (!currentEmail) return;
  openCompose();
  document.getElementById('composeSubject').value = 'Fwd: ' + (currentEmail.subject || '');
  document.getElementById('composeBody').value = `\n\n---------- Forwarded message ----------\nFrom: ${currentEmail.from}\nDate: ${formatDate(currentEmail.date)}\nSubject: ${currentEmail.subject || ''}\nTo: ${currentEmail.to || ''}\n\n${currentEmail.body || ''}`;
}

