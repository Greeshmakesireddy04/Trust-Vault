const state = {
  authMode: 'signin',
  activeTab: 'my-docs',
  user: null,
  documents: [],
  auditLogs: [],
  shareDoc: null,
  uploading: false,
  droppedFile: null,
};

const els = {
  authView: document.getElementById('auth-view'),
  appView: document.getElementById('app-view'),
  tabSignin: document.getElementById('tab-signin'),
  tabSignup: document.getElementById('tab-signup'),
  authForm: document.getElementById('auth-form'),
  authEmail: document.getElementById('auth-email'),
  authPassword: document.getElementById('auth-password'),
  authError: document.getElementById('auth-error'),
  authSubmit: document.getElementById('auth-submit'),
  userEmail: document.getElementById('user-email'),
  userRole: document.getElementById('user-role'),
  logoutBtn: document.getElementById('logout-btn'),
  navTabs: Array.from(document.querySelectorAll('.nav-tab')),
  panels: {
    'my-docs': document.getElementById('panel-my-docs'),
    'shared-docs': document.getElementById('panel-shared-docs'),
    audit: document.getElementById('panel-audit'),
  },
  uploadForm: document.getElementById('upload-form'),
  uploadDropzone: document.getElementById('upload-dropzone'),
  uploadDropzoneText: document.getElementById('upload-dropzone-text'),
  uploadFile: document.getElementById('upload-file'),
  uploadBtn: document.getElementById('upload-btn'),
  refreshMyDocs: document.getElementById('refresh-my-docs'),
  refreshSharedDocs: document.getElementById('refresh-shared-docs'),
  refreshAudit: document.getElementById('refresh-audit'),
  verifyAudit: document.getElementById('verify-audit'),
  auditVerifyBadge: document.getElementById('audit-verify-badge'),
  myDocsBody: document.getElementById('my-docs-body'),
  myDocsEmpty: document.getElementById('my-docs-empty'),
  sharedDocsBody: document.getElementById('shared-docs-body'),
  sharedDocsEmpty: document.getElementById('shared-docs-empty'),
  auditBody: document.getElementById('audit-body'),
  auditEmpty: document.getElementById('audit-empty'),
  shareModal: document.getElementById('share-modal'),
  shareDocName: document.getElementById('share-doc-name'),
  closeShareModal: document.getElementById('close-share-modal'),
  shareForm: document.getElementById('share-form'),
  shareEmail: document.getElementById('share-email'),
  sharePermission: document.getElementById('share-permission'),
  sharesList: document.getElementById('shares-list'),
  sharesEmpty: document.getElementById('shares-empty'),
  previewModal: document.getElementById('preview-modal'),
  previewModalTitle: document.getElementById('preview-modal-title'),
  previewPermission: document.getElementById('preview-permission'),
  previewNewTab: document.getElementById('preview-new-tab'),
  closePreviewModal: document.getElementById('close-preview-modal'),
  previewFrame: document.getElementById('preview-frame'),
  toastContainer: document.getElementById('toast-container'),
};

function showToast(message, type = 'info') {
  const node = document.createElement('div');
  node.className = `toast ${type}`;
  node.textContent = message;
  els.toastContainer.appendChild(node);
  setTimeout(() => node.remove(), 4000);
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val.toFixed(1)} ${units[idx]}`;
}

function formatLocalTime(value) {
  if (!value || typeof value !== 'string') return '-';
  // SQLite datetime('now') omits the T/Z suffix; treat it explicitly as UTC.
  const normalized = /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(value)
    ? `${value.replace(' ', 'T')}Z`
    : value;
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...options,
  });
  let data = null;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await res.json();
  }
  if (!res.ok) {
    if (res.status === 401 && state.user) {
      setSignedOut();
    }
    const msg = (data && data.error) || `Request failed (${res.status})`;
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return data;
}

function setAuthMode(mode) {
  state.authMode = mode;
  const isSignup = mode === 'signup';
  els.tabSignin.classList.toggle('active', !isSignup);
  els.tabSignup.classList.toggle('active', isSignup);
  els.tabSignin.setAttribute('aria-selected', String(!isSignup));
  els.tabSignup.setAttribute('aria-selected', String(isSignup));
  els.authSubmit.textContent = isSignup ? 'Create Account' : 'Sign In';
  els.authPassword.setAttribute(
    'autocomplete',
    isSignup ? 'new-password' : 'current-password'
  );
  els.authError.classList.add('hidden');
}

function setSignedIn(user) {
  state.user = user;
  els.userEmail.textContent = user.email;
  els.userRole.textContent = user.role;
  els.authView.classList.add('hidden');
  els.appView.classList.remove('hidden');
  switchTab(state.activeTab);
}

function setSignedOut() {
  state.user = null;
  state.documents = [];
  state.auditLogs = [];
  closeShareModal();
  closePreviewModal();
  els.appView.classList.add('hidden');
  els.authView.classList.remove('hidden');
}

function switchTab(tabName) {
  state.activeTab = tabName;
  for (const btn of els.navTabs) {
    const isActive = btn.dataset.tab === tabName;
    btn.classList.toggle('active', isActive);
    btn.classList.toggle('btn-primary', isActive);
    btn.classList.toggle('btn-secondary', !isActive);
  }
  for (const [name, panel] of Object.entries(els.panels)) {
    panel.classList.toggle('hidden', name !== tabName);
  }
  if (tabName === 'audit') {
    loadAuditLogs();
  } else {
    loadDocuments();
  }
}

function makeButton(label, className, onClick) {
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = className;
  btn.textContent = label;
  btn.addEventListener('click', onClick);
  return btn;
}

function makeBadge(text, variant = 'neutral') {
  const span = document.createElement('span');
  span.className = `badge badge-${variant}`;
  span.textContent = text;
  return span;
}

function renderDocuments() {
  const owned = state.documents.filter((d) => d.permission === 'owner');
  const shared = state.documents.filter((d) => d.permission !== 'owner');

  els.myDocsBody.textContent = '';
  els.myDocsEmpty.classList.toggle('hidden', owned.length > 0);

  for (const doc of owned) {
    const tr = document.createElement('tr');
    const cells = [
      doc.original_name,
      doc.mime_type,
      formatBytes(doc.size_bytes),
      formatLocalTime(doc.created_at),
    ];
    for (const val of cells) {
      const td = document.createElement('td');
      td.textContent = val;
      tr.appendChild(td);
    }

    const actionsTd = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'actions-cell';
    wrap.appendChild(makeButton('View', 'btn btn-secondary btn-sm', () => viewDocument(doc)));
    wrap.appendChild(makeButton('Download', 'btn btn-secondary btn-sm', () => downloadDocument(doc)));
    wrap.appendChild(makeButton('Share / Revoke', 'btn btn-primary btn-sm', () => openShareModal(doc)));
    wrap.appendChild(makeButton('Delete', 'btn btn-danger btn-sm', () => deleteDocument(doc)));
    actionsTd.appendChild(wrap);
    tr.appendChild(actionsTd);
    els.myDocsBody.appendChild(tr);
  }

  els.sharedDocsBody.textContent = '';
  els.sharedDocsEmpty.classList.toggle('hidden', shared.length > 0);

  for (const doc of shared) {
    const tr = document.createElement('tr');

    const nameTd = document.createElement('td');
    nameTd.textContent = doc.original_name;
    tr.appendChild(nameTd);

    const ownerTd = document.createElement('td');
    ownerTd.textContent = doc.owner_email || `User #${doc.owner_id}`;
    tr.appendChild(ownerTd);

    const permTd = document.createElement('td');
    permTd.appendChild(
      makeBadge(doc.permission, doc.permission === 'download' ? 'download' : 'view')
    );
    tr.appendChild(permTd);

    const sizeTd = document.createElement('td');
    sizeTd.textContent = formatBytes(doc.size_bytes);
    tr.appendChild(sizeTd);

    const actionsTd = document.createElement('td');
    const wrap = document.createElement('div');
    wrap.className = 'actions-cell';
    wrap.appendChild(makeButton('View', 'btn btn-secondary btn-sm', () => viewDocument(doc)));
    // Hide Download in UI for view-only shares; server enforces G3 independently.
    if (doc.permission === 'download') {
      wrap.appendChild(makeButton('Download', 'btn btn-primary btn-sm', () => downloadDocument(doc)));
    }
    actionsTd.appendChild(wrap);
    tr.appendChild(actionsTd);
    els.sharedDocsBody.appendChild(tr);
  }
}

function renderAuditLogs() {
  els.auditBody.textContent = '';
  els.auditEmpty.classList.toggle('hidden', state.auditLogs.length > 0);

  for (const log of state.auditLogs) {
    const tr = document.createElement('tr');

    const timeTd = document.createElement('td');
    timeTd.textContent = formatLocalTime(log.created_at);
    tr.appendChild(timeTd);

    const actionTd = document.createElement('td');
    let variant = 'neutral';
    if (log.action === 'access.denied' || log.action === 'auth.login_failed') {
      variant = 'danger';
    } else if (log.action.startsWith('share.')) {
      variant = 'view';
    } else if (log.action.startsWith('document.')) {
      variant = 'download';
    }
    actionTd.appendChild(makeBadge(log.action, variant));
    tr.appendChild(actionTd);

    const actorTd = document.createElement('td');
    actorTd.textContent = log.actor_email || '-';
    tr.appendChild(actorTd);

    const docTd = document.createElement('td');
    docTd.textContent = log.document_name || (log.document_id ? `#${log.document_id}` : '-');
    tr.appendChild(docTd);

    const targetTd = document.createElement('td');
    targetTd.textContent = log.target_email || '-';
    tr.appendChild(targetTd);

    const detailsTd = document.createElement('td');
    detailsTd.textContent = log.details || '-';
    tr.appendChild(detailsTd);

    els.auditBody.appendChild(tr);
  }
}

async function loadDocuments() {
  try {
    const data = await apiJson('/api/documents');
    state.documents = data.documents || [];
    renderDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function loadAuditLogs() {
  try {
    const data = await apiJson('/api/audit');
    state.auditLogs = data.logs || [];
    renderAuditLogs();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function verifyAuditTrail() {
  try {
    const result = await apiJson('/api/audit/verify');
    els.auditVerifyBadge.classList.remove('hidden', 'badge-download', 'badge-danger', 'badge-neutral');
    if (result.valid) {
      els.auditVerifyBadge.classList.add('badge-download');
      els.auditVerifyBadge.textContent = `Chain valid (${result.checkedCount} entries)`;
      showToast(`Audit chain verified (${result.checkedCount} entries).`, 'success');
    } else {
      els.auditVerifyBadge.classList.add('badge-danger');
      els.auditVerifyBadge.textContent = `Tampered at #${result.brokenAtId}`;
      showToast(`Audit chain broken at #${result.brokenAtId}: ${result.reason}`, 'error');
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function viewDocument(doc) {
  try {
    // Re-check live metadata first so immediate revocations show a clear 403 alert.
    const meta = await apiJson(`/api/documents/${doc.id}`);
    const viewUrl = `/api/documents/${doc.id}/view`;
    els.previewModalTitle.textContent = meta.document.original_name;
    els.previewPermission.textContent = meta.document.permission;
    els.previewNewTab.href = viewUrl;
    els.previewFrame.src = viewUrl;
    els.previewModal.classList.remove('hidden');
  } catch (err) {
    showToast(err.message, 'error');
    if (err.status === 403 || err.status === 404) {
      loadDocuments();
    }
  }
}

async function downloadDocument(doc) {
  try {
    const res = await fetch(`/api/documents/${doc.id}/download`, {
      credentials: 'same-origin',
    });
    if (!res.ok) {
      let msg = `Download blocked (${res.status})`;
      try {
        const data = await res.json();
        if (data && data.error) msg = data.error;
      } catch (_ignored) {}
      if (res.status === 403 || res.status === 404) {
        loadDocuments();
      }
      throw new Error(msg);
    }

    const blob = await res.blob();
    const blobUrl = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = blobUrl;
    link.download = doc.original_name || 'download';
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function deleteDocument(doc) {
  if (!window.confirm(`Delete "${doc.original_name}" permanently?`)) {
    return;
  }
  try {
    await apiJson(`/api/documents/${doc.id}`, { method: 'DELETE' });
    showToast(`Deleted "${doc.original_name}".`, 'success');
    await loadDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  }
}

async function openShareModal(doc) {
  state.shareDoc = doc;
  els.shareDocName.textContent = doc.original_name;
  els.shareEmail.value = '';
  els.sharePermission.value = 'view';
  els.shareModal.classList.remove('hidden');
  await refreshSharesList();
}

function closeShareModal() {
  state.shareDoc = null;
  els.shareModal.classList.add('hidden');
  els.sharesList.textContent = '';
}

function closePreviewModal() {
  els.previewModal.classList.add('hidden');
  els.previewFrame.src = 'about:blank';
}

async function refreshSharesList() {
  if (!state.shareDoc) return;
  try {
    const data = await apiJson(`/api/documents/${state.shareDoc.id}/shares`);
    const shares = data.shares || [];
    els.sharesList.textContent = '';
    els.sharesEmpty.classList.toggle('hidden', shares.length > 0);

    for (const share of shares) {
      const row = document.createElement('div');
      row.className = 'share-row';

      const info = document.createElement('div');
      info.className = 'share-row-info';
      const emailSpan = document.createElement('span');
      emailSpan.textContent = share.email;
      info.appendChild(emailSpan);
      info.appendChild(
        makeBadge(share.permission, share.permission === 'download' ? 'download' : 'view')
      );

      const revokeBtn = makeButton('Revoke', 'btn btn-danger btn-sm', async () => {
        try {
          await apiJson(
            `/api/documents/${state.shareDoc.id}/shares/${share.user_id}`,
            { method: 'DELETE' }
          );
          showToast(`Revoked access for ${share.email}.`, 'success');
          await refreshSharesList();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });

      row.appendChild(info);
      row.appendChild(revokeBtn);
      els.sharesList.appendChild(row);
    }
  } catch (err) {
    showToast(err.message, 'error');
  }
}

// Event bindings
els.tabSignin.addEventListener('click', () => setAuthMode('signin'));
els.tabSignup.addEventListener('click', () => setAuthMode('signup'));

els.authForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  els.authError.classList.add('hidden');
  const endpoint = state.authMode === 'signup' ? '/api/auth/signup' : '/api/auth/login';
  try {
    const data = await apiJson(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: els.authEmail.value.trim(),
        password: els.authPassword.value,
      }),
    });
    els.authPassword.value = '';
    setSignedIn(data.user);
    showToast(`Signed in as ${data.user.email}`, 'success');
  } catch (err) {
    els.authError.textContent = err.message;
    els.authError.classList.remove('hidden');
  }
});

els.logoutBtn.addEventListener('click', async () => {
  try {
    await apiJson('/api/auth/logout', { method: 'POST' });
  } catch (_ignored) {}
  setSignedOut();
  showToast('Signed out.', 'info');
});

for (const btn of els.navTabs) {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
}

els.refreshMyDocs.addEventListener('click', loadDocuments);
els.refreshSharedDocs.addEventListener('click', loadDocuments);
els.refreshAudit.addEventListener('click', loadAuditLogs);
els.verifyAudit.addEventListener('click', verifyAuditTrail);

const DEFAULT_DROPZONE_TEXT =
  'drag and drop your file here or click to select a file!';

function getSelectedUploadFile() {
  return (els.uploadFile.files && els.uploadFile.files[0]) || state.droppedFile;
}

function updateDropzoneLabel() {
  const file = getSelectedUploadFile();
  els.uploadDropzoneText.textContent = file
    ? `Selected: ${file.name}`
    : DEFAULT_DROPZONE_TEXT;
}

els.uploadFile.addEventListener('change', () => {
  state.droppedFile = null;
  updateDropzoneLabel();
});

for (const evtName of ['dragenter', 'dragover']) {
  els.uploadDropzone.addEventListener(evtName, (e) => {
    e.preventDefault();
    els.uploadDropzone.classList.add('is-dragover');
  });
}

for (const evtName of ['dragleave', 'drop']) {
  els.uploadDropzone.addEventListener(evtName, (e) => {
    e.preventDefault();
    els.uploadDropzone.classList.remove('is-dragover');
  });
}

els.uploadDropzone.addEventListener('drop', (e) => {
  const dropped = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (!dropped) return;
  state.droppedFile = dropped;
  try {
    const dt = new DataTransfer();
    dt.items.add(dropped);
    els.uploadFile.files = dt.files;
  } catch (_ignored) {}
  updateDropzoneLabel();
});

els.uploadForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (state.uploading) return;
  const file = getSelectedUploadFile();
  if (!file) {
    showToast('Please select or drop a file first.', 'error');
    return;
  }

  state.uploading = true;
  els.uploadBtn.setAttribute('aria-busy', 'true');
  try {
    const form = new FormData();
    form.append('file', file);
    await apiJson('/api/documents', {
      method: 'POST',
      body: form,
    });
    els.uploadForm.reset();
    state.droppedFile = null;
    updateDropzoneLabel();
    showToast(`Uploaded "${file.name}".`, 'success');
    await loadDocuments();
  } catch (err) {
    showToast(err.message, 'error');
  } finally {
    state.uploading = false;
    els.uploadBtn.removeAttribute('aria-busy');
  }
});

els.shareForm.addEventListener('submit', async (e) => {
  e.preventDefault();
  if (!state.shareDoc) return;
  try {
    await apiJson(`/api/documents/${state.shareDoc.id}/shares`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: els.shareEmail.value.trim(),
        permission: els.sharePermission.value,
      }),
    });
    els.shareEmail.value = '';
    showToast('Share updated.', 'success');
    await refreshSharesList();
  } catch (err) {
    showToast(err.message, 'error');
  }
});

els.closeShareModal.addEventListener('click', closeShareModal);
els.closePreviewModal.addEventListener('click', closePreviewModal);

els.shareModal.addEventListener('click', (e) => {
  if (e.target === els.shareModal) closeShareModal();
});
els.previewModal.addEventListener('click', (e) => {
  if (e.target === els.previewModal) closePreviewModal();
});

// Boot session check
(async function init() {
  try {
    const data = await apiJson('/api/auth/me');
    setSignedIn(data.user);
  } catch (_ignored) {
    setSignedOut();
  }
})();
