// Wails injects the bound Go methods here at runtime.
const api = () => window.go.main.App;

let providers = [];
let creds = [];

const $ = (id) => document.getElementById(id);

// declarations not consts - these get called from inline onclick handlers
function show(id) { $(id).classList.remove('hidden'); }
function hide(id) { $(id).classList.add('hidden'); }

function toast(msg, bad) {
  const t = $('toast');
  t.textContent = msg;
  t.className = 'toast' + (bad ? ' bad' : '');
  setTimeout(() => t.classList.add('hidden'), 4000);
}

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, c =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

async function boot() {
  const st = await api().Status();
  if (!st.exists) return show('setup');
  if (!st.unlocked) return show('unlock');
  await enterApp();
}

async function enterApp() {
  hide('setup'); hide('unlock'); show('main');
  $('vault-path').textContent = await api().VaultLocation();
  $('build-ver').textContent = 'v' + await api().Version();
  providers = await api().Providers();
  const sel = $('k-prov');
  sel.innerHTML = providers.map(p => `<option value="${p.id}">${esc(p.label)}</option>`).join('');
  renderFields();
  await loadCreds();
  await loadContexts();
  await loadLock();
  if (lock.reset) showLockForm();
  loadTools();
}

async function doInit() {
  try {
    await api().InitVault($('setup-pass').value);
    await enterApp();
  } catch (e) { $('setup-err').textContent = e; }
}

async function doUnlock() {
  try {
    await api().Unlock($('unlock-pass').value);
    await enterApp();
  } catch (e) { $('unlock-err').textContent = e; }
}

// header bits
function setCounts() {
  const n = (x, w) => `${x.length} ${w}${x.length === 1 ? '' : 'S'}`;
  $('counts').textContent = `${n(ctxs || [], 'CONTEXT')} · ${n(creds || [], 'CREDENTIAL')}`;
}

function toolsPill() {
  const bad = tools.filter(t => !t.found || t.stale).length;
  $('tools-pill').className = 'status-pill ' + (bad ? 'warm' : 'good');
  $('tools-pill').lastChild.textContent = bad ? `${bad} tool${bad === 1 ? '' : 's'} missing` : 'Tools OK';
}

// tabs
document.querySelectorAll('.tab').forEach(b => b.onclick = () => {
  document.querySelectorAll('.tab').forEach(x => x.classList.remove('active'));
  b.classList.add('active');
  ['contexts', 'creds', 'tools'].forEach(t => hide('tab-' + t));
  show('tab-' + b.dataset.tab);
});

// ---- credentials ----

let editingCred = null;

function showCredForm() {
  editingCred = null;
  $('cred-title').textContent = 'New credential';
  $('k-name').value = '';
  $('cred-err').textContent = '';
  $('k-prov').disabled = false;
  $('k-kind').disabled = false;
  hide('cred-help');
  renderFields();
  show('cred-form');
}

// Provider and kind are locked when editing - changing either would orphan every
// field on the record. Secrets come back blank because the vault won't hand them
// to the UI; blank on save means "leave the stored one alone".
async function editCred(id) {
  const c = creds.find(x => x.id === id);
  if (!c) return;
  editingCred = id;
  $('cred-title').textContent = 'Edit credential';
  $('cred-err').textContent = '';
  $('k-name').value = c.name;
  $('k-prov').value = c.provider;
  $('k-kind').value = c.kind;
  $('k-prov').disabled = true;
  $('k-kind').disabled = true;
  hide('cred-help');
  renderFields();

  try {
    const plain = await api().CredentialFields(id);
    document.querySelectorAll('#k-fields input').forEach(i => {
      if (plain[i.dataset.field]) i.value = plain[i.dataset.field];
    });
  } catch (e) { $('cred-err').textContent = e; }
  show('cred-form');
}

// User principals have no secret to store - only a hint - so the sensitive
// fields are dropped from the form entirely.
function renderFields() {
  const p = providers.find(x => x.id === $('k-prov').value);
  if (!p) return;
  const kind = $('k-kind').value;
  const userKind = kind === 'user';
  $('k-fields').innerHTML = p.fields
    .filter(f => !(userKind && f.sensitive))
    .filter(f => !f.kind || f.kind === kind)
    .map(f => `<div>
        <label>${esc(f.label)}${f.optional ? ' <span class="muted">(optional)</span>' : ''}</label>
        <input data-field="${f.name}" type="${f.sensitive ? 'password' : 'text'}"
               placeholder="${editingCred && f.sensitive ? 'unchanged' : ''}">
      </div>`).join('');

  // help follows whatever the form is set to
  // if (!$('cred-help').classList.contains('hidden')) renderCredHelp();
}

// ---- credential help ----

// Canned roles per cloud. The combo box takes anything typed too.
const HELP_ROLES = {
  azurerm: [
    ['Owner', 'full access + can assign roles'],
    ['Contributor', 'full access, no role assignment'],
    ['Reader', 'read-only'],
    ['User Access Administrator', 'role assignment only'],
    ['Security Reader', 'read-only, security center'],
    ['Billing Reader', 'read-only, billing'],
  ],
  aws: [
    ['AdministratorAccess', 'full access'],
    ['PowerUserAccess', 'full access except IAM'],
    ['ReadOnlyAccess', 'read-only, incl data'],
    ['ViewOnlyAccess', 'read-only, metadata only'],
    ['SecurityAudit', 'read-only, security config'],
    ['Billing', 'billing and cost'],
  ],
  google: [
    ['roles/owner', 'full access + IAM'],
    ['roles/editor', 'full access, no IAM'],
    ['roles/viewer', 'read-only'],
    ['roles/browser', 'list projects and folders'],
    ['roles/iam.securityReviewer', 'read-only, IAM policy'],
  ],
  kubernetes: [
    ['cluster-admin', 'everything, cluster wide'],
    ['admin', 'full access, no quota/ns'],
    ['edit', 'read/write, no RBAC'],
    ['view', 'read-only, no secrets'],
  ],
};

// shell / pwsh quoting, only when the value needs it
const plainArg = /^[A-Za-z0-9_@.:\/=,+<>-]+$/;
const sh = s => plainArg.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
const ps = s => plainArg.test(s) ? s : `'${s.replace(/'/g, "''")}'`;

// the job-function ones live under a different path
const awsArn = p => p.startsWith('arn:') ? p
  : `arn:aws:iam::aws:policy/${['ViewOnlyAccess', 'Billing'].includes(p) ? 'job-function/' : ''}${p}`;
const gcpRole = r => r.includes('/') ? r : `roles/${r}`;

// How to mint each kind of principal, per cloud. vars become inputs at the top of
// the modal and every block is a function of them. Click a block to copy it.
const CRED_HELP = {
  azurerm: {
    service: {
      what: 'An app registration (service principal) with a client secret.',
      vars: [
        { key: 'name', label: 'Service principal name', def: 'credenza' },
        { key: 'sub', label: 'Subscription ID', ph: '<subscription-id>' },
        { key: 'role', label: 'Role', def: 'Contributor', roles: 'azurerm' },
      ],
      cli: v => `az login
az ad sp create-for-rbac --name ${sh(v.name)} --role ${sh(v.role)} \\
  --scopes ${sh('/subscriptions/' + v.sub)}`,
      cliNote: 'appId is the Client ID, password is the Client Secret, tenant is the Tenant ID. The secret is only printed once.',
      pwsh: v => `Connect-AzAccount
$sp = New-AzADServicePrincipal -DisplayName ${ps(v.name)} \`
  -Role ${ps(v.role)} -Scope ${ps('/subscriptions/' + v.sub)}
$sp.AppId                           # client id
$sp.PasswordCredentials.SecretText  # client secret
(Get-AzContext).Tenant.Id           # tenant id`,
      pwshNote: 'Needs the Az module - Install-Module Az -Scope CurrentUser.',
      ui: v => [
        `Entra ID &rarr; App registrations &rarr; New registration. Name it <b>${esc(v.name)}</b>, register.`,
        'On the overview page copy <b>Application (client) ID</b> and <b>Directory (tenant) ID</b>.',
        'Certificates &amp; secrets &rarr; New client secret &rarr; copy the <b>Value</b>, not the Secret ID. It is never shown again.',
        `Subscription <b>${esc(v.sub)}</b> &rarr; Access control (IAM) &rarr; Add role assignment &rarr; <b>${esc(v.role)}</b> &rarr; assign it to the app.`,
      ],
    },
    user: {
      what: 'Nothing to create - you sign in as yourself, only the tenant is stored.',
      cli: () => `az account show --query tenantId -o tsv`,
      cliNote: 'Run it in a normal shell to find the tenant you want. Credenza signs in at launch when the session has expired and gives you the URL and code to open.',
      ui: () => ['Entra ID &rarr; Overview &rarr; copy the <b>Tenant ID</b>. That is the only field needed.'],
    },
  },

  aws: {
    service: {
      what: 'An IAM user with an access key. Role chaining belongs on the context, not here.',
      vars: [
        { key: 'name', label: 'IAM user name', def: 'credenza' },
        { key: 'role', label: 'Managed policy', def: 'ReadOnlyAccess', roles: 'aws' },
      ],
      cli: v => `aws iam create-user --user-name ${sh(v.name)}
aws iam attach-user-policy --user-name ${sh(v.name)} \\
  --policy-arn ${sh(awsArn(v.role))}
aws iam create-access-key --user-name ${sh(v.name)}`,
      cliNote: 'The last command prints AccessKeyId and SecretAccessKey - the secret only once. A policy name gets the AWS managed arn, paste a full arn for your own.',
      pwsh: v => `Install-Module AWS.Tools.IdentityManagement -Scope CurrentUser
New-IAMUser -UserName ${ps(v.name)}
Register-IAMUserPolicy -UserName ${ps(v.name)} \`
  -PolicyArn ${ps(awsArn(v.role))}
New-IAMAccessKey -UserName ${ps(v.name)}`,
      ui: v => [
        `IAM &rarr; Users &rarr; Create user &rarr; <b>${esc(v.name)}</b>.`,
        `Set permissions &rarr; attach policies directly &rarr; <b>${esc(v.role)}</b>.`,
        'Open the user &rarr; Security credentials &rarr; Create access key &rarr; pick <b>Application running outside AWS</b>.',
        'Copy the <b>Access key</b> and <b>Secret access key</b> before leaving the page.',
      ],
    },
    user: {
      what: 'Signs in through your AWS access portal - the same page you use in the browser. Nothing secret is stored.',
      // cli: () => `aws configure sso`,
      ui: () => [
        'Paste the portal address from your browser into <b>Access portal URL</b>, like https://ssoins-1234abcd.portal.us-east-1.app.aws/#/ - as is.',
        'Leave <b>SSO Region</b> blank unless the URL is the older https://d-1234abcd.awsapps.com/start kind, which doesn\'t say. Blank means us-east-1.',
        'Make a context for it and hit Launch. Credenza gives you a link, open it in the browser that\'s signed in to the portal and click Allow.',
        'Credenza then lists the accounts and roles the portal gives you. Pick one and the terminal opens. Only one role means no list.',
      ],
    },
  },

  google: {
    service: {
      what: 'A service account plus a JSON key - paste the whole file into the field.',
      vars: [
        { key: 'name', label: 'Service account name', def: 'credenza' },
        { key: 'project', label: 'Project ID', ph: '<project-id>' },
        { key: 'role', label: 'Role', def: 'roles/viewer', roles: 'google' },
      ],
      cli: v => {
        const sa = `${v.name}@${v.project}.iam.gserviceaccount.com`;
        return `gcloud iam service-accounts create ${sh(v.name)} --project ${sh(v.project)}
gcloud projects add-iam-policy-binding ${sh(v.project)} \\
  --member ${sh('serviceAccount:' + sa)} \\
  --role ${sh(gcpRole(v.role))}
gcloud iam service-accounts keys create ${sh(v.name + '-key.json')} \\
  --iam-account ${sh(sa)}`;
      },
      cliNote: 'Open the key json and paste the whole thing into Service Account JSON. Name has to be 6-30 chars, lowercase, digits and dashes.',
      pwshNote: 'gcloud has no PowerShell module - the commands above are the only way, and they run fine inside pwsh.',
      ui: v => [
        `IAM &amp; Admin &rarr; Service Accounts &rarr; Create service account &rarr; <b>${esc(v.name)}</b> in <b>${esc(v.project)}</b>.`,
        `Grant it <b>${esc(gcpRole(v.role))}</b> on the project.`,
        'Open the account &rarr; Keys &rarr; Add key &rarr; Create new key &rarr; <b>JSON</b>. The file downloads once.',
        'Paste the file contents into Service Account JSON.',
      ],
    },
    user: {
      what: 'Nothing to create - you sign in as yourself and the project is set on the context.',
      cli: () => `gcloud projects list`,
      cliNote: 'Find the project id you want. Credenza signs in at launch when the session has expired - open the URL, then paste the code Google shows back into Credenza.',
      ui: () => ['Console &rarr; project picker &rarr; copy the <b>Project ID</b>, not the display name.'],
    },
  },

  kubernetes: {
    service: {
      what: 'A service account token, plus the API server address and its CA cert.',
      vars: [
        { key: 'name', label: 'Service account name', def: 'credenza' },
        { key: 'ns', label: 'Namespace', def: 'default' },
        { key: 'role', label: 'Cluster role', def: 'view', roles: 'kubernetes' },
      ],
      cli: v => `kubectl create serviceaccount ${sh(v.name)} -n ${sh(v.ns)}
kubectl create clusterrolebinding ${sh(v.name)} --clusterrole=${sh(v.role)} \\
  --serviceaccount=${sh(v.ns + ':' + v.name)}
kubectl create token ${sh(v.name)} -n ${sh(v.ns)} --duration=8760h
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl config view --minify --raw \\
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}'`,
      cliNote: 'Third command prints the token, fourth the API server, fifth the base64 CA cert. Run these against your normal kubeconfig, not inside a Credenza session.',
      pwshNote: 'kubectl is a plain CLI - the same commands work in pwsh, no module needed.',
      ui: () => [
        'No portal for this one - the token has to come from kubectl.',
        'On a managed cluster (AKS / EKS / GKE) the <b>API server endpoint</b> and <b>CA certificate</b> are on the cluster detail page in the cloud console.',
      ],
    },
  },
};

// typed values survive closing the modal, per provider + kind
const helpVals = {};
let helpKey = null;

function helpEntry() {
  const byKind = CRED_HELP[$('k-prov').value];
  if (!byKind) return null;
  // kubernetes has no user-principal flow, so fall back to the one it does have
  const kind = byKind[$('k-kind').value] ? $('k-kind').value : 'service';
  return { kind, h: byKind[kind] };
}

function openCredHelp() {
  const prov = providers.find(p => p.id === $('k-prov').value);
  const e = helpEntry();
  if (!prov || !e) return;
  helpKey = prov.id + ':' + e.kind;
  const vals = helpVals[helpKey] = helpVals[helpKey] || {};

  $('help-title').textContent = `${prov.label} · ${e.kind === 'user' ? 'user principal' : 'service principal'}`;
  $('help-vars').innerHTML = (e.h.vars || []).map(f => {
    if (vals[f.key] === undefined) vals[f.key] = f.def || '';
    const input = `<input id="hv-${f.key}" value="${esc(vals[f.key])}" placeholder="${esc(f.ph || '')}"
        autocomplete="off" spellcheck="false" oninput="setHelpVar('${f.key}', this.value)">`;
    if (!f.roles) return `<div><label>${esc(f.label)}</label>${input}</div>`;
    const opts = HELP_ROLES[f.roles].map(([r, note]) =>
      `<div class="combo-opt" data-v="${esc(r)}" onmousedown="pickHelpRole('${f.key}', this.dataset.v)">
         ${esc(r)}<span class="muted">${esc(note)}</span></div>`).join('');
    return `<div><label>${esc(f.label)} <span class="muted">(pick or type)</span></label>
      <div class="combo">${input}
        <button type="button" class="combo-btn" onclick="toggleHelpRoles('${f.key}')">&#9662;</button>
        <div class="combo-list hidden" id="hl-${f.key}">${opts}</div>
      </div></div>`;
  }).join('');
  $('help-vars').classList.toggle('hidden', !(e.h.vars || []).length);

  renderCredHelp();
  show('cred-help');
}

function setHelpVar(key, value) {
  helpVals[helpKey][key] = value;
  renderCredHelp();
}

function toggleHelpRoles(key) {
  $('hl-' + key).classList.toggle('hidden');
}

function pickHelpRole(key, value) {
  $('hv-' + key).value = value;
  hide('hl-' + key);
  setHelpVar(key, value);
}

// close an open role list on any click outside it
document.addEventListener('mousedown', ev => {
  if (ev.target.closest('.combo')) return;
  document.querySelectorAll('.combo-list').forEach(l => l.classList.add('hidden'));
});

function renderCredHelp() {
  const e = helpEntry();
  if (!e) return;
  const h = e.h;
  // blanks fall back to the placeholder so the command still reads right
  const v = {};
  (h.vars || []).forEach(f => { v[f.key] = (helpVals[helpKey][f.key] || '').trim() || f.ph || f.def || ''; });

  let out = `<p>${esc(h.what)}</p>`;
  if (h.cli) {
    out += `<div class="hint-sec">CLI</div>
      <code class="cmd" onclick="copy(this)">${esc(h.cli(v))}</code>`;
    if (h.cliNote) out += `<p class="muted">${esc(h.cliNote)}</p>`;
  }
  if (h.pwsh || h.pwshNote) {
    out += '<div class="hint-sec">PowerShell</div>';
    if (h.pwsh) out += `<code class="cmd" onclick="copy(this)">${esc(h.pwsh(v))}</code>`;
    if (h.pwshNote) out += `<p class="muted">${esc(h.pwshNote)}</p>`;
  }
  if (h.ui) {
    out += `<div class="hint-sec">In the portal</div><ol>${h.ui(v).map(l => `<li>${l}</li>`).join('')}</ol>`;
  }
  $('help-body').innerHTML = out;
}


async function saveCred() {
  const fields = {};
  document.querySelectorAll('#k-fields input').forEach(i => {
    if (i.value) fields[i.dataset.field] = i.value;
  });
  try {
    if (editingCred) {
      await api().UpdateCredential(editingCred, $('k-name').value, fields);
    } else {
      await api().AddCredential($('k-name').value, $('k-prov').value, $('k-kind').value, fields);
    }
    hide('cred-form');
    editingCred = null;
    $('k-name').value = '';
    renderFields();
    await loadCreds();
    toast('credential saved');
  } catch (e) { $('cred-err').textContent = e; }
}

async function importCred() {
  try {
    const name = await api().ImportCredentialFile();
    if (!name) return;
    await loadCreds();
    toast('imported ' + name);
  } catch (e) { toast(String(e), true); }
}

async function loadCreds() {
  creds = await api().Credentials();
  $('cred-list').innerHTML = creds.length ? creds.map(c => `
    <div class="item">
      <div class="grow">
        <div class="name">${esc(c.name)}</div>
        <div class="sub">${esc(c.provider)} &middot; ${c.kind === 'user' ? 'user principal' : 'service principal'} &middot; ${esc(c.id)}</div>
      </div>
      <span class="test-mark hidden" id="test-${c.id}"></span>
      <button onclick="testCred('${c.id}', this)">Test</button>
      <button onclick="editCred('${c.id}')">Edit</button>
      <button class="danger" onclick="delCred('${c.id}')">Delete</button>
    </div>`).join('') : '<p class="muted">Nothing saved yet.</p>';
  setCounts();

  $('c-cred').innerHTML = creds.map(c =>
    `<option value="${c.id}">${esc(c.name)} (${esc(c.provider)})</option>`).join('');
  renderTargetFields();
}

// hits the provider for real, can take a few seconds so park the button
async function testCred(id, btn) {
  const out = $('test-' + id);
  btn.disabled = true;
  btn.textContent = 'Testing...';
  try {
    const r = await api().TestCredential(id);
    mark(out, r.success, r.message);
  } catch (e) {
    mark(out, false, String(e));
  } finally {
    btn.disabled = false;
    btn.textContent = 'Test';
  }
}

// check or x, message shows on hover
function mark(el, ok, msg) {
  el.textContent = ok ? '\u2713' : '\u2715';
  el.dataset.tip = msg;
  el.className = 'test-mark ' + (ok ? 'ok' : 'bad');
}

async function delCred(id) {
  try { await api().DeleteCredential(id); await loadCreds(); }
  catch (e) { toast(String(e), true); }
}

// ---- secrets lock ----

let lock = { set: false, reset: false };

async function loadLock() {
  lock = await api().LockStatus();
  const on = lock.set && !lock.reset;
  $('lock-btn').classList.toggle('on', on);
  $('lock-btn').title = on ? 'Change secrets password' : 'Set secrets password';
  $('lock-shackle').setAttribute('d', on ? 'M8 11V7.5a4 4 0 0 1 8 0V11' : 'M8 11V7.5a4 4 0 0 1 7.6-1.7');
}

// new install or a reset: no way out of it until there's a password
function showLockForm() {
  const change = lock.set && !lock.reset;
  $('lock-title').textContent = change ? 'Change secrets password' : 'Set secrets password';
  ['lock-cur', 'lock-new', 'lock-again'].forEach(i => $(i).value = '');
  $('lock-err').textContent = '';
  $('lock-cur-row').classList.toggle('hidden', !change);
  $('lock-close').classList.toggle('hidden', lock.reset);
  $('lock-cancel').classList.toggle('hidden', lock.reset);
  show('lock-form');
  $(change ? 'lock-cur' : 'lock-new').focus();
}

async function saveLock() {
  if ($('lock-new').value !== $('lock-again').value) {
    $('lock-err').textContent = "passwords don't match";
    return;
  }
  try {
    await api().SetLock($('lock-cur').value, $('lock-new').value);
    ['lock-cur', 'lock-new', 'lock-again'].forEach(i => $(i).value = '');
    hide('lock-form');
    await loadLock();
    toast('secrets password saved');
  } catch (e) { $('lock-err').textContent = e; }
}

// ---- contexts ----

// A target means something different per cloud - asking for a subscription when
// the credential is AWS is just noise. Keys match the Go Context struct.
const TARGETS = {
  azurerm: {
    hint: 'Azure target',
    fields: [{ key: 'subscription', label: 'Subscription ID', ph: '00000000-0000-0000-0000-000000000000' }],
  },
  aws: {
    hint: 'AWS target',
    fields: [
      { key: 'region', label: 'Region', ph: 'us-east-1' },
      // sso account + role get picked after sign-in, not typed
      { key: 'roleArn', label: 'Role to assume', ph: 'arn:aws:iam::123456789012:role/Admin', optional: true, kind: 'service' },
      { key: 'externalId', label: 'External ID', optional: true, kind: 'service' },
    ],
  },
  google: {
    hint: 'Google Cloud target',
    fields: [
      { key: 'project', label: 'Project', ph: 'my-project-1234' },
      { key: 'region', label: 'Region', ph: 'us-central1', optional: true },
    ],
  },
  kubernetes: {
    hint: 'Kubernetes target - the cluster is the target, nothing to pick',
    fields: [],
  },
};

// what each shell choice actually signs in with, per cloud
const SHELLS = {
  azurerm:    { cli: 'CLI (az)',      pwsh: 'PowerShell (az + Az module)' },
  aws:        { cli: 'CLI (aws)',     pwsh: 'PowerShell (aws)' },
  google:     { cli: 'CLI (gcloud)',  pwsh: 'PowerShell (gcloud)' },
  kubernetes: { cli: 'CLI (kubectl)', pwsh: 'PowerShell (kubectl)' },
};

function shellLabel(provider, shell) {
  const s = SHELLS[provider] || { cli: 'CLI', pwsh: 'PowerShell' };
  return s[shell === 'pwsh' ? 'pwsh' : 'cli'];
}

let editingCtx = null;

function showContextForm() {
  editingCtx = null;
  clearContextForm();
  show('ctx-form');
}

function clearContextForm() {
  $('ctx-title').textContent = 'New context';
  $('c-cred').disabled = false;
  $('c-name').value = '';
  $('c-strict').checked = false;
  $('ctx-err').textContent = '';
  renderTargetFields();
}

// cred is locked on edit, swapping it would strand the cached session
// not editContext, thats a built-in element property and onclick finds it first
function editCtx(id) {
  const c = ctxs.find(x => x.id === id);
  if (!c) return;
  clearContextForm();
  editingCtx = c;
  $('ctx-title').textContent = 'Edit context';
  $('c-name').value = c.name;
  $('c-cred').value = c.credentialId;
  $('c-cred').disabled = true;
  $('c-color').value = c.color || 'cyan';
  $('c-strict').checked = !!c.strict;
  $('c-shell').value = '';
  renderTargetFields();
  $('c-shell').value = c.shell || 'cli';
  document.querySelectorAll('#c-target input').forEach(i => i.value = c[i.dataset.key] || '');
  show('ctx-form');
}

// Redraws the target half of the form for whichever credential is selected.
function renderTargetFields() {
  const cred = creds.find(c => c.id === $('c-cred').value);
  const head = $('c-target-head');

  if (!cred) {
    head.textContent = 'No credentials yet - add one on the Credentials tab first.';
    show('c-target-head');
    $('c-target').innerHTML = '';
    $('c-shell').innerHTML = '';
    return;
  }

  const was = $('c-shell').value || 'cli';
  $('c-shell').innerHTML = ['cli', 'pwsh'].map(s =>
    `<option value="${s}">${esc(shellLabel(cred.provider, s))}</option>`).join('');
  $('c-shell').value = was;

  const t = TARGETS[cred.provider] || { hint: '', fields: [] };
  head.textContent = t.hint;
  show('c-target-head');
  // some targets only mean something for one principal type (aws sso)
  $('c-target').innerHTML = t.fields.filter(f => !f.kind || f.kind === cred.kind).map(f => `<div>
      <label>${esc(f.label)}${f.optional ? ' <span class="muted">(optional)</span>' : ''}</label>
      <input data-key="${f.key}" placeholder="${esc(f.ph || '')}">
    </div>`).join('');
}

async function saveContext() {
  const c = {
    id: editingCtx ? editingCtx.id : '',
    name: $('c-name').value,
    credentialId: $('c-cred').value,
    subscription: '', project: '', region: '', roleArn: '', externalId: '', ssoAccount: '', ssoRole: '',
    color: $('c-color').value,
    shell: $('c-shell').value,
    strict: $('c-strict').checked,
  };
  document.querySelectorAll('#c-target input').forEach(i => c[i.dataset.key] = i.value);
  // sso pick isnt on the form, keep it
  if (editingCtx) { c.ssoAccount = editingCtx.ssoAccount || ''; c.ssoRole = editingCtx.ssoRole || ''; }
  try {
    await api().SaveContext(c);
    hide('ctx-form');
    editingCtx = null;
    clearContextForm();
    await loadContexts();
    toast('context saved');
  } catch (e) { $('ctx-err').textContent = e; }
}

let ctxs = [];

async function loadContexts() {
  const list = ctxs = await api().Contexts();
  $('ctx-list').innerHTML = list.length ? list.map(c => {
    const cred = creds.find(x => x.id === c.credentialId);
    const target = c.subscription || c.project || c.roleArn
      || (c.ssoAccount ? `${c.ssoAccount} / ${c.ssoRole}` : '');
    return `<div class="item">
      <div class="grow">
        <div class="name">${esc(c.name)}${c.strict ? ' <span class="pill">strict</span>' : ''}</div>
        <div class="sub">${esc(cred ? cred.name : '?')}${target ? ' &rarr; ' + esc(target) : ''} &middot; ${esc(shellLabel(cred && cred.provider, c.shell))}</div>
      </div>
      ${cred && cred.provider === 'aws' && cred.kind === 'user' && c.ssoAccount
        ? `<button onclick="switchAccount('${c.id}')">Switch account</button>` : ''}
      <button onclick="editCtx('${c.id}')">Edit</button>
      <button onclick="preview('${c.id}')">Preview</button>
      <button onclick="purge('${c.id}')">Sign out</button>
      <button class="danger" onclick="delCtx('${c.id}')">Delete</button>
      <!-- <button onclick="launchPwsh('${c.id}')">PowerShell</button> -->
      <button class="primary" onclick="launch('${c.id}')">Launch</button>
    </div>`;
  }).join('') : '<p class="muted">No contexts yet.</p>';
  setCounts();
}

// user principals get their cached session checked first. expired means the
// sign-in modal, and launch happens once that finishes
async function launch(id) {
  const c = ctxs.find(x => x.id === id);
  const cred = c && creds.find(x => x.id === c.credentialId);
  if (cred && cred.kind === 'user') toast('checking sign-in...');
  try {
    if (await api().NeedsSignIn(id)) return startSignIn(id);
    await finishLaunch(id);
  } catch (e) { toast(String(e), true); }
}

// signed in. aws sso may still need an account + role picked first
async function finishLaunch(id) {
  const accts = await api().SSOChoices(id);
  if (accts && accts.length) return showAccountPicker(id, accts);
  await api().Launch(id);
  await loadContexts();
  toast('terminal opening');
}

function showAccountPicker(id, accts) {
  $('pick-list').innerHTML = accts.map(a => `<div class="item pick-acct">
      <div class="grow">
        <div class="name">${esc(a.name)}</div>
        <div class="sub">${esc(a.id)}${a.email ? ' &middot; ' + esc(a.email) : ''}</div>
      </div>
      <div class="pick-roles">${(a.roles || []).map(r =>
        `<button data-a="${esc(a.id)}" data-r="${esc(r)}" onclick="pickRole('${id}', this.dataset.a, this.dataset.r)">${esc(r)}</button>`).join('')}</div>
    </div>`).join('');
  show('pick');
}

async function pickRole(id, account, role) {
  try {
    await api().PickSSORole(id, account, role);
    hide('pick');
    await finishLaunch(id);
  } catch (e) { toast(String(e), true); }
}

async function switchAccount(id) {
  try {
    await api().ClearSSORole(id);
    await loadContexts();
    await launch(id);
  } catch (e) { toast(String(e), true); }
}

// ---- user sign-in ----

let signinCtx = null;
let signinTimer = null;
let signinURL = '';

async function startSignIn(id) {
  const c = ctxs.find(x => x.id === id);
  signinCtx = id;
  signinURL = '';
  $('si-title').textContent = 'Sign in: ' + (c ? c.name : id);
  $('si-status').textContent = 'starting sign-in...';
  $('si-status').className = 'muted';
  $('si-out').textContent = '';
  $('si-paste').value = '';
  $('si-close').textContent = 'Cancel';
  ['si-url-row', 'si-code-row', 'si-paste-row'].forEach(hide);
  show('signin');
  try {
    await api().StartSignIn(id);
    pollSignIn();
  } catch (e) { signInFailed(String(e)); }
}

async function pollSignIn() {
  const s = await api().SignInStatus();
  $('si-out').textContent = s.output || '';

  if (s.url && s.url !== signinURL) {
    signinURL = s.url;
    $('si-url').textContent = s.url;
    $('si-url').title = s.url;
    show('si-url-row');
  }
  if (s.code) {
    $('si-code').textContent = s.code;
    show('si-code-row');
  }
  s.needsCode ? show('si-paste-row') : hide('si-paste-row');

  if (s.done) {
    if (s.ok) {
      hide('signin');
      try { await finishLaunch(signinCtx); }
      catch (e) { toast(String(e), true); }
    } else if (s.error !== 'cancelled') {
      signInFailed(s.error);
    }
    return;
  }
  if (s.url) $('si-status').textContent = 'waiting for you to finish in the browser...';
  signinTimer = setTimeout(pollSignIn, 700);
}

function signInFailed(msg) {
  $('si-status').textContent = 'Sign-in failed: ' + msg;
  $('si-status').className = 'err';
  $('si-close').textContent = 'Close';
}

function closeSignIn() {
  clearTimeout(signinTimer);
  api().CancelSignIn();
  hide('signin');
}

function openSignInURL() {
  api().OpenURL(signinURL).catch(e => toast(String(e), true));
}

async function sendSignInCode() {
  const code = $('si-paste').value.trim();
  if (!code) return;
  try {
    await api().SendSignInCode(code);
    hide('si-paste-row');
    $('si-status').textContent = 'checking the code...';
  } catch (e) { toast(String(e), true); }
}

let previewCtx = null;

async function preview(id) {
  if (lock.set) {
    previewCtx = id;
    $('ask-pass').value = '';
    $('ask-err').textContent = '';
    show('lock-ask');
    $('ask-pass').focus();
    return;
  }
  try { await openPreview(id, ''); }
  catch (e) { toast(String(e), true); }
}

async function openPreview(id, pass) {
  $('preview-body').textContent = await api().PreviewContext(id, pass);
  show('preview');
}

async function unlockPreview() {
  try {
    await openPreview(previewCtx, $('ask-pass').value);
    hide('lock-ask');
  } catch (e) { $('ask-err').textContent = e; }
  $('ask-pass').value = '';
}

async function purge(id) {
  try { await api().PurgeContext(id); toast('cached sessions wiped'); }
  catch (e) { toast(String(e), true); }
}

async function delCtx(id) {
  try { await api().DeleteContext(id); await loadContexts(); }
  catch (e) { toast(String(e), true); }
}

// ---- tooling ----

let tools = [];

// what the row's button would run - install if missing, update otherwise
function toolAction(t) {
  if (!t.found) return t.installCmd ? 'install' : '';
  if (t.stale || t.outdated) return t.updateCmd ? 'update' : '';
  return '';
}

async function loadTools() {
  $('tool-list').textContent = 'checking...';
  try {
    tools = await api().Doctor();
    toolsPill();
    let group = '';
    $('tool-list').innerHTML = await cliRow() + tools.map(t => {
      let pill = '<span class="pill bad">missing</span>';
      if (t.found && t.stale) pill = `<span class="pill warn">${esc(t.version)} too old</span>`;
      else if (t.found && t.outdated) pill = `<span class="pill warn">${esc(t.version)}</span>`;
      else if (t.found) pill = `<span class="pill ok">${esc(t.version)}</span>`;

      const act = toolAction(t);
      const cmd = act === 'install' ? t.installCmd : t.updateCmd;
      const btnLabel = (act === 'install' ? 'Install' : 'Update') + (t.interactive ? ' in terminal' : '');
      const btn = act ? `<button onclick="installTool('${t.id}', '${act}', this)">${btnLabel}</button>` : '';

      const head = t.group !== group ? `<div class="tool-group">${esc(group = t.group)}</div>` : '';
      return `${head}<div class="item tool">
          <div class="tool-row">
            <div class="grow">
              <div class="name">${esc(t.label)}</div>
              <div class="sub">${esc(t.usedFor)}</div>
            </div>
            <span class="latest">${t.latestVer ? 'latest ' + esc(t.latestVer) : ''}</span>
            ${pill}${btn}
          </div>
          ${act ? `<code class="cmd" onclick="copy(this)">${esc(cmd)}</code>` : ''}
        </div>`;
    }).join('');
  } catch (e) { $('tool-list').textContent = String(e); }
}

// credenzacli on PATH. mac links it from here, windows gets it from the installer
async function cliRow() {
  let st;
  try {
    st = await api().CLIStatus();
    if (st.outdated && st.autoUpdate) {
      await api().UpdateCLI().catch(e => toast('credenzacli update failed: ' + e, true));
      st = await api().CLIStatus();
    }
  } catch (e) { return ''; }
  let pill = `<span class="pill ok">${esc(st.version || 'installed')}</span>`;
  if (st.outdated) pill = `<span class="pill warn">${esc(st.version || 'missing')}</span>`;
  else if (!st.installed) pill = '<span class="pill bad">not installed</span>';
  const btn = (st.outdated ? '<button onclick="updateCli(this)">Update</button>' : '')
    + (st.canInstall && !st.installed ? '<button onclick="installCli(this)">Install</button>' : '');
  const sub = st.note || st.path;
  return `<div class="tool-group">Command line</div>
    <div class="item tool">
      <div class="tool-row">
        <div class="grow">
          <div class="name">credenzacli</div>
          <div class="sub">credenzacli context NAME signs the current terminal in${sub ? ' &middot; ' + esc(sub) : ''}</div>
        </div>
        ${pill}${btn}
      </div>
    </div>`;
}

async function installCli(btn) {
  btn.disabled = true;
  btn.textContent = 'Installing...';
  try {
    await api().InstallCLI();
    toast('credenzacli installed - open a new terminal to use it');
    await loadTools();
  } catch (e) {
    showInstallErr({ label: 'credenzacli' }, 'install', '', String(e));
    btn.disabled = false;
    btn.textContent = 'Install';
  }
}

async function updateCli(btn) {
  btn.disabled = true;
  btn.textContent = 'Updating...';
  try {
    await api().UpdateCLI();
    toast('credenzacli updated');
    await loadTools();
  } catch (e) {
    showInstallErr({ label: 'credenzacli' }, 'update', '', String(e));
    btn.disabled = false;
    btn.textContent = 'Update';
  }
}

// runs in-app so failures can be shown. sudo-type commands go to a terminal
// and we can't see how those end
async function installTool(id, action, btn) {
  const t = tools.find(x => x.id === id);
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = action === 'install' ? 'Installing...' : 'Updating...';
  try {
    const r = await api().InstallTool(id, action);
    if (r.inTerminal) {
      toast('running in a terminal - Re-check when it finishes');
    } else if (r.success) {
      await loadTools();
      // package managers happily exit 0 when they had nothing newer to give
      const now = tools.find(x => x.id === id);
      if (action === 'update' && now && now.version === t.version) {
        showInstallErr(t, action, r.command,
          `Command exited OK but ${t.label} is still ${t.version}` +
          (now.latestVer ? ` (latest ${now.latestVer})` : '') + '.\n\n' + (r.output || 'no output'));
        return;
      }
      toast(`${t.label} ${action === 'install' ? 'installed' : 'updated'}`);
      return;
    } else {
      showInstallErr(t, action, r.command, r.output);
    }
  } catch (e) {
    showInstallErr(t, action, '', String(e));
  }
  btn.disabled = false;
  btn.textContent = label;
}

function showInstallErr(t, action, cmd, out) {
  $('ie-title').textContent = `${t.label} ${action} failed`;
  $('ie-cmd').textContent = cmd;
  $('ie-cmd').classList.toggle('hidden', !cmd);
  $('ie-out').textContent = out || 'no output';
  show('install-err');
}

function copy(el) {
  navigator.clipboard.writeText(el.textContent).then(() => toast('copied'));
}

function copyText(s) {
  navigator.clipboard.writeText(s).then(() => toast('copied'));
}

boot();
