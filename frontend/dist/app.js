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
  const userKind = $('k-kind').value === 'user';
  $('k-fields').innerHTML = p.fields
    .filter(f => !(userKind && f.sensitive))
    .map(f => `<div>
        <label>${esc(f.label)}${f.optional ? ' <span class="muted">(optional)</span>' : ''}</label>
        <input data-field="${f.name}" type="${f.sensitive ? 'password' : 'text'}"
               placeholder="${editingCred && f.sensitive ? 'unchanged' : ''}">
      </div>`).join('');

  // help follows whatever the form is set to
  if (!$('cred-help').classList.contains('hidden')) renderCredHelp();
}

// ---- credential help ----

// How to mint each kind of principal, per cloud. Click a block to copy it.
// Kept as data so a changed CLI is an edit rather than a rewrite.
const CRED_HELP = {
  azurerm: {
    service: {
      what: 'An app registration (service principal) with a client secret.',
      cli: `az login
az ad sp create-for-rbac --name credenza --role Contributor \\
  --scopes /subscriptions/<subscription-id>`,
      cliNote: 'appId is the Client ID, password is the Client Secret, tenant is the Tenant ID. The secret is only printed once.',
      pwsh: `Connect-AzAccount
$sp = New-AzADServicePrincipal -DisplayName credenza \`
  -Role Contributor -Scope /subscriptions/<subscription-id>
$sp.AppId                           # client id
$sp.PasswordCredentials.SecretText  # client secret
(Get-AzContext).Tenant.Id           # tenant id`,
      pwshNote: 'Needs the Az module - Install-Module Az -Scope CurrentUser.',
      ui: [
        'Entra ID &rarr; App registrations &rarr; New registration. Name it, register.',
        'On the overview page copy <b>Application (client) ID</b> and <b>Directory (tenant) ID</b>.',
        'Certificates &amp; secrets &rarr; New client secret &rarr; copy the <b>Value</b>, not the Secret ID. It is never shown again.',
        'Subscription &rarr; Access control (IAM) &rarr; Add role assignment &rarr; Contributor &rarr; assign it to the app.',
      ],
    },
    user: {
      what: 'Nothing to create - you sign in as yourself, only the tenant is stored.',
      cli: `az account show --query tenantId -o tsv`,
      cliNote: 'Run it in a normal shell to find the tenant you want. Credenza does the login itself with az login --use-device-code at launch.',
      ui: ['Entra ID &rarr; Overview &rarr; copy the <b>Tenant ID</b>. That is the only field needed.'],
    },
  },

  aws: {
    service: {
      what: 'An IAM user with an access key. Role chaining belongs on the context, not here.',
      cli: `aws iam create-user --user-name credenza
aws iam attach-user-policy --user-name credenza \\
  --policy-arn arn:aws:iam::aws:policy/ReadOnlyAccess
aws iam create-access-key --user-name credenza`,
      cliNote: 'The last command prints AccessKeyId and SecretAccessKey - the secret only once. Swap the policy for whatever the account actually needs.',
      pwsh: `Install-Module AWS.Tools.IdentityManagement -Scope CurrentUser
New-IAMUser -UserName credenza
Register-IAMUserPolicy -UserName credenza \`
  -PolicyArn arn:aws:iam::aws:policy/ReadOnlyAccess
New-IAMAccessKey -UserName credenza`,
      ui: [
        'IAM &rarr; Users &rarr; Create user.',
        'Set permissions &rarr; attach a policy directly, or put the user in a group.',
        'Open the user &rarr; Security credentials &rarr; Create access key &rarr; pick <b>Application running outside AWS</b>.',
        'Copy the <b>Access key</b> and <b>Secret access key</b> before leaving the page.',
      ],
    },
    user: {
      what: 'IAM Identity Center (SSO). No secret is stored - just the start URL and region.',
      cli: `aws configure sso`,
      cliNote: 'Run it once to find your start URL and region, then put those two here. Credenza runs aws sso login itself at launch.',
      ui: ['IAM Identity Center &rarr; Settings &rarr; copy the <b>AWS access portal URL</b> and the region it lives in.'],
    },
  },

  google: {
    service: {
      what: 'A service account plus a JSON key - paste the whole file into the field.',
      cli: `gcloud iam service-accounts create credenza --display-name Credenza
gcloud projects add-iam-policy-binding <project-id> \\
  --member serviceAccount:credenza@<project-id>.iam.gserviceaccount.com \\
  --role roles/viewer
gcloud iam service-accounts keys create credenza-key.json \\
  --iam-account credenza@<project-id>.iam.gserviceaccount.com`,
      cliNote: 'Open credenza-key.json and paste the whole thing into Service Account JSON.',
      pwshNote: 'gcloud has no PowerShell module - the commands above are the only way, and they run fine inside pwsh.',
      ui: [
        'IAM &amp; Admin &rarr; Service Accounts &rarr; Create service account.',
        'Grant it a role on the project - Viewer is enough to start.',
        'Open the account &rarr; Keys &rarr; Add key &rarr; Create new key &rarr; <b>JSON</b>. The file downloads once.',
        'Paste the file contents into Service Account JSON.',
      ],
    },
    user: {
      what: 'Nothing to create - you sign in as yourself and the project is set on the context.',
      cli: `gcloud projects list`,
      cliNote: 'Find the project id you want. Credenza runs gcloud auth login at launch.',
      ui: ['Console &rarr; project picker &rarr; copy the <b>Project ID</b>, not the display name.'],
    },
  },

  kubernetes: {
    service: {
      what: 'A service account token, plus the API server address and its CA cert.',
      cli: `kubectl create serviceaccount credenza -n default
kubectl create clusterrolebinding credenza --clusterrole=view \\
  --serviceaccount=default:credenza
kubectl create token credenza -n default --duration=8760h
kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}'
kubectl config view --minify --raw \\
  -o jsonpath='{.clusters[0].cluster.certificate-authority-data}'`,
      cliNote: 'Third command prints the token, fourth the API server, fifth the base64 CA cert. Run these against your normal kubeconfig, not inside a Credenza session.',
      pwshNote: 'kubectl is a plain CLI - the same commands work in pwsh, no module needed.',
      ui: [
        'No portal for this one - the token has to come from kubectl.',
        'On a managed cluster (AKS / EKS / GKE) the <b>API server endpoint</b> and <b>CA certificate</b> are on the cluster detail page in the cloud console.',
      ],
    },
  },
};

function toggleCredHelp() {
  const el = $('cred-help');
  if (el.classList.contains('hidden')) {
    renderCredHelp();
    show('cred-help');
  } else {
    hide('cred-help');
  }
}

function renderCredHelp() {
  const prov = providers.find(p => p.id === $('k-prov').value);
  const byKind = CRED_HELP[$('k-prov').value];
  if (!prov || !byKind) return;
  // kubernetes has no user-principal flow, so fall back to the one it does have
  const kind = byKind[$('k-kind').value] ? $('k-kind').value : 'service';
  const h = byKind[kind];

  let out = `<div class="hint-title">${esc(prov.label)} &middot; ${kind === 'user' ? 'user principal' : 'service principal'}</div>
    <p>${esc(h.what)}</p>`;

  if (h.cli) {
    out += `<div class="hint-sec">CLI</div>
      <code class="cmd" onclick="copy(this)">${esc(h.cli)}</code>`;
    if (h.cliNote) out += `<p class="muted">${esc(h.cliNote)}</p>`;
  }
  if (h.pwsh || h.pwshNote) {
    out += '<div class="hint-sec">PowerShell</div>';
    if (h.pwsh) out += `<code class="cmd" onclick="copy(this)">${esc(h.pwsh)}</code>`;
    if (h.pwshNote) out += `<p class="muted">${esc(h.pwshNote)}</p>`;
  }
  if (h.ui) {
    out += `<div class="hint-sec">In the portal</div><ol>${h.ui.map(l => `<li>${l}</li>`).join('')}</ol>`;
  }
  $('cred-help').innerHTML = out;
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
      { key: 'roleArn', label: 'Role to assume', ph: 'arn:aws:iam::123456789012:role/Admin', optional: true },
      { key: 'externalId', label: 'External ID', optional: true },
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

function showContextForm() {
  clearContextForm();
  show('ctx-form');
}

function clearContextForm() {
  $('c-name').value = '';
  $('c-strict').checked = false;
  $('ctx-err').textContent = '';
  renderTargetFields();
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
  $('c-target').innerHTML = t.fields.map(f => `<div>
      <label>${esc(f.label)}${f.optional ? ' <span class="muted">(optional)</span>' : ''}</label>
      <input data-key="${f.key}" placeholder="${esc(f.ph || '')}">
    </div>`).join('');
}

async function saveContext() {
  const c = {
    name: $('c-name').value,
    credentialId: $('c-cred').value,
    subscription: '', project: '', region: '', roleArn: '', externalId: '',
    color: $('c-color').value,
    shell: $('c-shell').value,
    strict: $('c-strict').checked,
  };
  document.querySelectorAll('#c-target input').forEach(i => c[i.dataset.key] = i.value);
  try {
    await api().SaveContext(c);
    hide('ctx-form');
    clearContextForm();
    await loadContexts();
    toast('context saved');
  } catch (e) { $('ctx-err').textContent = e; }
}

async function loadContexts() {
  const list = await api().Contexts();
  $('ctx-list').innerHTML = list.length ? list.map(c => {
    const cred = creds.find(x => x.id === c.credentialId);
    const target = c.subscription || c.project || c.roleArn || '';
    return `<div class="item">
      <div class="grow">
        <div class="name">${esc(c.name)}${c.strict ? ' <span class="pill">strict</span>' : ''}</div>
        <div class="sub">${esc(cred ? cred.name : '?')}${target ? ' &rarr; ' + esc(target) : ''} &middot; ${esc(shellLabel(cred && cred.provider, c.shell))}</div>
      </div>
      <button onclick="preview('${c.id}')">Preview</button>
      <button onclick="purge('${c.id}')">Sign out</button>
      <button class="danger" onclick="delCtx('${c.id}')">Delete</button>
      <!-- <button onclick="launchPwsh('${c.id}')">PowerShell</button> -->
      <button class="primary" onclick="launch('${c.id}')">Launch</button>
    </div>`;
  }).join('') : '<p class="muted">No contexts yet.</p>';
}

async function launch(id) {
  try { await api().Launch(id); toast('terminal opening'); }
  catch (e) { toast(String(e), true); }
}

async function preview(id) {
  try {
    $('preview-body').textContent = await api().PreviewContext(id);
    show('preview');
  } catch (e) { toast(String(e), true); }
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
  try { st = await api().CLIStatus(); } catch (e) { return ''; }
  const pill = st.installed
    ? '<span class="pill ok">installed</span>'
    : '<span class="pill bad">not installed</span>';
  const btn = st.canInstall && !st.installed
    ? '<button onclick="installCli(this)">Install</button>' : '';
  const sub = st.installed ? st.path : (st.note || '');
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

boot();
