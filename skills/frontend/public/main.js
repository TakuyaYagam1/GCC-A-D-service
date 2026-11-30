import { clearSession, getAccessToken, refreshSession, request, saveSession } from "/api.js";

const element = (id) => document.getElementById(id);
const field = (form, name) => String(form.get(name) ?? "").trim();
const pathValue = (value) => encodeURIComponent(value);

const state = {
  organizations: [],
  selectedOrganization: sessionStorage.getItem("skills.organization") || "",
  view: sessionStorage.getItem("skills.view") || "organizations",
  members: [],
  schemas: [],
  issuedCredentials: [],
  heldCredentials: [],
  portfolios: [],
  peerRequests: [],
  peers: [],
  vaultRecords: [],
};

const claimTemplate = [
  { name: "qualification", value_type: "string", visibility: "public" },
  { name: "status", value_type: "string", visibility: "public" },
  { name: "subject_kind", value_type: "string", visibility: "public" },
  { name: "subject_id", value_type: "string", visibility: "private" },
  { name: "evidence_policy", value_type: "string", visibility: "private" },
  { name: "evidence_note", value_type: "string", visibility: "private" },
];

function setNotice(message = "", error = false) {
  const notice = element("notice");
  notice.textContent = message;
  notice.hidden = !message;
  notice.classList.toggle("error", error);
}

function showResult(id, message) {
  const output = element(id);
  output.textContent = message;
  output.hidden = !message;
}

function option(value, label) {
  const item = document.createElement("option");
  item.value = value;
  item.textContent = label;
  return item;
}

function renderOptions(id, items, label, empty, preferred = "") {
  const select = element(id);
  const current = preferred || select.value;
  select.replaceChildren(option("", empty));
  for (const item of items) select.append(option(item.id, label(item)));
  if (items.some((item) => item.id === current)) select.value = current;
  else if (items.length) select.value = items[0].id;
}

function selectedItem(id, items, message) {
  const value = element(id).value;
  const item = items.find((entry) => entry.id === value);
  if (!item) throw new Error(message);
  return item;
}

function activeOrganization() {
  const organization = state.organizations.find((item) => item.id === state.selectedOrganization);
  if (!organization) throw new Error("Create or select an organization first.");
  return organization;
}

function applyPermissions() {
  const role = state.organizations.find((item) => item.id === state.selectedOrganization)?.role || "";
  for (const fieldset of document.querySelectorAll("[data-owner]")) {
    fieldset.disabled = role !== "owner";
  }
  for (const fieldset of document.querySelectorAll("[data-issuer]")) {
    fieldset.disabled = role !== "owner" && role !== "issuer";
  }
}

function showView(name) {
  const names = new Set(["organizations", "qualifications", "credentials", "portfolios", "federation", "recovery"]);
  state.view = names.has(name) ? name : "organizations";
  sessionStorage.setItem("skills.view", state.view);
  for (const view of document.querySelectorAll("[data-view]")) view.hidden = view.dataset.view !== state.view;
  for (const button of document.querySelectorAll("[data-view-target]")) {
    const active = button.dataset.viewTarget === state.view;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  }
}

function showAuth(message = "") {
  element("auth-panel").hidden = false;
  element("workspace").hidden = true;
  element("workspace-nav").hidden = true;
  element("logout").hidden = true;
  element("auth-status").textContent = message;
  element("auth-status").classList.remove("error");
  setNotice();
}

function showWorkspace() {
  element("auth-panel").hidden = true;
  element("workspace").hidden = false;
  element("workspace-nav").hidden = false;
  element("logout").hidden = false;
  showView(state.view);
}

function bindForm(id, action) {
  const form = element(id);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setNotice();
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = true;
    try {
      await action(new FormData(form), form);
    } catch (error) {
      setNotice(error.message || "The request could not be completed.", true);
    } finally {
      submit.disabled = false;
    }
  });
}

function bindButton(id, action) {
  const button = element(id);
  button.addEventListener("click", async () => {
    setNotice();
    button.disabled = true;
    try {
      await action();
    } catch (error) {
      setNotice(error.message || "The request could not be completed.", true);
    } finally {
      button.disabled = false;
    }
  });
}

function renderOrganizations(preferred = state.selectedOrganization) {
  renderOptions(
    "org-select",
    state.organizations,
    (organization) => `${organization.name} · ${organization.role}`,
    "Create an organization first",
    preferred,
  );
  state.selectedOrganization = element("org-select").value;
  sessionStorage.setItem("skills.organization", state.selectedOrganization);
  applyPermissions();
}

function renderMembers() {
  const editableMembers = state.members.filter((member) => member.role !== "owner");
  renderOptions(
    "member-role-user",
    editableMembers,
    (member) => `${member.username} · ${member.role}`,
    "No editable members",
  );
  renderOptions(
    "credential-holder",
    state.members,
    (member) => `${member.username} · ${member.role}`,
    "No organization members",
  );
  const form = element("member-role-form");
  const disabled = editableMembers.length === 0;
  form.elements.user_id.disabled = disabled;
  form.elements.role.disabled = disabled;
  form.querySelector('button[type="submit"]').disabled = disabled;
}

function renderSchemas(preferred = "") {
  for (const id of ["schema-select", "credential-schema", "vault-schema"]) {
    renderOptions(id, state.schemas, (schema) => schema.name, "No qualifications yet", preferred);
  }
}

function credentialEntries() {
  const entries = [];
  const seen = new Set();
  for (const credential of state.heldCredentials) {
    entries.push({ ...credential, source: "held" });
    seen.add(credential.id);
  }
  for (const credential of state.issuedCredentials) {
    if (!seen.has(credential.id)) entries.push({ ...credential, source: "issued" });
  }
  return entries;
}

function renderCredentials(preferred = "") {
  const credentials = credentialEntries();
  const label = (credential) => credential.source === "held"
    ? `${credential.schema_name} · from ${credential.issuer_organization_name}`
    : `${credential.schema_name} · ${credential.holder_username}`;
  renderOptions("credential-select", credentials, label, "No credentials available", preferred);
  renderOptions("proof-credential", credentials, label, "No credentials available", preferred);
}

function renderPortfolios(preferred = "") {
  renderOptions("portfolio-select", state.portfolios, (portfolio) => portfolio.name, "No portfolios yet", preferred);
}

function renderFederation() {
  const pending = state.peerRequests.filter((peerRequest) => peerRequest.status === "pending");
  renderOptions(
    "peer-request-select",
    pending,
    (peerRequest) => `${peerRequest.organization_name} → ${peerRequest.peer_organization_name}`,
    "No pending requests",
  );
  renderOptions(
    "federation-peer-select",
    state.peers,
    (peer) => `${peer.peer_organization_name}${peer.recovery_enabled ? " · recovery" : ""}`,
    "No federation peers",
  );
  renderOptions(
    "capsule-peer-select",
    state.peers.filter((peer) => peer.recovery_enabled),
    (peer) => peer.peer_organization_name,
    "Enable recovery for a peer first",
  );
}

function renderVaultRecords(preferred = "") {
  renderOptions(
    "vault-record-select",
    state.vaultRecords,
    (record) => `${record.schema_name} · ${new Date(record.created_at).toLocaleString()}`,
    "No recovery records",
    preferred,
  );
}

async function loadOrganizations(preferred = state.selectedOrganization) {
  const response = await request("/api/v1/organizations?limit=100");
  state.organizations = response.items;
  renderOrganizations(preferred);
  await loadOrganizationData();
}

async function loadMembers() {
  const role = state.organizations.find((item) => item.id === state.selectedOrganization)?.role;
  if (!state.selectedOrganization || (role !== "owner" && role !== "issuer")) {
    state.members = [];
    renderMembers();
    return;
  }
  const response = await request(`/api/v1/organizations/${pathValue(state.selectedOrganization)}/members?limit=100`);
  state.members = response.items.map((member) => ({ ...member, id: member.user_id }));
  renderMembers();
}

async function loadSchemas(preferred = "") {
  if (!state.selectedOrganization) {
    state.schemas = [];
    renderSchemas();
    return;
  }
  const response = await request(
    `/api/v1/organizations/${pathValue(state.selectedOrganization)}/qualification-schemas?limit=100`,
  );
  state.schemas = response.items;
  renderSchemas(preferred);
}

async function loadCredentials(preferred = "") {
  const held = await request("/api/v1/credentials?limit=100");
  state.heldCredentials = held.items;
  const role = state.organizations.find((item) => item.id === state.selectedOrganization)?.role;
  if (state.selectedOrganization && (role === "owner" || role === "issuer")) {
    const issued = await request(
      `/api/v1/organizations/${pathValue(state.selectedOrganization)}/credentials?limit=100`,
    );
    state.issuedCredentials = issued.items;
  } else {
    state.issuedCredentials = [];
  }
  renderCredentials(preferred);
}

async function loadPortfolios(preferred = "") {
  const response = await request("/api/v1/portfolios?limit=100");
  state.portfolios = response.items;
  renderPortfolios(preferred);
}

async function loadFederation() {
  const role = state.organizations.find((item) => item.id === state.selectedOrganization)?.role;
  if (!state.selectedOrganization || role !== "owner") {
    state.peerRequests = [];
    state.peers = [];
    renderFederation();
    return;
  }
  const base = `/api/v1/organizations/${pathValue(state.selectedOrganization)}`;
  const [requests, peers] = await Promise.all([
    request(`${base}/peer-requests?limit=100`),
    request(`${base}/federation-peers?limit=100`),
  ]);
  state.peerRequests = requests.items;
  state.peers = peers.items.map((peer) => ({ ...peer, id: peer.peer_organization_id }));
  renderFederation();
}

async function loadVaultRecords(preferred = "") {
  const role = state.organizations.find((item) => item.id === state.selectedOrganization)?.role;
  if (!state.selectedOrganization || role !== "owner") {
    state.vaultRecords = [];
    renderVaultRecords();
    return;
  }
  const response = await request(
    `/api/v1/organizations/${pathValue(state.selectedOrganization)}/vault-records?limit=100`,
  );
  state.vaultRecords = response.items;
  renderVaultRecords(preferred);
}

async function loadOrganizationData() {
  applyPermissions();
  if (!state.selectedOrganization) {
    state.members = [];
    state.schemas = [];
    state.issuedCredentials = [];
    state.peerRequests = [];
    state.peers = [];
    state.vaultRecords = [];
    renderMembers();
    renderSchemas();
    renderCredentials();
    renderFederation();
    renderVaultRecords();
    await Promise.all([loadCredentials(), loadPortfolios()]);
    return;
  }
  await Promise.all([
    loadMembers(),
    loadSchemas(),
    loadCredentials(),
    loadPortfolios(),
    loadFederation(),
    loadVaultRecords(),
  ]);
}

function encodeRecoveryToken(capsule) {
  const bytes = new TextEncoder().encode(JSON.stringify(capsule));
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

function decodeRecoveryToken(token) {
  if (!/^[A-Za-z0-9_-]+$/.test(token)) throw new Error("Enter a valid recovery token.");
  const padded = token.replaceAll("-", "+").replaceAll("_", "/").padEnd(Math.ceil(token.length / 4) * 4, "=");
  let capsule;
  try {
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    capsule = JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    throw new Error("Enter a valid recovery token.");
  }
  if (!capsule?.record_id || !capsule?.signature) throw new Error("Enter a valid recovery token.");
  return capsule;
}

async function enterWorkspace() {
  await request("/api/v1/me");
  showWorkspace();
  await loadOrganizations();
}

for (const button of document.querySelectorAll("[data-view-target]")) {
  button.addEventListener("click", () => showView(button.dataset.viewTarget));
}

let authMode = "login";

element("auth-toggle").addEventListener("click", () => {
  authMode = authMode === "login" ? "register" : "login";
  element("auth-heading").textContent = authMode === "login" ? "Sign in" : "Create account";
  element("auth-help").textContent = authMode === "login"
    ? "Use your account to manage credentials, portfolios, and recovery."
    : "Choose a username and a password of at least 12 characters.";
  element("auth-submit").textContent = authMode === "login" ? "Sign in" : "Register";
  element("auth-toggle").textContent = authMode === "login" ? "Create an account" : "I already have an account";
  element("auth-password").minLength = authMode === "login" ? 1 : 12;
  element("auth-password").autocomplete = authMode === "login" ? "current-password" : "new-password";
  element("auth-status").textContent = "";
  element("auth-status").classList.remove("error");
});

element("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const submit = element("auth-submit");
  submit.disabled = true;
  element("auth-status").textContent = "";
  try {
    const username = field(form, "username");
    const password = String(form.get("password") ?? "");
    if (authMode === "register") {
      await request("/api/v1/auth/register", {
        method: "POST",
        auth: false,
        body: { username, password },
      });
      element("auth-password").value = "";
      element("auth-toggle").click();
      element("auth-status").textContent = "Account created. Sign in to continue.";
    } else {
      const session = await request("/api/v1/auth/login", {
        method: "POST",
        auth: false,
        body: { username, password },
      });
      saveSession(session);
      await enterWorkspace();
    }
  } catch (error) {
    element("auth-status").textContent = error.message || "The request could not be completed.";
    element("auth-status").classList.add("error");
  } finally {
    submit.disabled = false;
  }
});

bindButton("logout", async () => {
  try {
    await request("/api/v1/auth/logout", { method: "POST", auth: false, retry: false });
  } catch {
  }
  clearSession();
  showAuth("Signed out.");
});

bindButton("org-reload", async () => {
  await loadOrganizations();
  setNotice("Organizations refreshed.");
});

element("org-select").addEventListener("change", async (event) => {
  state.selectedOrganization = event.target.value;
  sessionStorage.setItem("skills.organization", state.selectedOrganization);
  setNotice();
  try {
    await loadOrganizationData();
  } catch (error) {
    setNotice(error.message || "The organization could not be loaded.", true);
  }
});

bindForm("org-create-form", async (form, htmlForm) => {
  const organization = await request("/api/v1/organizations", {
    method: "POST",
    body: { name: field(form, "name") },
  });
  htmlForm.reset();
  await loadOrganizations(organization.id);
  showResult("org-result", `Created ${organization.name}.`);
});

bindForm("invite-create-form", async (form) => {
  const invitation = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/invitations`,
    { method: "POST", body: { role: field(form, "role") } },
  );
  element("invitation-token-output").value = invitation.token;
  element("invitation-token-result").hidden = false;
  setNotice("Invitation created. Share the token with its recipient.");
});

bindForm("invite-accept-form", async (form, htmlForm) => {
  const membership = await request("/api/v1/invitations/accept", {
    method: "POST",
    body: { token: field(form, "token") },
  });
  htmlForm.reset();
  await loadOrganizations(membership.organization_id);
  setNotice(`Joined ${membership.organization_name}.`);
});

bindButton("members-reload", async () => {
  await loadMembers();
  setNotice("Members refreshed.");
});

bindForm("member-role-form", async (form) => {
  const member = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/members/${pathValue(field(form, "user_id"))}`,
    { method: "PATCH", body: { role: field(form, "role") } },
  );
  await loadMembers();
  showResult("member-result", `${member.username} is now ${member.role}.`);
});

bindButton("schemas-reload", async () => {
  await loadSchemas();
  setNotice("Qualifications refreshed.");
});

bindForm("schema-create-form", async (form, htmlForm) => {
  const schema = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/qualification-schemas`,
    {
      method: "POST",
      body: { name: field(form, "name"), claims: claimTemplate },
    },
  );
  htmlForm.reset();
  await loadSchemas(schema.id);
  showResult("schema-result", `Created ${schema.name}.`);
});

bindButton("credentials-reload", async () => {
  await loadCredentials();
  setNotice("Credentials refreshed.");
});

bindForm("credential-create-form", async (form, htmlForm) => {
  const schema = selectedItem("credential-schema", state.schemas, "Select a qualification.");
  const holder = selectedItem("credential-holder", state.members, "Select a holder.");
  const credential = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/credentials`,
    {
      method: "POST",
      body: {
        schema_id: schema.id,
        holder_id: holder.user_id,
        claims: {
          status: field(form, "status"),
          subject_kind: field(form, "subject_kind"),
          evidence_policy: field(form, "evidence_policy"),
          evidence_note: field(form, "evidence_note"),
        },
      },
    },
  );
  htmlForm.reset();
  await loadCredentials(credential.id);
  showResult("credential-result", `Issued ${schema.name} to ${holder.username}.`);
});

bindButton("credential-public", async () => {
  const summary = selectedItem("credential-select", credentialEntries(), "Select a credential.");
  const credential = await request(`/api/v1/credentials/${pathValue(summary.id)}`, { auth: false });
  const claims = credential.public_claims;
  showResult(
    "credential-access-result",
    `${claims.qualification || summary.schema_name}\nStatus: ${claims.status || "not supplied"}\nSubject: ${claims.subject_kind || "not supplied"}`,
  );
});

bindButton("credential-evidence", async () => {
  const summary = selectedItem("credential-select", credentialEntries(), "Select a credential.");
  if (summary.source !== "held") throw new Error("Select a credential held by your account.");
  const proofs = [];
  for (const claim of ["evidence_policy", "subject_id"]) {
    const response = await request(
      `/api/v1/credentials/${pathValue(summary.id)}/proofs/holder/${claim}`,
    );
    proofs.push(response.proof);
  }
  const grant = await request(`/api/v1/credentials/${pathValue(summary.id)}/evidence-grants`, {
    method: "POST",
    body: { proofs },
  });
  const evidence = await request(`/api/v1/credentials/${pathValue(summary.id)}/evidence`, {
    headers: { "X-Evidence-Grant": grant.token },
  });
  showResult("credential-access-result", evidence.evidence_note);
});

bindForm("proof-form", async (form) => {
  const credentialID = field(form, "credential_id");
  const proofType = field(form, "proof_type");
  const claimName = field(form, "claim_name");
  const response = await request(
    `/api/v1/credentials/${pathValue(credentialID)}/proofs/${proofType}/${pathValue(claimName)}`,
    { auth: proofType === "holder" },
  );
  showResult("proof-result", `${response.proof.claim_name}: ${response.proof.value}`);
});

bindButton("portfolios-reload", async () => {
  await loadPortfolios();
  setNotice("Portfolios refreshed.");
});

bindForm("portfolio-create-form", async (form, htmlForm) => {
  const portfolio = await request("/api/v1/portfolios", {
    method: "POST",
    body: {
      name: field(form, "name"),
      holder_message: field(form, "holder_message"),
    },
  });
  htmlForm.reset();
  await loadPortfolios(portfolio.id);
  showResult("portfolio-result", `Created ${portfolio.name}.`);
});

bindButton("portfolio-private", async () => {
  const portfolio = selectedItem("portfolio-select", state.portfolios, "Select a portfolio.");
  const result = await request(`/api/v1/portfolios/${pathValue(portfolio.id)}/private/recommendation`);
  showResult("portfolio-access-result", result.holder_message);
});

bindForm("package-upload-form", async (form, htmlForm) => {
  const portfolio = selectedItem("portfolio-select", state.portfolios, "Select a portfolio.");
  const archive = form.get("archive");
  if (!(archive instanceof File) || !archive.name) throw new Error("Choose a TAR archive.");
  if (archive.size > 1048576) throw new Error("The archive must be 1 MiB or smaller.");
  const body = new FormData();
  body.append("archive", archive, archive.name);
  await request(`/api/v1/portfolios/${pathValue(portfolio.id)}/packages`, {
    method: "POST",
    body,
  });
  htmlForm.reset();
  setNotice(`Uploaded a package to ${portfolio.name}.`);
});

bindButton("portfolio-preview", async () => {
  const portfolio = selectedItem("portfolio-select", state.portfolios, "Select a portfolio.");
  const result = await request(`/api/v1/portfolios/${pathValue(portfolio.id)}/preview`, { method: "POST" });
  const values = Object.entries(result.sample || {}).map(([key, value]) => `${key}: ${String(value)}`).join("\n");
  showResult("portfolio-access-result", values || "The sample is empty.");
});

bindButton("key-create", async () => {
  const key = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/federation-keys/managed`,
    { method: "POST" },
  );
  showResult("peer-result", `Created federation key ${key.key_id}.`);
});

bindButton("key-read", async () => {
  const key = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/federation-key`,
    { auth: false },
  );
  showResult("peer-result", `${key.key_id}\n${key.public_key}`);
});

bindForm("peer-search-form", async (form) => {
  const query = new URLSearchParams({ query: field(form, "query"), limit: "50" });
  const response = await request(`/api/v1/organizations/directory?${query}`);
  const organizations = response.items.filter((organization) => organization.id !== state.selectedOrganization);
  renderOptions("peer-directory", organizations, (organization) => organization.name, "No matching organizations");
  renderOptions("edge-import-peer", organizations, (organization) => organization.name, "No matching organizations");
});

bindForm("peer-create-form", async (form) => {
  const peerRequest = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/peer-requests`,
    {
      method: "POST",
      body: { peer_organization_id: field(form, "peer_organization_id") },
    },
  );
  await loadFederation();
  showResult("peer-result", `Federation request created. It expires ${new Date(peerRequest.expires_at).toLocaleString()}.`);
});

bindButton("federation-reload", async () => {
  await loadFederation();
  setNotice("Federation refreshed.");
});

bindButton("peer-approve", async () => {
  const peerRequest = selectedItem("peer-request-select", state.peerRequests, "Select a pending request.");
  await request(`/api/v1/peer-requests/${pathValue(peerRequest.id)}/approvals`, {
    method: "POST",
    body: { organization_id: activeOrganization().id },
  });
  await loadFederation();
  setNotice("Federation request approved.");
});

bindButton("peer-promote", async () => {
  const peer = selectedItem("federation-peer-select", state.peers, "Select a federation peer.");
  await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/federation-edges/${pathValue(peer.id)}/recovery`,
    { method: "POST" },
  );
  await loadFederation();
  setNotice(`Recovery enabled for ${peer.peer_organization_name}.`);
});

bindForm("key-import-form", async (form) => {
  const key = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/federation-keys/import`,
    {
      method: "POST",
      body: {
        key_id: field(form, "key_id"),
        public_key: field(form, "public_key"),
        proof_of_possession: field(form, "proof_of_possession"),
      },
    },
  );
  showResult("peer-result", `Imported federation key ${key.key_id}.`);
});

bindForm("edge-import-form", async (form) => {
  await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/federation-edges/import`,
    {
      method: "POST",
      body: {
        peer_organization_id: field(form, "peer_organization_id"),
        signature: field(form, "signature"),
      },
    },
  );
  await loadFederation();
  setNotice("Peer relation imported.");
});

bindButton("vault-reload", async () => {
  await loadVaultRecords();
  setNotice("Recovery records refreshed.");
});

bindForm("vault-create-form", async (form, htmlForm) => {
  const schema = selectedItem("vault-schema", state.schemas, "Select a qualification.");
  const record = await request(
    `/api/v1/organizations/${pathValue(activeOrganization().id)}/vault-records`,
    {
      method: "POST",
      body: {
        schema_id: schema.id,
        audit_phrase: field(form, "audit_phrase"),
      },
    },
  );
  htmlForm.reset();
  await loadVaultRecords(record.id);
  showResult("vault-result", `Created a recovery record for ${schema.name}.`);
});

bindButton("vault-read", async () => {
  const record = selectedItem("vault-record-select", state.vaultRecords, "Select a recovery record.");
  await request(`/api/v1/vault-records/${pathValue(record.id)}`);
  showResult("vault-result", `${record.schema_name}\nCreated ${new Date(record.created_at).toLocaleString()}`);
});

bindButton("capsule-create", async () => {
  const record = selectedItem("vault-record-select", state.vaultRecords, "Select a recovery record.");
  const peer = selectedItem("capsule-peer-select", state.peers, "Select a recovery delegate.");
  const capsule = await request(`/api/v1/vault-records/${pathValue(record.id)}/capsules`, {
    method: "POST",
    body: { delegate_organization_id: peer.id },
  });
  const token = encodeRecoveryToken(capsule);
  element("capsule-token-output").value = token;
  element("recover-form").elements.token.value = token;
  setNotice("Recovery token created. Transfer it to the delegate.");
});

bindForm("recover-form", async (form) => {
  const capsule = decodeRecoveryToken(field(form, "token"));
  const recovered = await request(`/api/v1/vault-records/${pathValue(capsule.record_id)}/recover`, {
    method: "POST",
    body: { capsule },
  });
  showResult("recover-result", recovered.audit_phrase);
});

(async function bootstrap() {
  try {
    if (!getAccessToken()) await refreshSession();
    await enterWorkspace();
  } catch {
    clearSession();
    showAuth();
  }
})();
