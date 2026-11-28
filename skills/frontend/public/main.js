import { clearSession, getAccessToken, refreshSession, request, saveSession } from "/api.js";

const state = {
  organizations: [],
  selectedOrganization: sessionStorage.getItem("skills.organization") || "",
  nextOrganizationCursor: "",
  view: sessionStorage.getItem("skills.view") || "organizations",
};

const element = (id) => document.getElementById(id);
const field = (form, name) => String(form.get(name) ?? "").trim();

function setNotice(message = "", error = false) {
  const notice = element("notice");
  notice.textContent = message;
  notice.hidden = !message;
  notice.classList.toggle("error", error);
}

function showOutput(id, value) {
  const output = element(id);
  output.textContent = JSON.stringify(value, null, 2);
  output.hidden = false;
}

function readJSON(form, name, description) {
  const source = field(form, name);
  try {
    return JSON.parse(source);
  } catch {
    throw new Error(`${description} must be valid JSON.`);
  }
}

function organizationId() {
  const id = state.selectedOrganization;
  if (!id) throw new Error("Create or select an organization first.");
  return id;
}

function pathId(value) {
  return encodeURIComponent(value);
}

const views = new Set(["organizations", "qualifications", "credentials", "portfolios", "federation", "recovery"]);

function showView(name) {
  const selected = views.has(name) ? name : "organizations";
  state.view = selected;
  sessionStorage.setItem("skills.view", selected);
  for (const view of document.querySelectorAll("[data-view]")) {
    view.hidden = view.dataset.view !== selected;
  }
  for (const button of document.querySelectorAll("[data-view-target]")) {
    const active = button.dataset.viewTarget === selected;
    button.classList.toggle("active", active);
    button.setAttribute("aria-current", active ? "page" : "false");
  }
}

function bindForm(id, action) {
  const form = element(id);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    setNotice();
    const submit = form.querySelector('[type="submit"]');
    submit.disabled = true;
    try {
      await action(new FormData(form));
    } catch (error) {
      setNotice(error.message || "The request could not be completed.", true);
    } finally {
      submit.disabled = false;
    }
  });
}

function bindAction(id, action) {
  element(id).addEventListener("click", async () => {
    setNotice();
    const button = element(id);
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

function renderOrganizations(preferred = state.selectedOrganization) {
  const select = element("org-select");
  select.replaceChildren();
  if (!state.organizations.length) {
    const option = document.createElement("option");
    option.value = "";
    option.textContent = "No organizations yet";
    select.append(option);
    state.selectedOrganization = "";
  } else {
    for (const organization of state.organizations) {
      const option = document.createElement("option");
      option.value = organization.id;
      option.textContent = `${organization.name} · ${organization.role}`;
      select.append(option);
    }
    state.selectedOrganization = state.organizations.some((item) => item.id === preferred)
      ? preferred
      : state.organizations[0].id;
    select.value = state.selectedOrganization;
  }
  sessionStorage.setItem("skills.organization", state.selectedOrganization);
  const approvalOrganization = element("approval-organization-id");
  if (!approvalOrganization.value && state.selectedOrganization) {
    approvalOrganization.value = state.selectedOrganization;
  }
}

async function loadOrganizations(preferred = state.selectedOrganization, cursor = "") {
  const query = new URLSearchParams({ limit: "100" });
  if (cursor) query.set("cursor", cursor);
  const response = await request(`/api/v1/organizations?${query}`);
  state.organizations = cursor
    ? [...state.organizations, ...response.items]
    : response.items;
  state.nextOrganizationCursor = response.next_cursor || "";
  renderOrganizations(preferred);
  element("org-more").hidden = !state.nextOrganizationCursor;
}

function setRecentSchema(schema) {
  if (!schema?.id) return;
  for (const id of ["schema-id-read", "credential-schema-id", "vault-schema-id"]) {
    element(id).value = schema.id;
  }
}

async function enterWorkspace() {
  await request("/api/v1/me");
  showWorkspace();
  await loadOrganizations();
}

const authForm = element("auth-form");
let authMode = "login";

for (const button of document.querySelectorAll("[data-view-target]")) {
  button.addEventListener("click", () => showView(button.dataset.viewTarget));
}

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

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  element("auth-status").textContent = "";
  element("auth-submit").disabled = true;
  const data = new FormData(authForm);
  const username = field(data, "username");
  const password = String(data.get("password") ?? "");
  try {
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
    element("auth-status").classList.remove("error");
    element("auth-status").textContent = error.message || "The request could not be completed.";
    element("auth-status").classList.add("error");
  } finally {
    element("auth-submit").disabled = false;
  }
});


bindAction("logout", async () => {
  let message = "Signed out.";
  try {
    await request("/api/v1/auth/logout", { method: "POST", auth: false, retry: false });
  } catch (error) {
    message = `Signed out locally; logout request failed: ${error.message}`;
  }
  clearSession();
  showAuth(message);
});

bindAction("org-reload", async () => {
  await loadOrganizations();
  setNotice("Organizations refreshed.");
});

bindAction("org-more", async () => {
  await loadOrganizations(state.selectedOrganization, state.nextOrganizationCursor);
});

element("org-select").addEventListener("change", (event) => {
  state.selectedOrganization = event.target.value;
  sessionStorage.setItem("skills.organization", state.selectedOrganization);
  if (state.selectedOrganization) {
    element("approval-organization-id").value = state.selectedOrganization;
  }
});

bindForm("org-create-form", async (form) => {
  const organization = await request("/api/v1/organizations", {
    method: "POST",
    body: { name: field(form, "name") },
  });
  showOutput("org-output", organization);
  await loadOrganizations(organization.id);
});

bindForm("org-read-form", async (form) => {
  const organization = await request(`/api/v1/organizations/${pathId(field(form, "organization_id"))}`);
  showOutput("org-read-output", organization);
});

bindForm("invite-create-form", async (form) => {
  const invitation = await request(`/api/v1/organizations/${pathId(organizationId())}/invitations`, {
    method: "POST",
    body: { role: field(form, "role") },
  });
  showOutput("invite-output", invitation);
});

bindForm("invite-accept-form", async (form) => {
  const membership = await request("/api/v1/invitations/accept", {
    method: "POST",
    body: { token: field(form, "token") },
  });
  showOutput("invite-accept-output", membership);
  await loadOrganizations(membership.organization_id);
});

bindAction("members-load", async () => {
  const query = new URLSearchParams({ limit: "100" });
  const members = await request(`/api/v1/organizations/${pathId(organizationId())}/members?${query}`);
  showOutput("members-output", members);
});

bindForm("member-role-form", async (form) => {
  const updated = await request(
    `/api/v1/organizations/${pathId(organizationId())}/members/${pathId(field(form, "user_id"))}`,
    { method: "PATCH", body: { role: field(form, "role") } },
  );
  showOutput("member-role-output", updated);
});

bindForm("schema-create-form", async (form) => {
  const schema = await request(`/api/v1/organizations/${pathId(organizationId())}/qualification-schemas`, {
    method: "POST",
    body: { name: field(form, "name"), claims: readJSON(form, "claims", "Claims") },
  });
  setRecentSchema(schema);
  showOutput("schema-output", schema);
});

bindForm("schema-read-form", async (form) => {
  const schema = await request(`/api/v1/qualification-schemas/${pathId(field(form, "schema_id"))}`, { auth: false });
  setRecentSchema(schema);
  showOutput("schema-read-output", schema);
});

bindForm("credential-create-form", async (form) => {
  const credential = await request(`/api/v1/organizations/${pathId(organizationId())}/credentials`, {
    method: "POST",
    body: {
      schema_id: field(form, "schema_id"),
      holder_id: field(form, "holder_id"),
      claims: readJSON(form, "claims", "Claim values"),
    },
  });
  element("credential-id-read").value = credential.id;
  element("proof-credential-id").value = credential.id;
  element("grant-credential-id").value = credential.id;
  element("evidence-credential-id").value = credential.id;
  showOutput("credential-output", credential);
});

bindForm("credential-read-form", async (form) => {
  const credential = await request(`/api/v1/credentials/${pathId(field(form, "credential_id"))}`, { auth: false });
  showOutput("credential-read-output", credential);
});

bindForm("proof-form", async (form) => {
  const type = field(form, "proof_type");
  const credentialId = pathId(field(form, "credential_id"));
  const claimName = pathId(field(form, "claim_name"));
  const proof = await request(
    `/api/v1/credentials/${credentialId}/proofs/${type}/${claimName}`,
    { auth: type === "holder" },
  );
  showOutput("proof-output", proof);
});

bindForm("grant-form", async (form) => {
  const credentialId = field(form, "credential_id");
  const grant = await request(`/api/v1/credentials/${pathId(credentialId)}/evidence-grants`, {
    method: "POST",
    body: { proofs: readJSON(form, "proofs", "Disclosure proofs") },
  });
  element("evidence-credential-id").value = credentialId;
  element("evidence-grant-token").value = grant.token;
  showOutput("grant-output", grant);
});

bindForm("evidence-form", async (form) => {
  const credentialId = field(form, "credential_id");
  const evidence = await request(`/api/v1/credentials/${pathId(credentialId)}/evidence`, {
    headers: { "X-Evidence-Grant": field(form, "grant_token") },
  });
  showOutput("evidence-output", evidence);
});

bindForm("portfolio-create-form", async (form) => {
  const portfolio = await request("/api/v1/portfolios", {
    method: "POST",
    body: { name: field(form, "name"), holder_message: field(form, "holder_message") },
  });
  for (const id of ["portfolio-id-private", "portfolio-id-upload", "portfolio-id-preview"]) {
    element(id).value = portfolio.id;
  }
  showOutput("portfolio-output", portfolio);
});
bindForm("portfolio-read-form", async (form) => {
  const portfolio = await request(`/api/v1/portfolios/${pathId(field(form, "portfolio_id"))}`);
  showOutput("portfolio-read-output", portfolio);
});

bindForm("portfolio-private-form", async (form) => {
  const result = await request(`/api/v1/portfolios/${pathId(field(form, "portfolio_id"))}/private/recommendation`);
  showOutput("portfolio-private-output", result);
});

bindForm("package-upload-form", async (form) => {
  const archive = form.get("archive");
  if (!(archive instanceof File) || !archive.name) throw new Error("Choose a TAR archive.");
  if (archive.size > 1048576) throw new Error("The archive must be 1 MiB or smaller.");
  const body = new FormData();
  body.append("archive", archive, archive.name);
  const result = await request(`/api/v1/portfolios/${pathId(field(form, "portfolio_id"))}/packages`, {
    method: "POST",
    body,
  });
  showOutput("package-output", result);
});

bindForm("preview-form", async (form) => {
  const result = await request(`/api/v1/portfolios/${pathId(field(form, "portfolio_id"))}/preview`, { method: "POST" });
  showOutput("preview-output", result);
});

bindForm("key-read-form", async () => {
  const key = await request(`/api/v1/organizations/${pathId(organizationId())}/federation-key`, { auth: false });
  showOutput("key-output", key);
});

bindForm("key-create-form", async () => {
  const key = await request(`/api/v1/organizations/${pathId(organizationId())}/federation-keys/managed`, { method: "POST" });
  showOutput("key-output", key);
});

bindForm("key-import-form", async (form) => {
  const key = await request(`/api/v1/organizations/${pathId(organizationId())}/federation-keys/import`, {
    method: "POST",
    body: {
      key_id: field(form, "key_id"),
      public_key: field(form, "public_key"),
      proof_of_possession: field(form, "proof_of_possession"),
    },
  });
  showOutput("key-import-output", key);
});

bindForm("peer-create-form", async (form) => {
  const peerRequest = await request(`/api/v1/organizations/${pathId(organizationId())}/peer-requests`, {
    method: "POST",
    body: { peer_organization_id: field(form, "peer_organization_id") },
  });
  element("peer-request-id").value = peerRequest.id;
  showOutput("peer-create-output", peerRequest);
});

bindForm("peer-approve-form", async (form) => {
  const body = { organization_id: field(form, "organization_id") };
  const signature = field(form, "signature");
  if (signature) body.signature = signature;
  const result = await request(`/api/v1/peer-requests/${pathId(field(form, "request_id"))}/approvals`, {
    method: "POST",
    body,
  });
  showOutput("peer-approve-output", result);
});

bindForm("edge-import-form", async (form) => {
  const edge = await request(`/api/v1/organizations/${pathId(organizationId())}/federation-edges/import`, {
    method: "POST",
    body: {
      peer_organization_id: field(form, "peer_organization_id"),
      signature: field(form, "signature"),
    },
  });
  showOutput("edge-import-output", edge);
});

bindAction("edges-load", async () => {
  const query = new URLSearchParams({ limit: "100" });
  const edges = await request(`/api/v1/organizations/${pathId(organizationId())}/federation-edges?${query}`);
  showOutput("edges-output", edges);
});

bindForm("recovery-promote-form", async (form) => {
  const result = await request(
    `/api/v1/organizations/${pathId(organizationId())}/federation-edges/${pathId(field(form, "delegate_organization_id"))}/recovery`,
    { method: "POST" },
  );
  showOutput("recovery-promote-output", result || { status: "promoted" });
});

bindForm("vault-create-form", async (form) => {
  const record = await request(`/api/v1/organizations/${pathId(organizationId())}/vault-records`, {
    method: "POST",
    body: { schema_id: field(form, "schema_id"), audit_phrase: field(form, "audit_phrase") },
  });
  for (const id of ["vault-record-id-read", "capsule-record-id", "recover-record-id"]) {
    element(id).value = record.id;
  }
  showOutput("vault-output", record);
});

bindForm("vault-read-form", async (form) => {
  const record = await request(`/api/v1/vault-records/${pathId(field(form, "record_id"))}`);
  showOutput("vault-read-output", record);
});

bindForm("capsule-form", async (form) => {
  const capsule = await request(`/api/v1/vault-records/${pathId(field(form, "record_id"))}/capsules`, {
    method: "POST",
    body: { delegate_organization_id: field(form, "delegate_organization_id") },
  });
  element("recover-capsule").value = JSON.stringify(capsule, null, 2);
  showOutput("capsule-output", capsule);
});

bindForm("recover-form", async (form) => {
  const recovered = await request(`/api/v1/vault-records/${pathId(field(form, "record_id"))}/recover`, {
    method: "POST",
    body: { capsule: readJSON(form, "capsule", "Recovery capsule") },
  });
  showOutput("recover-output", recovered);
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
