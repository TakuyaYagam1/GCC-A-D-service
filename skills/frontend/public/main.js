import { clearSession, getAccessToken, refreshSession, request, saveSession } from "/api.js";

const schemaStorageKey = "skills.schemas";
const capsuleStorageKey = "skills.capsules";

function storedItems(key) {
  try {
    const value = JSON.parse(sessionStorage.getItem(key) || "[]");
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

function storeItems(key, items) {
  sessionStorage.setItem(key, JSON.stringify(items));
}

const state = {
  organizations: [],
  selectedOrganization: sessionStorage.getItem("skills.organization") || "",
  nextOrganizationCursor: "",
  view: sessionStorage.getItem("skills.view") || "organizations",
  schemas: storedItems(schemaStorageKey),
  proofs: [],
  capsules: storedItems(capsuleStorageKey),
};

const element = (id) => document.getElementById(id);
const field = (form, name) => String(form.get(name) ?? "").trim();

function setNotice(message = "", error = false) {
  const notice = element("notice");
  notice.textContent = message;
  notice.hidden = !message;
  notice.classList.toggle("error", error);
}

function outputName(value) {
  return value
    .replaceAll("_", " ")
    .replace(/\b\w/g, (character) => character.toUpperCase());
}

function outputLines(value, prefix = "", lines = []) {
  if (Array.isArray(value)) {
    if (!value.length) lines.push(`${prefix || "Items"}: None`);
    value.forEach((item, index) => outputLines(item, `${prefix || "Item"} ${index + 1}`, lines));
    return lines;
  }
  if (value && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) {
      outputLines(item, prefix ? `${prefix} · ${outputName(key)}` : outputName(key), lines);
    }
    return lines;
  }
  lines.push(`${prefix || "Value"}: ${value ?? "None"}`);
  return lines;
}

function showOutput(id, value) {
  const output = element(id);
  output.textContent = outputLines(value).join("\n");
  output.hidden = false;
}

function organizationId() {
  const id = state.selectedOrganization;
  if (!id) throw new Error("Create or select an organization first.");
  return id;
}

function pathId(value) {
  return encodeURIComponent(value);
}

function makeOption(value, text, selected = false) {
  const option = document.createElement("option");
  option.value = value;
  option.textContent = text;
  option.selected = selected;
  return option;
}

const claimTemplate = [
  { name: "qualification", value_type: "string", visibility: "public" },
  { name: "status", value_type: "string", visibility: "public" },
  { name: "subject_kind", value_type: "string", visibility: "public" },
  { name: "subject_id", value_type: "string", visibility: "private" },
  { name: "evidence_policy", value_type: "string", visibility: "private" },
  { name: "evidence_note", value_type: "string", visibility: "private" },
];

function addClaimRow(claim) {
  const row = document.createElement("div");
  row.className = "claim-row";
  row.dataset.claimName = claim.name;

  const nameLabel = document.createElement("label");
  nameLabel.textContent = "Claim";
  const name = document.createElement("input");
  name.value = outputName(claim.name);
  name.disabled = true;
  nameLabel.append(name);

  const typeLabel = document.createElement("label");
  typeLabel.textContent = "Value type";
  const type = document.createElement("select");
  type.dataset.claimType = "";
  type.append(
    makeOption("string", "Text", claim.value_type === "string"),
    makeOption("integer", "Number", claim.value_type === "integer"),
    makeOption("boolean", "Yes or no", claim.value_type === "boolean"),
  );
  type.disabled = claim.name !== "status" && claim.name !== "subject_kind";
  typeLabel.append(type);

  const visibilityLabel = document.createElement("label");
  visibilityLabel.textContent = "Visibility";
  const visibility = document.createElement("select");
  visibility.dataset.claimVisibility = "";
  visibility.append(
    makeOption("public", "Public", claim.visibility === "public"),
    makeOption("private", "Private", claim.visibility === "private"),
  );
  visibility.disabled = true;
  visibilityLabel.append(visibility);

  row.append(nameLabel, typeLabel, visibilityLabel);
  element("claim-rows").append(row);
}

function claimDefinitions() {
  return Array.from(element("claim-rows").querySelectorAll(".claim-row"), (row) => ({
    name: row.dataset.claimName,
    value_type: row.querySelector("[data-claim-type]").value,
    visibility: row.querySelector("[data-claim-visibility]").value,
  }));
}

function schemaById(id) {
  return state.schemas.find((schema) => schema.id === id);
}

function renderSchemaOptions(selected = "") {
  for (const id of ["credential-schema-id", "vault-schema-id"]) {
    const select = element(id);
    select.replaceChildren(makeOption("", "Select qualification"));
    for (const schema of state.schemas) {
      select.append(makeOption(schema.id, schema.name, schema.id === selected));
    }
    if (selected && schemaById(selected)) select.value = selected;
  }
}

function makeClaimValueControl(claim) {
  if (claim.value_type === "boolean") {
    const select = document.createElement("select");
    select.append(makeOption("true", "Yes"), makeOption("false", "No"));
    return select;
  }
  const presets = {
    status: [["active", "Active"], ["verified", "Verified"], ["suspended", "Suspended"]],
    subject_kind: [["person", "Person"], ["organization", "Organization"]],
    evidence_policy: [["holder", "Holder access"]],
  };
  if (claim.value_type === "string" && presets[claim.name]) {
    const select = document.createElement("select");
    for (const [value, label] of presets[claim.name]) select.append(makeOption(value, label));
    return select;
  }
  const input = document.createElement("input");
  input.type = claim.value_type === "integer" ? "number" : "text";
  if (claim.value_type === "integer") input.step = "1";
  input.maxLength = claim.value_type === "integer" ? 128 : 4096;
  return input;
}

function renderCredentialClaims(schema) {
  const container = element("credential-claim-fields");
  container.replaceChildren();
  container.dataset.schemaId = schema.id;
  for (const claim of schema.claims) {
    if (claim.name === "qualification" || claim.name === "subject_id") continue;
    const label = document.createElement("label");
    label.textContent = `${outputName(claim.name)} · ${outputName(claim.visibility)}`;
    const control = makeClaimValueControl(claim);
    control.dataset.claimValue = claim.name;
    control.required = true;
    label.append(control);
    container.append(label);
  }
}

function claimValues() {
  const controls = Array.from(element("credential-claim-fields").querySelectorAll("[data-claim-value]"));
  if (!controls.length) throw new Error("Choose a qualification first.");
  const values = {};
  for (const control of controls) {
    const value = control.value.trim();
    if (!value) throw new Error(`Enter ${outputName(control.dataset.claimValue)}.`);
    values[control.dataset.claimValue] = value;
  }
  return values;
}

function renderProofClaims(schema) {
  const select = element("proof-claim-name");
  select.replaceChildren(makeOption("", "Select claim"));
  for (const claim of schema.claims) {
    select.append(makeOption(claim.name, `${outputName(claim.name)} · ${outputName(claim.visibility)}`));
  }
  if (schema.claims.length) select.value = schema.claims[0].name;
}

async function ensureSchema(id) {
  const existing = schemaById(id);
  if (existing) return existing;
  const schema = await request(`/api/v1/qualification-schemas/${pathId(id)}`, { auth: false });
  setRecentSchema(schema);
  return schema;
}

async function loadCredentialSchema(credentialId) {
  const credential = await request(`/api/v1/credentials/${pathId(credentialId)}`, { auth: false });
  const schema = await ensureSchema(credential.schema_id);
  renderProofClaims(schema);
  return credential;
}

function proofKey(proof) {
  return `${proof.credential_id}:${proof.claim_name}:${proof.index}:${proof.root}`;
}

function renderProofSelection() {
  const container = element("proof-selection");
  container.replaceChildren();
  if (!state.proofs.length) {
    const empty = document.createElement("p");
    empty.className = "help";
    empty.textContent = "Generate a proof to add it here.";
    container.append(empty);
    return;
  }
  for (const proof of state.proofs) {
    const label = document.createElement("label");
    label.className = "selection-item";
    const input = document.createElement("input");
    input.type = "checkbox";
    input.value = proofKey(proof);
    input.checked = true;
    const text = document.createElement("span");
    text.textContent = `${outputName(proof.claim_name)} · ${proof.value}`;
    label.append(input, text);
    container.append(label);
  }
}

function addProof(proof) {
  const key = proofKey(proof);
  state.proofs = [proof, ...state.proofs.filter((item) => proofKey(item) !== key)].slice(0, 16);
  renderProofSelection();
}

function selectedProofs() {
  const selected = new Set(
    Array.from(element("proof-selection").querySelectorAll('input[type="checkbox"]:checked'), (input) => input.value),
  );
  return state.proofs.filter((proof) => selected.has(proofKey(proof)));
}

async function disclosureProofs(credentialId) {
  const proofs = selectedProofs().filter((proof) => proof.credential_id === credentialId);
  for (const claimName of ["evidence_policy", "subject_id"]) {
    if (proofs.some((proof) => proof.claim_name === claimName)) continue;
    const response = await request(
      `/api/v1/credentials/${pathId(credentialId)}/proofs/holder/${claimName}`,
    );
    addProof(response.proof);
    proofs.push(response.proof);
  }
  return proofs;
}

function capsuleKey(capsule) {
  return capsule.signature;
}

function renderCapsules(selected = "") {
  const select = element("recover-capsule");
  select.replaceChildren(makeOption("", "Select recovery capsule"));
  for (const capsule of state.capsules) {
    const label = `${capsule.record_id.slice(0, 8)} · delegate ${capsule.delegate_organization_id.slice(0, 8)}`;
    select.append(makeOption(capsuleKey(capsule), label, capsuleKey(capsule) === selected));
  }
  if (selected) select.value = selected;
}

function addCapsule(capsule) {
  const key = capsuleKey(capsule);
  state.capsules = [capsule, ...state.capsules.filter((item) => capsuleKey(item) !== key)].slice(0, 32);
  storeItems(capsuleStorageKey, state.capsules);
  renderCapsules(key);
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
  state.schemas = [schema, ...state.schemas.filter((item) => item.id !== schema.id)].slice(0, 32);
  storeItems(schemaStorageKey, state.schemas);
  element("schema-id-read").value = schema.id;
  renderSchemaOptions(schema.id);
  renderCredentialClaims(schema);
  renderProofClaims(schema);
}

async function enterWorkspace() {
  await request("/api/v1/me");
  showWorkspace();
  await loadOrganizations();
}

const authForm = element("auth-form");
let authMode = "login";

for (const claim of claimTemplate) addClaimRow(claim);
renderSchemaOptions();
renderProofSelection();
renderCapsules();

element("credential-schema-id").addEventListener("change", (event) => {
  const schema = schemaById(event.target.value);
  if (schema) renderCredentialClaims(schema);
});

element("proof-credential-id").addEventListener("change", async (event) => {
  const credentialId = event.target.value.trim();
  if (!credentialId) return;
  try {
    setNotice();
    await loadCredentialSchema(credentialId);
  } catch (error) {
    setNotice(error.message || "The credential could not be loaded.", true);
  }
});

element("recover-capsule").addEventListener("change", (event) => {
  const capsule = state.capsules.find((item) => capsuleKey(item) === event.target.value);
  if (capsule) element("recover-record-id").value = capsule.record_id;
});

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
    body: { name: field(form, "name"), claims: claimDefinitions() },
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
  const schemaId = field(form, "schema_id");
  const schema = await ensureSchema(schemaId);
  if (element("credential-claim-fields").dataset.schemaId !== schemaId) {
    renderCredentialClaims(schema);
    throw new Error("Complete the qualification fields.");
  }
  const credential = await request(`/api/v1/organizations/${pathId(organizationId())}/credentials`, {
    method: "POST",
    body: {
      schema_id: schemaId,
      holder_id: field(form, "holder_id"),
      claims: claimValues(),
    },
  });
  element("credential-id-read").value = credential.id;
  element("proof-credential-id").value = credential.id;
  element("grant-credential-id").value = credential.id;
  element("evidence-credential-id").value = credential.id;
  renderProofClaims(schema);
  showOutput("credential-output", credential);
});

bindForm("credential-read-form", async (form) => {
  const credentialId = field(form, "credential_id");
  const credential = await request(`/api/v1/credentials/${pathId(credentialId)}`, { auth: false });
  element("proof-credential-id").value = credential.id;
  element("grant-credential-id").value = credential.id;
  await ensureSchema(credential.schema_id);
  renderProofClaims(schemaById(credential.schema_id));
  showOutput("credential-read-output", credential);
});

bindForm("proof-form", async (form) => {
  const type = field(form, "proof_type");
  const credentialId = pathId(field(form, "credential_id"));
  const claimName = pathId(field(form, "claim_name"));
  const response = await request(
    `/api/v1/credentials/${credentialId}/proofs/${type}/${claimName}`,
    { auth: type === "holder" },
  );
  addProof(response.proof);
  showOutput("proof-output", response);
});

bindForm("grant-form", async (form) => {
  const credentialId = field(form, "credential_id");
  const grant = await request(`/api/v1/credentials/${pathId(credentialId)}/evidence-grants`, {
    method: "POST",
    body: { proofs: await disclosureProofs(credentialId) },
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
  addCapsule(capsule);
  element("recover-record-id").value = capsule.record_id;
  showOutput("capsule-output", capsule);
});

bindForm("recover-form", async (form) => {
  const capsule = state.capsules.find((item) => capsuleKey(item) === field(form, "capsule"));
  if (!capsule) throw new Error("Select a recovery capsule.");
  const recovered = await request(`/api/v1/vault-records/${pathId(field(form, "record_id"))}/recover`, {
    method: "POST",
    body: { capsule },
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
