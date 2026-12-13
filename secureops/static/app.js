"use strict";
let apiKey = "";
let principal = null;
const $ = (id) => document.getElementById(id);

function notify(message, success = false) {
  const box = $("notice");
  box.textContent = String(message);
  box.className = "notice show" + (success ? " success" : "");
  window.setTimeout(() => {
    if (box.textContent === String(message)) box.className = "notice";
  }, 6000);
}
async function call(path, method = "GET", data = null) {
  if (!apiKey) throw new Error("Connect your workspace first.");
  const headers = {"X-API-Key": apiKey};
  const options = {method, headers};
  if (data !== null) {
    headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  const response = await fetch(path, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || "Request failed (" + response.status + ")");
  return body;
}
function node(tag, cls, content) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (content !== undefined) n.textContent = String(content);
  return n;
}
function setTab(tab) {
  document.querySelectorAll(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".panel").forEach(p => p.classList.toggle("active", p.id === tab));
  $("breadcrumb").textContent = tab.replace("-", " ").toUpperCase();
  if (!apiKey) return;
  if (tab === "knowledge") loadDocuments();
  if (tab === "memory") loadMemory();
  if (tab === "security") loadAudit();
}
document.querySelectorAll(".nav-btn").forEach(b => b.addEventListener("click", () => setTab(b.dataset.tab)));
$("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  apiKey = $("api-key").value.trim();
  try {
    principal = await call("/api/v1/me");
    $("identity").textContent = principal.tenant_id + " · " + principal.user_id + " (" + principal.role + ")";
    $("connection").textContent = "Workspace connected";
    document.querySelector(".status-dot").classList.add("online");
    $("mode-pill").textContent = principal.llm_configured ? "LLM AGENT ACTIVE" : "RETRIEVAL MODE";
    $("api-key").value = "";
    $("login-panel").hidden = true;
    notify("Connected. Workspace permissions verified.", true);
  } catch (e) {
    apiKey = "";
    principal = null;
    notify(e.message);
  }
});
function addBubble(author, message, result = null) {
  const box = $("messages");
  const intro = box.querySelector(".intro");
  if (intro) intro.remove();
  const bubble = node("div", "bubble " + author);
  bubble.appendChild(node("span", "metadata", author === "user" ? "YOU" : "SECUREOPS " + (result && result.mode === "llm_agent" ? "AGENT" : "RETRIEVAL")));
  bubble.appendChild(node("div", "", message));
  if (result && result.sources && result.sources.length) {
    const details = node("details", "sources");
    details.appendChild(node("summary", "", result.sources.length + " matching sources"));
    result.sources.forEach(source => {
      const entry = node("article", "");
      entry.appendChild(node("b", "", "[" + source.citation + "] " + source.title));
      entry.appendChild(node("div", "", source.content));
      details.appendChild(entry);
    });
    bubble.appendChild(details);
  }
  box.appendChild(bubble);
  box.scrollTop = box.scrollHeight;
}
$("chat-form").addEventListener("submit", async event => {
  event.preventDefault();
  const question = $("question").value.trim();
  if (!question) return;
  addBubble("user", question);
  $("question").value = "";
  $("send-btn").disabled = true;
  try {
    const response = await call("/api/v1/chat", "POST", {question});
    addBubble("agent", response.answer, response);
  } catch (e) {
    addBubble("agent", "Request failed: " + e.message);
  } finally {
    $("send-btn").disabled = false;
  }
});
document.querySelectorAll("[data-question]").forEach(b => b.addEventListener("click", () => {
  $("question").value = b.dataset.question;
  $("question").focus();
}));
$("document-form").addEventListener("submit", async event => {
  event.preventDefault();
  try {
    const d = await call("/api/v1/documents", "POST", {title: $("doc-title").value, text: $("doc-body").value});
    $("document-form").reset();
    notify("Document indexed (" + d.chunks + " chunks).", true);
    await loadDocuments();
  } catch (e) { notify(e.message); }
});
async function loadDocuments() {
  try {
    const result = await call("/api/v1/documents");
    const box = $("documents-list");
    box.replaceChildren();
    if (!result.documents.length) box.appendChild(node("p", "muted", "No documents yet."));
    result.documents.forEach(doc => {
      const entry = node("div", "item");
      entry.appendChild(node("b", "", doc.title));
      entry.appendChild(node("small", "", doc.id));
      if (principal && principal.role === "admin") {
        const remove = node("button", "btn quiet", "Delete document");
        remove.type = "button";
        remove.setAttribute("aria-label", "Delete document " + doc.title);
        remove.addEventListener("click", async () => {
          if (!window.confirm('Permanently delete "' + doc.title + '" and its searchable content?')) return;
          remove.disabled = true;
          try {
            await call("/api/v1/documents/" + encodeURIComponent(doc.id), "DELETE");
            notify("Document and search index removed.", true);
            await loadDocuments();
          } catch (error) {
            notify(error.message);
            remove.disabled = false;
          }
        });
        entry.appendChild(remove);
      }
      box.appendChild(entry);
    });
  } catch (e) { notify(e.message); }
}
$("refresh-documents").addEventListener("click", loadDocuments);
$("memory-form").addEventListener("submit", async event => {
  event.preventDefault();
  try {
    await call("/api/v1/memory/" + encodeURIComponent($("memory-key").value), "PUT", {value: $("memory-value").value});
    $("memory-form").reset();
    notify("Preference saved for 30 days.", true);
    await loadMemory();
  } catch (e) { notify(e.message); }
});
async function loadMemory() {
  try {
    const result = await call("/api/v1/memory");
    const box = $("memory-list");
    box.replaceChildren();
    if (!result.entries.length) box.appendChild(node("p", "muted", "No saved preferences."));
    result.entries.forEach(m => {
      const entry = node("div", "item");
      entry.appendChild(node("b", "", m.key));
      entry.appendChild(node("small", "", m.value));
      const button = node("button", "", "Delete");
      button.type = "button";
      button.addEventListener("click", async () => {
        try {
          await call("/api/v1/memory/" + encodeURIComponent(m.key), "DELETE");
          await loadMemory();
        } catch (e) { notify(e.message); }
      });
      entry.appendChild(button);
      box.appendChild(entry);
    });
  } catch (e) { notify(e.message); }
}
$("refresh-memory").addEventListener("click", loadMemory);
async function loadAudit() {
  try {
    const result = await call("/api/v1/audit");
    const box = $("audit-list");
    box.replaceChildren();
    if (!result.events.length) box.appendChild(node("p", "muted", "No activity yet."));
    result.events.forEach(a => {
      const item = node("div", "item");
      item.appendChild(node("b", "", a.action + " · " + a.outcome));
      item.appendChild(node("small", "", new Date(a.at * 1000).toLocaleString() + " · " + a.user_id));
      box.appendChild(item);
    });
  } catch (e) {
    $("audit-list").replaceChildren(node("p", "muted", e.message));
  }
}
$("refresh-audit").addEventListener("click", loadAudit);
