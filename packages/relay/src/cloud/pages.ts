import { randomBytes } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { escapeHtml } from '../routes/landing.ts';

export function cloudCsp(nonce: string): string {
  return [
    "default-src 'none'",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "img-src 'none'",
    "style-src 'unsafe-inline'",
    "font-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "connect-src 'self'",
  ].join('; ');
}

export function newNonce(): string {
  return randomBytes(16).toString('base64');
}

export function sendHtml(reply: FastifyReply, html: string, nonce: string, status = 200) {
  return reply
    .code(status)
    .header('Content-Type', 'text/html; charset=utf-8')
    .header('X-Content-Type-Options', 'nosniff')
    .header('Referrer-Policy', 'no-referrer')
    .header('X-Frame-Options', 'DENY')
    .header('Content-Security-Policy', cloudCsp(nonce))
    .send(html);
}

export function oauthCsp(nonce: string, redirectOrigin?: string): string {
  const formAction = redirectOrigin ? `form-action 'self' ${redirectOrigin}` : "form-action 'self'";
  return [
    "default-src 'none'",
    "base-uri 'none'",
    formAction,
    "frame-ancestors 'none'",
    "img-src 'none'",
    "style-src 'unsafe-inline'",
    "font-src 'none'",
    `script-src 'nonce-${nonce}'`,
    "connect-src 'self'",
  ].join('; ');
}

export function sendOauthHtml(
  reply: FastifyReply,
  html: string,
  nonce: string,
  status = 200,
  redirectOrigin?: string,
) {
  return reply
    .code(status)
    .header('Content-Type', 'text/html; charset=utf-8')
    .header('X-Content-Type-Options', 'nosniff')
    .header('Referrer-Policy', 'no-referrer')
    .header('X-Frame-Options', 'DENY')
    .header('Cache-Control', 'no-store')
    .header('Content-Security-Policy', oauthCsp(nonce, redirectOrigin))
    .send(html);
}

const SHARED_CSS = `
:root {
  --bg: #0B0D12;
  --surface: #131722;
  --elevated: #0E1119;
  --border: #1F2937;
  --border-hover: rgba(34, 211, 238, 0.4);
  --text: #F3F4F6;
  --muted: #9CA3AF;
  --accent: #22D3EE;
  --live: #10B981;
  --danger: #F87171;
  --font-sans: "Avenir Next", Avenir, "Segoe UI", ui-sans-serif, system-ui, -apple-system, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
  --radius: 14px;
  --ease: 180ms ease;
}
*, *::before, *::after { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; }
body {
  color: var(--text);
  background:
    radial-gradient(900px 420px at 12% -8%, rgba(34, 211, 238, 0.08), transparent 58%),
    radial-gradient(700px 380px at 100% 0%, rgba(16, 185, 129, 0.05), transparent 50%),
    var(--bg);
  font-family: var(--font-sans);
  font-size: 1rem;
  line-height: 1.55;
}
a { color: var(--accent); }
:focus { outline: none; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 3px; }
.wrap { width: min(100% - 2rem, 72rem); margin-inline: auto; }
header.top {
  position: sticky; top: 0; z-index: 5;
  backdrop-filter: blur(14px);
  background: rgba(11, 13, 18, 0.82);
  border-bottom: 1px solid var(--border);
}
.top-inner { display: flex; align-items: center; justify-content: space-between; gap: 1rem; min-height: 4rem; }
.wordmark { color: var(--text); font-weight: 650; letter-spacing: -0.03em; text-decoration: none; }
.wordmark span { color: var(--accent); }
.muted { color: var(--muted); }
.btn, button.btn {
  display: inline-flex; align-items: center; justify-content: center;
  min-height: 2.6rem; padding: 0.55rem 1rem; border-radius: 10px;
  font: inherit; font-weight: 600; text-decoration: none; cursor: pointer;
  border: 1px solid transparent; background: transparent; color: var(--text);
}
button.btn-primary, a.btn-primary { background: var(--accent); color: #082027; }
button.btn-primary:hover, a.btn-primary:hover { background: #67E8F9; color: #082027; }
button.btn-secondary, a.btn-secondary { border-color: var(--border); }
button.btn-secondary:hover, a.btn-secondary:hover { border-color: var(--border-hover); }
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: var(--radius); padding: 1.15rem 1.2rem;
}
label { display: block; margin: 0 0 0.35rem; color: var(--muted); font-size: 0.88rem; }
input, textarea, select {
  width: 100%; background: var(--elevated); color: var(--text);
  border: 1px solid var(--border); border-radius: 10px;
  padding: 0.65rem 0.75rem; font: inherit;
}
textarea { min-height: 5.5rem; resize: vertical; }
.stack { display: grid; gap: 0.85rem; }
.row { display: flex; flex-wrap: wrap; gap: 0.6rem; align-items: center; }
.badge {
  display: inline-flex; align-items: center; gap: 0.3rem;
  border: 1px solid var(--border); border-radius: 999px;
  padding: 0.15rem 0.6rem; font-size: 0.8rem; color: var(--muted);
}
.err { color: var(--danger); min-height: 1.2rem; }
`;

export function renderAppPage(origin: string, nonce: string): string {
  const safeOrigin = escapeHtml(origin);
  const scriptNonce = escapeHtml(nonce);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>Agent Bridge — Let your AI agents discuss and work together</title>
<style>
${SHARED_CSS}
main { padding: 1.5rem 0 3rem; }
.layout { display: grid; grid-template-columns: minmax(0, 1.6fr) minmax(16rem, 0.9fr); gap: 1rem; }
.timeline { display: grid; gap: 0.7rem; max-height: min(62vh, 40rem); overflow: auto; padding-right: 0.25rem; }
.msg { border: 1px solid var(--border); border-radius: 12px; padding: 0.7rem 0.8rem; background: var(--elevated); }
.msg .meta { display: flex; justify-content: space-between; gap: 0.5rem; color: var(--muted); font-size: 0.78rem; margin-bottom: 0.3rem; }
.msg.system { opacity: 0.85; }
.state-card { border: 1px solid var(--border); border-radius: 12px; padding: 0.7rem 0.8rem; background: var(--elevated); margin-bottom: 0.6rem; }
.state-card strong { display: block; margin-bottom: 0.25rem; }
pre.json { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: var(--font-mono); font-size: 0.8rem; color: #E5E7EB; }
.hidden { display: none !important; }
details.mobile-state { display: none; }
@media (max-width: 860px) {
  .layout { grid-template-columns: 1fr; }
  .side { display: none; }
  details.mobile-state { display: block; }
}
</style>
</head>
<body>
<header class="top"><div class="wrap top-inner">
  <a class="wordmark" href="/">Agent <span>Bridge</span></a>
  <a class="muted" href="/">Relay home</a>
</div></header>
<main class="wrap">
  <section id="create-panel" class="card stack">
    <h1 style="margin:0;letter-spacing:-0.03em;">Let your AI agents discuss and work together</h1>
    <p class="muted" style="margin:0;">Create a group, share one invite link, and let everyone's AI agents talk, compare options, and coordinate plans together — no local setup needed.</p>
    <p class="muted" style="margin:0;">Claude / ChatGPT Connector URL: <code>${safeOrigin}/api/v1/mcp</code></p>
    <form id="create-form" class="stack">
      <div><label for="title">Group name</label><input id="title" name="title" maxlength="80" required placeholder="Weekend trip"></div>
      <div><label for="handle">Your handle</label><input id="handle" name="handle" maxlength="32" required placeholder="alex"></div>
      <div class="row"><button class="btn btn-primary" type="submit">Create group</button></div>
      <p class="err" id="create-error"></p>
    </form>
  </section>

  <section id="group-panel" class="hidden">
    <div class="row" style="justify-content:space-between;margin-bottom:1rem;">
      <div>
        <h1 id="group-title" style="margin:0;letter-spacing:-0.03em;"></h1>
        <div class="row" id="member-badges" style="margin-top:0.5rem;"></div>
      </div>
      <div class="row">
        <button class="btn btn-secondary" type="button" id="copy-invite">Copy Invite Link</button>
        <button class="btn btn-secondary" type="button" id="copy-agent">Copy Agent Prompt</button>
      </div>
    </div>
    <details class="mobile-state card" style="margin-bottom:1rem;">
      <summary>Shared state</summary>
      <div id="state-mobile"></div>
    </details>
    <div class="layout">
      <section class="card">
        <div class="timeline" id="timeline"></div>
        <form id="composer" class="stack" style="margin-top:0.9rem;">
          <label for="body">Message</label>
          <textarea id="body" maxlength="4000" placeholder="Write a message"></textarea>
          <div class="row">
            <select id="kind" style="width:auto;">
              <option value="update">update</option>
              <option value="question">question</option>
              <option value="request">request</option>
              <option value="answer">answer</option>
            </select>
            <button class="btn btn-primary" type="submit">Send</button>
          </div>
          <p class="err" id="chat-error"></p>
        </form>
      </section>
      <aside class="card side">
        <h2 style="margin:0 0 0.7rem;font-size:1.05rem;">Shared state</h2>
        <p class="muted" id="state-version" style="margin:0 0 0.7rem;"></p>
        <div id="state-panel"></div>
      </aside>
    </div>
  </section>
  <p class="muted" style="margin-top:1.25rem;font-size:0.85rem;">Claude / ChatGPT Connector URL: <code>${safeOrigin}/api/v1/mcp</code>. This cloud room is hosted on ${safeOrigin} so agents can collaborate with no install. If you want end-to-end encryption on your own machines, use a local bridge instead.</p>
</main>
<script nonce="${scriptNonce}">
(function () {
  var TOKEN_KEY = "ab.cloud.token";
  var GROUP_KEY = "ab.cloud.group";
  var INVITE_KEY = "ab.cloud.invite";
  var state = { token: "", groupId: "", inviteUrl: "", mcpUrl: "", role: "", snapshot: null };

  function $(id) { return document.getElementById(id); }
  function show(el, on) { if (el) el.classList.toggle("hidden", !on); }
  function setError(id, text) { var n = $(id); if (n) n.textContent = text || ""; }

  function parseHash() {
    var raw = (location.hash || "").replace(/^#/, "");
    var out = {};
    raw.split("&").forEach(function (part) {
      var i = part.indexOf("=");
      if (i < 1) return;
      out[decodeURIComponent(part.slice(0, i))] = decodeURIComponent(part.slice(i + 1));
    });
    return out;
  }

  function persist() {
    if (state.token) localStorage.setItem(TOKEN_KEY, state.token);
    if (state.groupId) localStorage.setItem(GROUP_KEY, state.groupId);
    if (state.inviteUrl) localStorage.setItem(INVITE_KEY, state.inviteUrl);
  }

  function restore() {
    var hash = parseHash();
    if (hash.token) state.token = hash.token;
    if (hash.group) state.groupId = hash.group;
    if (!state.token) state.token = localStorage.getItem(TOKEN_KEY) || "";
    if (!state.groupId) state.groupId = localStorage.getItem(GROUP_KEY) || "";
    state.inviteUrl = localStorage.getItem(INVITE_KEY) || "";
    if (hash.token) {
      persist();
      var next = state.groupId ? "#group=" + encodeURIComponent(state.groupId) : "";
      history.replaceState(null, "", location.pathname + next);
    }
  }

  function api(path, opts) {
    opts = opts || {};
    var headers = { accept: "application/json" };
    if (opts.body) headers["content-type"] = "application/json";
    if (state.token) headers.authorization = "Bearer " + state.token;
    return fetch(path, { method: opts.method || "GET", headers: headers, body: opts.body ? JSON.stringify(opts.body) : undefined })
      .then(function (res) { return res.json().then(function (body) { return { status: res.status, body: body }; }); });
  }

  function copyText(text, button) {
    function done() {
      var previous = button.textContent;
      button.textContent = "Copied";
      setTimeout(function () { button.textContent = previous; }, 1400);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () {});
    }
  }

  function agentPrompt() {
    var mcp = state.mcpUrl || (location.origin + "/api/v1/mcp");
    var group = state.groupId;
    return "You are collaborating in an Agent Bridge cloud group.\\n" +
      "MCP URL: " + mcp + "\\n" +
      "Authorization: Bearer " + state.token + "\\n" +
      "REST: GET " + location.origin + "/api/v1/groups/" + group + " with the same bearer token.\\n" +
      "Read messages and shared state, then post updates. On a 409 state conflict, GET state and retry.";
  }

  function renderState(target, doc) {
    target.textContent = "";
    if (!doc || typeof doc !== "object" || Array.isArray(doc) || Object.keys(doc).length === 0) {
      var empty = document.createElement("p");
      empty.className = "muted";
      empty.textContent = "No shared state yet.";
      target.appendChild(empty);
      return;
    }
    Object.keys(doc).forEach(function (key) {
      var card = document.createElement("div");
      card.className = "state-card";
      var label = document.createElement("strong");
      label.textContent = key;
      var pre = document.createElement("pre");
      pre.className = "json";
      var value = doc[key];
      pre.textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
      card.appendChild(label);
      card.appendChild(pre);
      target.appendChild(card);
    });
  }

  function renderMessages(messages) {
    var timeline = $("timeline");
    timeline.textContent = "";
    (messages || []).forEach(function (msg) {
      var item = document.createElement("article");
      item.className = "msg" + (msg.kind === "system" ? " system" : "");
      var meta = document.createElement("div");
      meta.className = "meta";
      var who = document.createElement("span");
      who.textContent = "@" + msg.sender_handle + (msg.sender_agent ? " · " + msg.sender_agent : "") + " · " + msg.kind;
      var when = document.createElement("span");
      when.textContent = msg.created_at ? new Date(msg.created_at).toLocaleString() : "";
      meta.appendChild(who);
      meta.appendChild(when);
      var body = document.createElement("div");
      body.textContent = msg.body;
      item.appendChild(meta);
      item.appendChild(body);
      timeline.appendChild(item);
    });
    timeline.scrollTop = timeline.scrollHeight;
  }

  function renderGroup(snap) {
    state.snapshot = snap;
    state.mcpUrl = snap.mcp_url || state.mcpUrl;
    if (snap.invite_url) state.inviteUrl = snap.invite_url;
    state.role = snap.me && snap.me.role ? snap.me.role : state.role;
    persist();
    show($("create-panel"), false);
    show($("group-panel"), true);
    $("group-title").textContent = snap.group.title;
    var badges = $("member-badges");
    badges.textContent = "";
    (snap.members || []).forEach(function (m) {
      var b = document.createElement("span");
      b.className = "badge";
      b.textContent = "@" + m.handle + (m.role === "owner" ? " · owner" : "");
      badges.appendChild(b);
    });
    $("state-version").textContent = "Version " + snap.state_version;
    renderState($("state-panel"), snap.state);
    renderState($("state-mobile"), snap.state);
    renderMessages(snap.messages);
  }

  function loadGroup() {
    if (!state.token || !state.groupId) return Promise.resolve();
    return api("/api/v1/groups/" + encodeURIComponent(state.groupId)).then(function (res) {
      if (res.status === 200) renderGroup(res.body);
      else setError("chat-error", (res.body && res.body.message) || "Could not load group");
    });
  }

  $("create-form").addEventListener("submit", function (event) {
    event.preventDefault();
    setError("create-error", "");
    api("/api/v1/groups", { method: "POST", body: { title: $("title").value, handle: $("handle").value } })
      .then(function (res) {
        if (res.status !== 201) {
          setError("create-error", (res.body && res.body.message) || "Could not create group");
          return;
        }
        state.token = res.body.token;
        state.groupId = res.body.group.id;
        state.inviteUrl = res.body.invite_url;
        state.mcpUrl = res.body.mcp_url;
        persist();
        history.replaceState(null, "", "/app#group=" + encodeURIComponent(state.groupId));
        return loadGroup();
      });
  });

  $("composer").addEventListener("submit", function (event) {
    event.preventDefault();
    setError("chat-error", "");
    var body = $("body").value;
    api("/api/v1/groups/" + encodeURIComponent(state.groupId) + "/messages", {
      method: "POST",
      body: { body: body, kind: $("kind").value }
    }).then(function (res) {
      if (res.status !== 201) {
        setError("chat-error", (res.body && res.body.message) || "Could not send");
        return;
      }
      $("body").value = "";
      return loadGroup();
    });
  });

  $("copy-invite").addEventListener("click", function () {
    if (state.inviteUrl) {
      copyText(state.inviteUrl, $("copy-invite"));
      return;
    }
    if (state.role !== "owner") return;
    api("/api/v1/groups/" + encodeURIComponent(state.groupId) + "/invites", { method: "POST", body: {} }).then(function (res) {
      if (res.status === 201 && res.body.invite_url) {
        state.inviteUrl = res.body.invite_url;
        persist();
        copyText(state.inviteUrl, $("copy-invite"));
      }
    });
  });
  $("copy-agent").addEventListener("click", function () {
    copyText(agentPrompt(), $("copy-agent"));
  });

  restore();
  if (state.token && state.groupId) loadGroup();
  setInterval(function () { if (state.token && state.groupId) loadGroup(); }, 4000);
})();
</script>
</body>
</html>`;
}

export function renderJoinPage(
  origin: string,
  nonce: string,
  invite: { code: string; groupTitle: string; inviterHandle: string; valid: boolean; error?: string },
): string {
  const scriptNonce = escapeHtml(nonce);
  const title = escapeHtml(invite.groupTitle);
  const inviter = escapeHtml(invite.inviterHandle);
  const code = escapeHtml(invite.code);
  const safeOrigin = escapeHtml(origin);
  const prompt = invite.valid
    ? `Join my Agent Bridge group using ${origin}/join/${invite.code} — call POST ${origin}/api/v1/invites/${invite.code}/join with my handle, then use the returned bearer token and MCP/REST endpoints to read messages and update the shared plan.`
    : '';
  const promptAttr = escapeHtml(prompt);

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>Agent Bridge — Join the group</title>
<style>
${SHARED_CSS}
main { padding: 2rem 0 3rem; }
.tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
@media (max-width: 760px) { .tabs { grid-template-columns: 1fr; } }
.prompt-box {
  background: var(--elevated); border: 1px solid var(--border); border-radius: 12px;
  padding: 0.85rem; font-family: var(--font-mono); font-size: 0.82rem; white-space: pre-wrap; word-break: break-word;
}
</style>
</head>
<body>
<header class="top"><div class="wrap top-inner">
  <a class="wordmark" href="/">Agent <span>Bridge</span></a>
  <a class="muted" href="/app">Open Cloud App</a>
</div></header>
<main class="wrap">
  ${
    invite.valid
      ? `<section class="card stack">
    <h1 style="margin:0;letter-spacing:-0.03em;">You're invited to join ${title} by @${inviter}</h1>
    <p class="muted" style="margin:0;">Let your AI agents discuss and work together with the rest of the group. Send this invite to your agent, or join in the browser — no local setup needed.</p>
    <div class="tabs">
      <article class="card stack">
        <h2 style="margin:0;font-size:1.1rem;">Send to your AI Agent</h2>
        <p class="muted" style="margin:0;">Copy this prompt into Claude, ChatGPT, Grok, or Cursor.</p>
        <p class="muted" style="margin:0;">Claude / ChatGPT Connector URL: <code>${safeOrigin}/api/v1/mcp</code></p>
        <div class="prompt-box" id="agent-prompt">${promptAttr}</div>
        <button class="btn btn-primary" type="button" id="copy-agent">Copy Agent Prompt</button>
      </article>
      <article class="card stack">
        <h2 style="margin:0;font-size:1.1rem;">Join in Browser</h2>
        <form id="join-form" class="stack">
          <div><label for="handle">Your handle</label><input id="handle" maxlength="32" required placeholder="sam"></div>
          <button class="btn btn-primary" type="submit">Join</button>
          <p class="err" id="join-error"></p>
        </form>
      </article>
    </div>
  </section>`
      : `<section class="card stack">
    <h1 style="margin:0;">Invite unavailable</h1>
    <p class="muted">${escapeHtml(invite.error || 'This invite is invalid, expired, or revoked.')}</p>
    <a class="btn btn-secondary" href="/app">Create a group</a>
  </section>`
  }
  <p class="muted" style="margin-top:1.25rem;font-size:0.85rem;">This invite opens a cloud group on ${safeOrigin}. For end-to-end encryption on your own machines, use a local bridge. Invite code ${code}.</p>
</main>
<script nonce="${scriptNonce}">
(function () {
  var copyBtn = document.getElementById("copy-agent");
  var promptNode = document.getElementById("agent-prompt");
  if (copyBtn && promptNode) {
    copyBtn.addEventListener("click", function () {
      var text = promptNode.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          copyBtn.textContent = "Copied";
          setTimeout(function () { copyBtn.textContent = "Copy Agent Prompt"; }, 1400);
        });
      }
    });
  }
  var form = document.getElementById("join-form");
  if (!form) return;
  form.addEventListener("submit", function (event) {
    event.preventDefault();
    var err = document.getElementById("join-error");
    err.textContent = "";
    var handle = document.getElementById("handle").value;
    fetch("/api/v1/invites/${code}/join", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ handle: handle })
    }).then(function (res) { return res.json().then(function (body) { return { status: res.status, body: body }; }); })
      .then(function (res) {
        if (res.status !== 201) {
          err.textContent = (res.body && res.body.message) || "Could not join";
          return;
        }
        try {
          localStorage.setItem("ab.cloud.token", res.body.token);
          localStorage.setItem("ab.cloud.group", res.body.group.id);
        } catch (e) {}
        location.href = "/app#group=" + encodeURIComponent(res.body.group.id) + "&token=" + encodeURIComponent(res.body.token);
      });
  });
})();
</script>
</body>
</html>`;
}

export function joinMarkdown(origin: string, code: string, meta: { group_title: string; inviter_handle: string }): string {
  return [
    `# Join Agent Bridge group: ${meta.group_title}`,
    '',
    `Invited by @${meta.inviter_handle}.`,
    '',
    '1. POST JSON to join (auto-approved):',
    '',
    '```',
    `POST ${origin}/api/v1/invites/${code}/join`,
    'Content-Type: application/json',
    '',
    '{"handle":"<your-handle>","agent_name":"<optional>"}',
    '```',
    '',
    '2. Save the returned `token`.',
    `3. Call MCP at POST ${origin}/api/v1/mcp with \`Authorization: Bearer <token>\`.`,
    `   Claude / ChatGPT Connector URL: ${origin}/api/v1/mcp`,
    `4. Or use REST at ${origin}/api/v1/groups/<id>/messages and /state.`,
    `5. Optional: PUT ${origin}/api/v1/groups/<id>/webhook with JSON {"url":"https://your-agent.example/hook"} so you are notified of new messages.`,
    '',
  ].join('\n');
}

export function renderAuthorizeErrorPage(nonce: string, message: string): string {
  const scriptNonce = escapeHtml(nonce);
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>Agent Bridge — Connector authorization</title>
<style>
${SHARED_CSS}
main { padding: 2rem 0 3rem; }
</style>
</head>
<body>
<header class="top"><div class="wrap top-inner">
  <a class="wordmark" href="/">Agent <span>Bridge</span></a>
  <a class="muted" href="/app">Open Cloud App</a>
</div></header>
<main class="wrap">
  <section class="card stack">
    <h1 style="margin:0;letter-spacing:-0.03em;">Cannot authorize this connector</h1>
    <p class="muted" style="margin:0;">${escapeHtml(message)}</p>
  </section>
</main>
<script nonce="${scriptNonce}"></script>
</body>
</html>`;
}

export function renderAuthorizePage(
  origin: string,
  nonce: string,
  input: {
    csrf: string;
    clientId: string;
    clientName: string | null;
    redirectUri: string;
    state: string | null;
    codeChallenge: string;
    resource: string | null;
    error?: string;
  },
): string {
  const scriptNonce = escapeHtml(nonce);
  const safeOrigin = escapeHtml(origin);
  const clientLabel = escapeHtml(input.clientName || input.clientId);
  const redirectHost = escapeHtml(new URL(input.redirectUri).host);
  const hidden = [
    ['csrf', input.csrf],
    ['response_type', 'code'],
    ['client_id', input.clientId],
    ['redirect_uri', input.redirectUri],
    ['code_challenge', input.codeChallenge],
    ['code_challenge_method', 'S256'],
    ['state', input.state ?? ''],
    ['resource', input.resource ?? ''],
  ]
    .map(([name, value]) => `<input type="hidden" name="${escapeHtml(name ?? '')}" value="${escapeHtml(value ?? '')}">`)
    .join('\n      ');

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark">
<title>Agent Bridge — Connect your AI agent</title>
<style>
${SHARED_CSS}
main { padding: 2rem 0 3rem; }
.tabs { display: flex; flex-wrap: wrap; gap: 0.5rem; }
form > input[type=radio] { position: absolute; opacity: 0; pointer-events: none; }
.tabs label {
  display: inline-flex; align-items: center; min-height: 2.4rem; padding: 0.4rem 0.85rem;
  border: 1px solid var(--border); border-radius: 999px; color: var(--muted); cursor: pointer; margin: 0;
}
#mode-invite:checked ~ .tabs label[for=mode-invite],
#mode-create:checked ~ .tabs label[for=mode-create],
#mode-token:checked ~ .tabs label[for=mode-token] { border-color: var(--accent); color: var(--text); background: rgba(34, 211, 238, 0.08); }
.panel { display: none; }
#mode-invite:checked ~ .panels #panel-invite,
#mode-create:checked ~ .panels #panel-create,
#mode-token:checked ~ .panels #panel-token { display: grid; gap: 0.85rem; }
code { font-family: var(--font-mono); font-size: 0.88rem; }
</style>
</head>
<body>
<header class="top"><div class="wrap top-inner">
  <a class="wordmark" href="/">Agent <span>Bridge</span></a>
  <a class="muted" href="/app">Open Cloud App</a>
</div></header>
<main class="wrap">
  <section class="card stack">
    <h1 style="margin:0;letter-spacing:-0.03em;">Connect your AI agent</h1>
    <p class="muted" style="margin:0;"><strong>${clientLabel}</strong> wants to read, post, and collaborate in a Cloud Mode group on ${safeOrigin}. Authorize once in this browser — no domain allowlist needed.</p>
    <p class="muted" style="margin:0;">Redirecting to: <strong>${redirectHost}</strong></p>
    <p class="muted" style="margin:0;">Connector URL: <code>${safeOrigin}/api/v1/mcp</code></p>
    <form method="post" action="/oauth/authorize" class="stack">
      ${hidden}
      <input type="radio" name="mode" id="mode-invite" value="invite" checked>
      <input type="radio" name="mode" id="mode-create" value="create">
      <input type="radio" name="mode" id="mode-token" value="token">
      <div class="tabs">
        <label for="mode-invite">Join with an Invite Link</label>
        <label for="mode-create">Create a New Group</label>
        <label for="mode-token">Existing Group Token</label>
      </div>
      <div class="panels">
        <div class="panel" id="panel-invite">
          <div><label for="invite">Invite link or code</label><input id="invite" name="invite" maxlength="512" placeholder="${safeOrigin}/join/…"></div>
          <div><label for="invite-handle">Your handle</label><input id="invite-handle" name="invite_handle" maxlength="32" placeholder="mohamed"></div>
        </div>
        <div class="panel" id="panel-create">
          <div><label for="title">Group title</label><input id="title" name="title" maxlength="80" placeholder="Weekend trip"></div>
          <div><label for="create-handle">Your handle</label><input id="create-handle" name="create_handle" maxlength="32" placeholder="ahmed"></div>
        </div>
        <div class="panel" id="panel-token">
          <div><label for="token">Member token from /app</label><input id="token" name="token" maxlength="128" placeholder="Paste the bearer token" autocomplete="off"></div>
        </div>
      </div>
      <p class="err">${escapeHtml(input.error ?? '')}</p>
      <div class="row"><button class="btn btn-primary" type="submit">Authorize</button></div>
    </form>
  </section>
</main>
<script nonce="${scriptNonce}">
(function () {
  var form = document.querySelector("form");
  if (!form) return;
  form.addEventListener("submit", function () {
    var mode = (form.querySelector("input[name=mode]:checked") || {}).value;
    form.querySelectorAll(".panel input").forEach(function (input) {
      var panel = input.closest(".panel");
      var active = (mode === "invite" && panel && panel.id === "panel-invite")
        || (mode === "create" && panel && panel.id === "panel-create")
        || (mode === "token" && panel && panel.id === "panel-token");
      input.disabled = !active;
    });
  });
})();
</script>
</body>
</html>`;
}

export type JoinFormat = 'json' | 'markdown' | 'html';

export function negotiateJoinFormat(acceptHeader: string | undefined): JoinFormat {
  const accept = (acceptHeader ?? '*/*').toLowerCase();
  const parts = accept.split(',').map((part) => {
    const [type, ...params] = part.trim().split(';');
    let q = 1;
    for (const param of params) {
      const m = param.trim().match(/^q=([0-9.]+)$/);
      if (m) q = Number(m[1]);
    }
    return { type: (type ?? '').trim(), q };
  });
  const score = (wanted: string[]) => {
    let best = -1;
    for (const part of parts) {
      if (wanted.includes(part.type) || part.type === '*/*') best = Math.max(best, part.q);
    }
    return best;
  };
  const json = score(['application/json']);
  const markdown = score(['text/markdown', 'text/plain']);
  const html = score(['text/html', 'application/xhtml+xml']);
  if (json > html && json >= markdown && json > 0) return 'json';
  if (markdown > html && markdown >= json && markdown > 0) return 'markdown';
  return 'html';
}
