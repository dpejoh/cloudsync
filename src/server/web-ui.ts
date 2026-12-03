const securityHeaders = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
} as const;

const sharedCss = `
:root {
  --bg: #f6f7f9;
  --card: #ffffff;
  --text: #14171f;
  --muted: #5d6474;
  --border: #e3e6ed;
  --input-bg: #ffffff;
  --accent: #6c47ff;
  --accent-hover: #5835e5;
  --danger: #d93025;
  --danger-bg: #fef2f2;
  --ok: #12805c;
  --ok-bg: #ecfdf5;
  --radius: 10px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0f1117;
    --card: #181b23;
    --text: #eef0f5;
    --muted: #9aa3b2;
    --border: #282d3a;
    --input-bg: #12151c;
    --accent: #7c5cff;
    --accent-hover: #6a48f5;
    --danger: #f87171;
    --danger-bg: rgba(248, 113, 113, 0.12);
    --ok: #34d399;
    --ok-bg: rgba(52, 211, 153, 0.12);
  }
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.wrap { max-width: 880px; margin: 0 auto; padding: 32px 20px 64px; }
.wrap-narrow { max-width: 440px; margin: 48px auto; padding: 0 20px; }
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 22px 24px;
  margin-bottom: 18px;
}
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  margin-bottom: 22px;
  flex-wrap: wrap;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; }
.badge {
  display: inline-flex;
  align-items: center;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 12px;
  font-weight: 600;
  border: 1px solid var(--border);
  color: var(--muted);
}
.badge.ok { color: var(--ok); background: var(--ok-bg); border-color: transparent; }
.badge.danger { color: var(--danger); background: var(--danger-bg); border-color: transparent; }
h1, h2 { margin: 0 0 6px; font-weight: 700; letter-spacing: -0.01em; }
h1 { font-size: 22px; }
h2 { font-size: 16px; }
p.sub { margin: 0 0 18px; color: var(--muted); font-size: 14px; }
label { display: block; font-size: 13px; font-weight: 600; margin: 12px 0 5px; }
input, select {
  width: 100%;
  padding: 9px 11px;
  border: 1px solid var(--border);
  border-radius: 8px;
  background: var(--input-bg);
  color: var(--text);
  font-size: 14px;
  font-family: inherit;
}
input:focus, select:focus { outline: 2px solid var(--accent); outline-offset: -1px; }
.row { display: flex; gap: 10px; align-items: flex-end; flex-wrap: wrap; }
.row > .grow { flex: 1 1 160px; }
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 9px 15px;
  border-radius: 8px;
  border: 1px solid var(--border);
  background: var(--card);
  color: var(--text);
  font-size: 14px;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
}
.btn:hover { filter: brightness(0.97); }
.btn-primary { background: var(--accent); border-color: var(--accent); color: #ffffff; }
.btn-primary:hover { background: var(--accent-hover); filter: none; }
.btn-danger { color: var(--danger); border-color: var(--danger); background: transparent; }
.btn-sm { padding: 5px 10px; font-size: 12.5px; }
.btn-full { width: 100%; margin-top: 16px; }
.err { color: var(--danger); font-size: 13px; margin: 10px 0 0; min-height: 18px; }
.ok-msg { color: var(--ok); font-size: 13px; margin: 10px 0 0; }
.code-box {
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 12.5px;
  word-break: break-all;
  margin: 8px 0;
}
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 18px; }
.stat { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px; }
.stat-label { font-size: 12px; color: var(--muted); font-weight: 600; text-transform: uppercase; letter-spacing: 0.03em; }
.stat-value { font-size: 22px; font-weight: 700; margin-top: 4px; }
.list-item {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 12px;
  padding: 12px 0;
  border-top: 1px solid var(--border);
  flex-wrap: wrap;
}
.list-item:first-child { border-top: none; }
.meta { font-size: 13px; color: var(--muted); }
.bar { height: 5px; width: 160px; background: var(--border); border-radius: 99px; overflow: hidden; margin-top: 6px; }
.bar > span { display: block; height: 100%; background: var(--accent); }
.hidden { display: none !important; }
`;

function adminHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CloudSync Server Admin</title>
<style>${sharedCss}</style>
</head>
<body>
<div id="app"></div>
<script>
const QUOTAS = [
  { label: "500 MB", bytes: 500 * 1024 * 1024 },
  { label: "1 GB", bytes: 1024 * 1024 * 1024 },
  { label: "2 GB", bytes: 2 * 1024 * 1024 * 1024 },
  { label: "5 GB", bytes: 5 * 1024 * 1024 * 1024 },
  { label: "10 GB", bytes: 10 * 1024 * 1024 * 1024 },
];
const TOKEN_KEY = "cloudsync_admin_token";
const USER_KEY = "cloudsync_admin_user";
const app = document.getElementById("app");

function fmtBytes(b) {
  if (b < 1024) return b + " B";
  if (b < 1048576) return (b / 1024).toFixed(1) + " KB";
  if (b < 1073741824) return (b / 1048576).toFixed(1) + " MB";
  return (b / 1073741824).toFixed(2) + " GB";
}

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function api(path, opts = {}) {
  const token = sessionStorage.getItem(TOKEN_KEY);
  const headers = Object.assign({}, opts.body ? { "content-type": "application/json" } : {}, token ? { authorization: "Bearer " + token } : {});
  const res = await fetch(path, { method: opts.method || "GET", headers, body: opts.body ? JSON.stringify(opts.body) : undefined });
  if (res.status === 204) return null;
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || ("HTTP " + res.status));
    err.status = res.status;
    throw err;
  }
  return data;
}

function quotaOptions(selected) {
  let found = false;
  let html = "";
  for (const q of QUOTAS) {
    if (q.bytes === selected) found = true;
    html += '<option value="' + q.bytes + '"' + (q.bytes === selected ? " selected" : "") + ">" + q.label + "</option>";
  }
  if (!found && selected) {
    html += '<option value="' + selected + '" selected>' + esc(fmtBytes(selected)) + "</option>";
  }
  return html;
}

function renderSetup(info) {
  app.innerHTML =
    '<div class="wrap-narrow"><div class="card">' +
    '<h1>Set up CloudSync server</h1>' +
    '<p class="sub">Create the admin portal login for <strong>' + esc(location.host) + '</strong>. Your admin password controls invites and quotas and is separate from your encrypted Obsidian notes.</p>' +
    '<form id="setup-form">' +
    (info.setupTokenRequired ? '<label>Setup token</label><input id="setup-token" type="password" required placeholder="CLOUDSYNC_SETUP_TOKEN">' : '') +
    '<label>Admin username</label><input id="setup-user" value="admin" required autocomplete="username">' +
    '<label>Admin password (min 12 chars)</label><input id="setup-pass" type="password" required minlength="12" autocomplete="new-password">' +
    '<label>Confirm password</label><input id="setup-pass2" type="password" required minlength="12" autocomplete="new-password">' +
    '<label>User registration mode</label><select id="setup-mode">' +
    '<option value="invite" selected>Invite-only (Recommended)</option>' +
    '<option value="open">Open signup</option>' +
    '<option value="closed">Closed (no new accounts)</option>' +
    '</select>' +
    '<label>Default storage quota per user</label><select id="setup-quota">' + quotaOptions(info.defaultQuotaBytes) + '</select>' +
    '<button class="btn btn-primary btn-full" type="submit">Initialize server</button>' +
    '<div class="err" id="setup-err"></div>' +
    '</form></div></div>';

  document.getElementById("setup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("setup-err");
    errEl.textContent = "";
    const password = document.getElementById("setup-pass").value;
    const password2 = document.getElementById("setup-pass2").value;
    if (password !== password2) { errEl.textContent = "Passwords do not match."; return; }
    const body = {
      username: document.getElementById("setup-user").value.trim(),
      password,
      registrationMode: document.getElementById("setup-mode").value,
      defaultQuotaBytes: Number(document.getElementById("setup-quota").value),
    };
    const tokEl = document.getElementById("setup-token");
    if (tokEl && tokEl.value.trim()) body.setupToken = tokEl.value.trim();
    try {
      const res = await api("/v1/admin/setup", { method: "POST", body });
      sessionStorage.setItem(TOKEN_KEY, res.token);
      sessionStorage.setItem(USER_KEY, res.username);
      await boot();
    } catch (err) {
      errEl.textContent = err.message === "forbidden" ? "Setup rejected (check setup token or server already initialized)." : err.message;
    }
  });
}

function renderLogin() {
  app.innerHTML =
    '<div class="wrap-narrow"><div class="card">' +
    '<h1>CloudSync Admin</h1>' +
    '<p class="sub">Sign in to manage users, invites, and storage quotas on <strong>' + esc(location.host) + '</strong>.</p>' +
    '<form id="login-form">' +
    '<label>Admin username</label><input id="login-user" required autocomplete="username" placeholder="admin">' +
    '<label>Admin password</label><input id="login-pass" type="password" required autocomplete="current-password">' +
    '<button class="btn btn-primary btn-full" type="submit">Sign in</button>' +
    '<div class="err" id="login-err"></div>' +
    '</form></div></div>';

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const errEl = document.getElementById("login-err");
    errEl.textContent = "";
    try {
      const res = await api("/v1/admin/login", {
        method: "POST",
        body: {
          username: document.getElementById("login-user").value.trim(),
          password: document.getElementById("login-pass").value,
        },
      });
      sessionStorage.setItem(TOKEN_KEY, res.token);
      sessionStorage.setItem(USER_KEY, res.username);
      await boot();
    } catch (err) {
      errEl.textContent = err.message === "unauthenticated" ? "Invalid admin username or password." : err.message;
    }
  });
}

async function renderDashboard() {
  let config, usersRes, invitesRes;
  try {
    [config, usersRes, invitesRes] = await Promise.all([
      api("/v1/admin/config"),
      api("/v1/admin/users"),
      api("/v1/admin/invites"),
    ]);
  } catch (err) {
    if (err.status === 401 || err.status === 403) {
      sessionStorage.removeItem(TOKEN_KEY);
      renderLogin();
      return;
    }
    app.innerHTML = '<div class="wrap"><div class="card"><p class="err">Failed to load dashboard: ' + esc(err.message) + '</p></div></div>';
    return;
  }

  const users = usersRes.users || [];
  const invites = invitesRes.invites || [];
  const totalBytes = users.reduce((sum, u) => sum + u.usedBytes, 0);
  const modeLabel = config.registrationMode === "invite" ? "Invite-only" : config.registrationMode === "open" ? "Open signup" : "Closed";

  app.innerHTML =
    '<div class="wrap">' +
    '<div class="topbar">' +
    '<div class="brand">CloudSync Admin <span class="badge">' + esc(location.host) + '</span> <span class="badge ok">' + esc(modeLabel) + '</span></div>' +
    '<div class="row"><a class="btn btn-sm" href="/join">Join page</a><button class="btn btn-sm" id="logout-btn">Sign out</button></div>' +
    '</div>' +
    '<div class="stats">' +
    '<div class="stat"><div class="stat-label">Users</div><div class="stat-value">' + users.length + '</div></div>' +
    '<div class="stat"><div class="stat-label">Encrypted Storage</div><div class="stat-value">' + esc(fmtBytes(totalBytes)) + '</div></div>' +
    '<div class="stat"><div class="stat-label">Active Invites</div><div class="stat-value">' + invites.length + '</div></div>' +
    '</div>' +

    '<div class="card">' +
    '<h2>Server Access & Quotas</h2>' +
    '<p class="sub">Control who can create accounts on this server and default storage caps.</p>' +
    '<div class="row">' +
    '<div class="grow"><label>Registration mode</label><select id="cfg-mode">' +
    '<option value="invite"' + (config.registrationMode === "invite" ? " selected" : "") + '>Invite-only</option>' +
    '<option value="open"' + (config.registrationMode === "open" ? " selected" : "") + '>Open signup</option>' +
    '<option value="closed"' + (config.registrationMode === "closed" ? " selected" : "") + '>Closed</option>' +
    '</select></div>' +
    '<div class="grow"><label>Default quota</label><select id="cfg-quota">' + quotaOptions(config.defaultQuotaBytes) + '</select></div>' +
    '<div class="grow"><label>Max users (blank = unlimited)</label><input id="cfg-max" type="number" min="1" placeholder="Unlimited" value="' + (config.maxUsers ?? "") + '"></div>' +
    '<button class="btn btn-primary" id="save-cfg">Save</button>' +
    '</div>' +
    '<div id="cfg-msg"></div>' +
    '</div>' +

    '<div class="card">' +
    '<h2>Invite a User</h2>' +
    '<p class="sub">Generate a single-use invite link. Opening the link launches Obsidian directly into account creation.</p>' +
    '<div class="row">' +
    '<div class="grow"><label>Quota</label><select id="inv-quota">' + quotaOptions(config.defaultQuotaBytes) + '</select></div>' +
    '<div class="grow"><label>Expires in</label><select id="inv-hours">' +
    '<option value="24">24 hours</option><option value="72" selected>3 days</option><option value="168">7 days</option><option value="720">30 days</option>' +
    '</select></div>' +
    '<button class="btn btn-primary" id="gen-invite">Generate invite link</button>' +
    '</div>' +
    '<div id="inv-out"></div>' +
    '<div id="inv-list" style="margin-top:14px">' +
    (invites.length === 0 ? '<p class="meta">No active unused invites.</p>' : invites.map((inv) =>
      '<div class="list-item"><div><strong>' + esc(inv.inviteId.slice(0, 8)) + '</strong> <span class="badge">' + esc(fmtBytes(inv.quotaBytes)) + '</span>' +
      '<div class="meta">Expires ' + esc(new Date(inv.expiresAtMs).toLocaleString()) + '</div></div>' +
      '<button class="btn btn-sm btn-danger" data-revoke="' + esc(inv.inviteId) + '">Revoke</button></div>'
    ).join("")) +
    '</div></div>' +

    '<div class="card">' +
    '<h2>Hosted Users (' + users.length + ')</h2>' +
    '<p class="sub">Each user has an isolated encrypted database, separate blob prefix, and independent vault keys.</p>' +
    (users.length === 0
      ? '<p class="meta">No users registered yet. Generate an invite link above to create your own Obsidian account.</p>'
      : users.map((u) => {
          const pct = Math.min(100, Math.round((u.usedBytes / Math.max(1, u.quotaBytes)) * 100));
          const disabled = u.disabledAtMs !== null;
          return '<div class="list-item">' +
            '<div><div><strong>@' + esc(u.username) + '</strong> ' +
            '<span class="badge ' + (disabled ? "danger" : "ok") + '">' + (disabled ? "Disabled" : "Active") + '</span></div>' +
            '<div class="meta">' + esc(fmtBytes(u.usedBytes)) + ' / ' + esc(fmtBytes(u.quotaBytes)) + ' (' + pct + '%) &middot; ' + u.vaultCount + ' ' + (u.vaultCount === 1 ? "vault" : "vaults") + '</div>' +
            '<div class="bar"><span style="width:' + pct + '%"></span></div></div>' +
            '<div class="row">' +
            '<select style="width:auto" data-quota-user="' + esc(u.username) + '">' + quotaOptions(u.quotaBytes) + '</select>' +
            (!u.isPrimary ? '<button class="btn btn-sm ' + (disabled ? "" : "btn-danger") + '" data-toggle-user="' + esc(u.username) + '" data-disabled="' + (disabled ? "1" : "0") + '">' + (disabled ? "Enable" : "Disable") + '</button>' : '') +
            '</div></div>';
        }).join("")) +
    '</div></div>';

  document.getElementById("logout-btn").addEventListener("click", async () => {
    await api("/v1/admin/logout", { method: "POST" }).catch(() => {});
    sessionStorage.removeItem(TOKEN_KEY);
    renderLogin();
  });

  document.getElementById("save-cfg").addEventListener("click", async () => {
    const msg = document.getElementById("cfg-msg");
    msg.className = "";
    msg.textContent = "";
    const maxRaw = document.getElementById("cfg-max").value.trim();
    try {
      await api("/v1/admin/config", {
        method: "PATCH",
        body: {
          registrationMode: document.getElementById("cfg-mode").value,
          defaultQuotaBytes: Number(document.getElementById("cfg-quota").value),
          maxUsers: maxRaw === "" ? null : Number(maxRaw),
        },
      });
      await renderDashboard();
    } catch (err) {
      msg.className = "err";
      msg.textContent = err.message;
    }
  });

  document.getElementById("gen-invite").addEventListener("click", async () => {
    const out = document.getElementById("inv-out");
    out.innerHTML = "";
    try {
      const res = await api("/v1/admin/invites", {
        method: "POST",
        body: {
          quotaBytes: Number(document.getElementById("inv-quota").value),
          expiresInHours: Number(document.getElementById("inv-hours").value),
        },
      });
      const link = location.origin + "/join#" + res.inviteCode;
      out.innerHTML =
        '<div style="margin-top:12px">' +
        '<div class="meta">Invite link (single-use, quota ' + esc(fmtBytes(res.quotaBytes)) + ', expires ' + esc(new Date(res.expiresAtMs).toLocaleString()) + '):</div>' +
        '<div class="code-box" id="new-inv-link">' + esc(link) + '</div>' +
        '<div class="row">' +
        '<button class="btn btn-sm btn-primary" id="copy-link">Copy invite link</button>' +
        '<button class="btn btn-sm" id="copy-code">Copy invite code only</button>' +
        '<a class="btn btn-sm" href="' + esc(link) + '" target="_blank" rel="noopener">Open join page</a>' +
        '</div></div>';
      document.getElementById("copy-link").addEventListener("click", () => {
        navigator.clipboard?.writeText(link);
        document.getElementById("copy-link").textContent = "Copied!";
      });
      document.getElementById("copy-code").addEventListener("click", () => {
        navigator.clipboard?.writeText(res.inviteCode);
        document.getElementById("copy-code").textContent = "Copied!";
      });
    } catch (err) {
      out.innerHTML = '<div class="err">' + esc(err.message) + '</div>';
    }
  });

  app.querySelectorAll("[data-revoke]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await api("/v1/admin/invites/" + encodeURIComponent(btn.dataset.revoke), { method: "DELETE" });
      await renderDashboard();
    });
  });

  app.querySelectorAll("[data-quota-user]").forEach((sel) => {
    sel.addEventListener("change", async () => {
      await api("/v1/admin/users/" + encodeURIComponent(sel.dataset.quotaUser), {
        method: "PATCH",
        body: { quotaBytes: Number(sel.value) },
      });
      await renderDashboard();
    });
  });

  app.querySelectorAll("[data-toggle-user]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const disabled = btn.dataset.disabled === "1";
      await api("/v1/admin/users/" + encodeURIComponent(btn.dataset.toggleUser), {
        method: "PATCH",
        body: { disabled: !disabled },
      });
      await renderDashboard();
    });
  });
}

async function boot() {
  try {
    const info = await api("/v1/server/info");
    if (!info.adminConfigured) {
      renderSetup(info);
      return;
    }
    if (!sessionStorage.getItem(TOKEN_KEY)) {
      renderLogin();
      return;
    }
    await renderDashboard();
  } catch (err) {
    app.innerHTML = '<div class="wrap-narrow"><div class="card"><h1>CloudSync Server</h1><p class="err">' + esc(err.message) + '</p></div></div>';
  }
}
boot();
</script>
</body>
</html>`;
}

function joinHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Join CloudSync</title>
<style>${sharedCss}</style>
</head>
<body>
<div class="wrap-narrow">
  <div class="card" id="join-card">
    <h1>Join CloudSync</h1>
    <p class="sub" id="join-sub">Loading server status...</p>
    <div id="join-body"></div>
  </div>
</div>
<script>
const invite = location.hash ? decodeURIComponent(location.hash.slice(1).trim()) : "";
const origin = location.origin;
const sub = document.getElementById("join-sub");
const body = document.getElementById("join-body");

function esc(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function boot() {
  try {
    const res = await fetch("/v1/server/info");
    const info = await res.json();
    if (info.registrationMode === "closed") {
      sub.textContent = "This CloudSync server is currently closed to new signups.";
      return;
    }
    const needsInvite = info.registrationMode === "invite";
    if (needsInvite && !invite) {
      sub.textContent = "This server is invite-only. Ask the server admin for an invite link or code.";
      body.innerHTML = '<div class="meta">Server URL:</div><div class="code-box">' + esc(origin) + '</div>';
      return;
    }
    sub.textContent = "Create your end-to-end encrypted Obsidian sync account on " + location.host + ".";
    const params = new URLSearchParams({ url: origin });
    if (invite) params.set("invite", invite);
    const deepLink = "obsidian://cloudsync-join?" + params.toString();

    body.innerHTML =
      '<a class="btn btn-primary btn-full" href="' + esc(deepLink) + '">Open in Obsidian</a>' +
      '<p class="meta" style="margin:14px 0 6px">Or in Obsidian go to <strong>Settings &rarr; CloudSync &rarr; Create account</strong> and paste:</p>' +
      '<div class="meta">Server URL</div><div class="code-box">' + esc(origin) + '</div>' +
      '<button class="btn btn-sm" id="copy-url">Copy Server URL</button>' +
      (invite ? '<div class="meta" style="margin-top:12px">Invite code</div><div class="code-box">' + esc(invite) + '</div><button class="btn btn-sm" id="copy-inv">Copy Invite Code</button>' : '') +
      '<p class="meta" style="margin-top:16px">Zero-knowledge encryption: your vault key is generated locally inside Obsidian and never leaves your device.</p>';

    document.getElementById("copy-url").addEventListener("click", () => {
      navigator.clipboard?.writeText(origin);
      document.getElementById("copy-url").textContent = "Copied!";
    });
    const copyInv = document.getElementById("copy-inv");
    if (copyInv) {
      copyInv.addEventListener("click", () => {
        navigator.clipboard?.writeText(invite);
        copyInv.textContent = "Copied!";
      });
    }
  } catch (err) {
    sub.textContent = "Could not reach server.";
    body.innerHTML = '<div class="err">' + esc(err.message) + '</div>';
  }
}
boot();
</script>
</body>
</html>`;
}

export function renderServerWebUi(pathname: string): Response | null {
  if (pathname === "/" || pathname === "/admin" || pathname === "/admin/") {
    return new Response(adminHtml(), { status: 200, headers: securityHeaders });
  }
  if (pathname === "/join" || pathname === "/join/") {
    return new Response(joinHtml(), { status: 200, headers: securityHeaders });
  }
  return null;
}
