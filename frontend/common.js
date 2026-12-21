/* BIOPAY shared helpers: header, footer, toast, formatting, API wrapper */
(function () {
  const FP_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M12 3a8 8 0 0 0-8 8v1"/><path d="M12 7a4 4 0 0 0-4 4v2.5c0 2 .6 3.7 1.7 5"/>' +
    '<path d="M12 11v3c0 2 .5 3.6 1.4 5"/><path d="M16 11.5V13c0 2.2.5 4 1.5 5.5"/><path d="M20 11a8 8 0 0 0-3.2-6.4"/></svg>';

  const LINKS = [
    ["home", "index.html", "Home"],
    ["terminal", "terminal.html", "Terminal Simulator"],
    ["enroll", "enroll.html", "Enrollment"],
    ["admin", "admin.html", "Admin Console"],
    ["docs", "/docs", "API Reference"]
  ];

  const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const money = n => "\u20B9" + Number(n || 0).toLocaleString("en-IN");

  function header(active) {
    const el = document.getElementById("hdr");
    if (!el) return;
    el.className = "site-header";
    el.innerHTML = '<div class="inner"><a class="brand" href="index.html">' + FP_ICON +
      '<span>BIOPAY<small>BIOMETRIC PAYMENTS</small></span></a><nav>' +
      LINKS.map(l => `<a href="${l[1]}" class="${l[0] === active ? "active" : ""}">${l[2]}</a>`).join("") +
      '</nav><span class="authbox" id="authbox"></span></div>';
    showAuth();
    const f = document.getElementById("ftr");
    if (f) {
      f.className = "site-footer";
      f.textContent = "BIOPAY is a final-year project prototype. The bank, Aadhaar and fingerprint sensor are simulated for demonstration.";
    }
  }

  /* Shows the logged-in admin and a Log out button, or a Log in link. */
  async function showAuth() {
    const box = document.getElementById("authbox");
    if (!box) return;
    let name = null;
    try {
      const r = await fetch("/admin/me");
      if (r.ok) name = (await r.json()).username;
    } catch (e) { /* server not reachable: show the login link */ }
    if (!name) { box.innerHTML = '<a href="login.html">Admin login</a>'; return; }
    box.innerHTML = '<span class="who"></span><button type="button" class="linkbtn" id="logoutBtn">Log out</button>';
    box.querySelector(".who").textContent = name;
    document.getElementById("logoutBtn").addEventListener("click", async () => {
      try { await fetch("/admin/logout", { method: "POST" }); } catch (e) { /* ignore */ }
      location.href = "login.html";
    });
  }

  function toast(msg, kind) {
    let box = document.getElementById("toasts");
    if (!box) { box = document.createElement("div"); box.id = "toasts"; document.body.appendChild(box); }
    const t = document.createElement("div");
    t.className = "toast " + (kind || "");
    t.textContent = msg;
    box.appendChild(t);
    setTimeout(() => t.remove(), 3500);
  }

  async function api(path, opts) {
    const res = await fetch(path, opts);
    let data = null;
    try { data = await res.json(); } catch (e) { /* no body */ }
    const d = data && data.detail;
    if (res.status === 401 && d && d.code === "ADMIN_AUTH_REQUIRED") {      // not logged in: go to the login page
      location.href = "login.html?next=" + encodeURIComponent(location.pathname.split("/").pop());
      return new Promise(() => {});                                       // stop the calling code, the page is leaving
    }
    return { ok: res.ok, status: res.status, data: data || {} };
  }

  function post(path, body) {
    return api(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  }

  function errText(data) {
    const d = data && data.detail;
    if (Array.isArray(d)) return d.map(x => ((x.loc || []).slice(-1)[0] || "field") + ": " + x.msg).join("; ");
    if (d && typeof d === "object") return d.reason || d.code || JSON.stringify(d);
    return d || "Unexpected error";
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(iso) ? iso : iso + "Z");
    return isNaN(d) ? esc(iso) : d.toLocaleString("en-IN", { day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  window.BP = { header, toast, api, post, errText, esc, money, fmtTime, FP_ICON };
})();