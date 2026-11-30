(function () {
  "use strict";
  var cfg = window.PROXY_CONFIG || {};
  var PROXY = String(cfg.proxyBase || "").replace(/\/+$/, "");
  var HISTORY_KEY = "relay.history.v1";
  var $ = function (id) { return document.getElementById(id); };

  // Theme
  var root = document.documentElement;
  var saved = localStorage.getItem("relay.theme");
  if (saved) root.setAttribute("data-theme", saved);
  else if (window.matchMedia("(prefers-color-scheme: light)").matches) root.setAttribute("data-theme", "light");
  $("theme-toggle").addEventListener("click", function () {
    var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    localStorage.setItem("relay.theme", next);
  });

  $("proxy-base").textContent = PROXY || "(未設定)";
  $("session-view").href = PROXY + "/__px/session";
  $("session-clear").href = PROXY + "/__px/clear";

  // Input normalisation mirrors the Worker so the hint is accurate.
  function normalize(input) {
    var s = String(input || "").trim();
    if (!s) return null;
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return s;
    if (!/\s/.test(s) && /^[^\s/]+\.[^\s/]{2,}(\/.*)?$/.test(s)) return "https://" + s;
    return "https://duckduckgo.com/html/?q=" + encodeURIComponent(s);
  }
  function showError(msg) {
    var e = $("error");
    if (!msg) { e.hidden = true; return; }
    e.textContent = msg; e.hidden = false;
  }
  function toast(msg) {
    var t = document.createElement("div");
    t.className = "toast"; t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, 2500);
  }

  // History
  function loadHistory() { try { return JSON.parse(localStorage.getItem(HISTORY_KEY)) || []; } catch (e) { return []; } }
  function saveHistory(url) {
    var h = loadHistory().filter(function (x) { return x !== url; });
    h.unshift(url);
    localStorage.setItem(HISTORY_KEY, JSON.stringify(h.slice(0, 20)));
    renderHistory();
  }
  function renderHistory() {
    var ul = $("history"), h = loadHistory();
    ul.innerHTML = "";
    if (!h.length) { ul.innerHTML = '<li class="empty">まだ履歴はありません</li>'; return; }
    h.forEach(function (u) {
      var li = document.createElement("li"), a = document.createElement("a");
      a.href = "#"; a.textContent = u; a.title = u;
      a.addEventListener("click", function (ev) { ev.preventDefault(); go(u); });
      li.appendChild(a); ul.appendChild(li);
    });
  }
  $("clear-history").addEventListener("click", function () { localStorage.removeItem(HISTORY_KEY); renderHistory(); });

  // Navigation goes through the Worker's /go endpoint, which validates and redirects.
  async function go(raw) {
    showError("");
    var target = normalize(raw);
    if (!target) return showError("URL を入力してください。");
    var btn = document.querySelector(".primary");
    btn.disabled = true;
    try {
      var res = await fetch(PROXY + "/api/resolve?url=" + encodeURIComponent(target), { mode: "cors" });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        var msg = (data.error && data.error.message) || ("HTTP " + res.status);
        return showError("このURLは開けません: " + msg);
      }
      saveHistory(data.target || target);
      var dest = PROXY + "/go?url=" + encodeURIComponent(data.target || target);
      if ($("new-tab").checked) window.open(dest, "_blank", "noopener");
      else location.href = dest;
    } catch (e) {
      // Network/CORS failure: fall back to direct navigation (the Worker validates again).
      saveHistory(target);
      location.href = PROXY + "/go?url=" + encodeURIComponent(target);
    } finally {
      btn.disabled = false;
    }
  }

  $("go-form").addEventListener("submit", function (ev) { ev.preventDefault(); go($("url").value); });
  $("url").addEventListener("input", function () {
    var t = normalize(this.value);
    $("hint").textContent = t ? "→ " + t : "";
  });
  document.querySelectorAll("#quick button").forEach(function (b) {
    b.addEventListener("click", function () { go(b.getAttribute("data-url")); });
  });

  // Health check
  fetch(PROXY + "/api/health", { mode: "cors" })
    .then(function (r) { return r.json(); })
    .then(function (d) {
      $("status").classList.add(d.ok ? "ok" : "bad");
      $("status-text").textContent = d.ok ? "稼働中 v" + d.version : "異常";
    })
    .catch(function () { $("status").classList.add("bad"); $("status-text").textContent = "接続不可"; });

  if (/[?&]cleared=1/.test(location.search)) { toast("セッションを破棄しました"); history.replaceState(null, "", location.pathname); }
  renderHistory();
  $("url").focus();
})();
