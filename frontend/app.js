(function () {
  "use strict";
  // Same origin: the Render server relays /go, /p/*, /ws/*, /api/*, /__px/* to the Worker.
  var PROXY = "";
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

  $("proxy-base").textContent = location.host + "（サーバー側で Worker へ中継）";
  $("session-view").href = PROXY + "/__px/session";
  $("clear-form").action = PROXY + "/__px/clear";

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

  // Open the target with a same-origin top-level form POST (relayed to the Worker server-side).
  // The destination is only in the request body; the Worker answers with a redirect to an
  // opaque session-bound token URL, so it never shows up in the address bar, history or logs.
  function submitToProxy(target, newTab) {
    var f = document.createElement("form");
    f.method = "POST";
    f.action = PROXY + "/go";
    f.target = newTab ? "_blank" : "_self";
    f.style.display = "none";
    var i = document.createElement("input");
    i.type = "hidden"; i.name = "url"; i.value = target;
    f.appendChild(i);
    document.body.appendChild(f);
    f.submit();
    setTimeout(function () { f.remove(); }, 0);
  }

  async function go(raw) {
    showError("");
    var target = normalize(raw);
    if (!target) return showError("URL を入力してください。");
    var btn = document.querySelector(".primary");
    btn.disabled = true;
    try {
      // Validate first (POST body, no URL in the query string) for instant feedback.
      var res = await fetch(PROXY + "/api/resolve", {
        method: "POST", credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: target })
      });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok) {
        var msg = (data.error && data.error.message) || ("HTTP " + res.status);
        return showError("このURLは開けません: " + msg);
      }
      target = data.target || target;
    } catch (e) {
      // Validation endpoint unreachable: the Worker validates again on /go.
    } finally {
      btn.disabled = false;
    }
    saveHistory(target);
    submitToProxy(target, $("new-tab").checked);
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
  fetch(PROXY + "/api/health")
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
