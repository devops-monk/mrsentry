// mrsentry website: theme toggle, mobile menu, copy buttons, tabs, heading anchors, scroll reveal,
// docs search, the "On this page" column, the configuration filter and enlargeable diagrams.
(function () {
  var root = document.documentElement;

  var themeBtn = document.querySelector(".theme-btn");
  if (themeBtn) themeBtn.addEventListener("click", function () {
    var dark = root.dataset.theme ? root.dataset.theme === "dark"
      : window.matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme = dark ? "light" : "dark";
    try { localStorage.setItem("theme", root.dataset.theme); } catch (e) {}
  });

  // Docs sidebar starts collapsed on phones so the page content comes first.
  if (window.matchMedia("(max-width: 834px)").matches) {
    document.querySelectorAll(".sidebar details").forEach(function (d) { d.open = false; });
  }

  var menuBtn = document.querySelector(".menu-btn");
  var links = document.getElementById("nav-links");
  if (menuBtn && links) menuBtn.addEventListener("click", function () {
    var open = links.classList.toggle("open");
    menuBtn.setAttribute("aria-expanded", String(open));
  });

  document.querySelectorAll("pre").forEach(function (pre) {
    var btn = document.createElement("button");
    btn.className = "copy";
    btn.type = "button";
    btn.textContent = "Copy";
    btn.addEventListener("click", function () {
      var code = pre.querySelector("code") || pre;
      var text = code.innerText.replace(/\n$/, "");
      var done = function () {
        btn.textContent = "Copied";
        btn.classList.add("done");
        setTimeout(function () { btn.textContent = "Copy"; btn.classList.remove("done"); }, 1500);
      };
      if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, function () {});
    });
    pre.appendChild(btn);
  });

  document.querySelectorAll(".tabs").forEach(function (tabs) {
    var buttons = tabs.querySelectorAll(".tab-list button");
    var panels = tabs.querySelectorAll(".tab-panel");
    buttons.forEach(function (b, i) {
      b.addEventListener("click", function () {
        buttons.forEach(function (x, j) { x.setAttribute("aria-selected", String(i === j)); });
        panels.forEach(function (p, j) { p.classList.toggle("active", i === j); });
      });
    });
  });

  document.querySelectorAll(".doc h2[id], .doc h3[id]").forEach(function (h) {
    var a = document.createElement("a");
    a.className = "anchor";
    a.href = "#" + h.id;
    a.textContent = "#";
    a.setAttribute("aria-label", "Link to this section");
    h.appendChild(a);
  });

  // ---- "On this page": built from the h2 headings, with the current section highlighted while scrolling
  var toc = document.querySelector(".toc");
  var heads = Array.prototype.slice.call(document.querySelectorAll(".doc h2[id]"));
  var headingText = function (h) {
    return Array.prototype.map.call(h.childNodes, function (n) {
      // skip the "#" anchor link and code labels such as "gitlab.*" next to the section name
      return n.nodeName === "CODE" || (n.classList && n.classList.contains("anchor")) ? "" : n.textContent;
    }).join("").trim();
  };
  if (toc && heads.length >= 3) {
    var list = document.createElement("ul");
    var tocLinks = heads.map(function (h) {
      var li = document.createElement("li"), a = document.createElement("a");
      a.href = "#" + h.id;
      a.textContent = headingText(h);
      li.appendChild(a);
      list.appendChild(li);
      return a;
    });
    var title = document.createElement("p");
    title.className = "toc-title";
    title.textContent = "On this page";
    toc.appendChild(title);
    toc.appendChild(list);
    toc.hidden = false;
    document.querySelector(".docs").classList.add("has-toc");
    var ticking = false;
    var spy = function () {
      ticking = false;
      var y = (parseFloat(getComputedStyle(root).getPropertyValue("--nav-h")) || 48) + 90, cur = 0;
      heads.forEach(function (h, i) { if (h.getBoundingClientRect().top <= y) cur = i; });
      if (window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 4) cur = heads.length - 1;
      tocLinks.forEach(function (a, i) {
        if (i === cur) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
      });
    };
    window.addEventListener("scroll", function () { if (!ticking) { ticking = true; requestAnimationFrame(spy); } },
                            { passive: true });
    spy();
  }

  // ---- docs search: the index (built with the site) loads on first use
  var esc = function (t) {
    return t.replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  };
  var search = document.querySelector(".search");
  if (search) {
    var input = search.querySelector("input"), box = search.querySelector(".search-results");
    var base = search.dataset.root || "", index = null, waiting = null, hits = [], active = -1;
    var load = function (cb) {
      if (index) return cb();
      if (window.MRSENTRY_SEARCH) { index = window.MRSENTRY_SEARCH; return cb(); }
      if (waiting) { waiting.push(cb); return; }   // already loading: run once it arrives
      waiting = [cb];
      var s = document.createElement("script");
      s.src = base + "static/search-index.js?v=" + (search.dataset.version || "");
      s.onload = function () {
        index = window.MRSENTRY_SEARCH || [];
        waiting.forEach(function (f) { f(); });
      };
      document.head.appendChild(s);
    };
    var score = function (e, terms) {
      var s = e.s.toLowerCase(), t = e.t.toLowerCase(), x = e.x.toLowerCase(), total = 0;
      for (var i = 0; i < terms.length; i++) {
        var q = terms[i], w;
        if (s === q) w = 14;
        else if (s.indexOf(q) === 0) w = 9;
        else if (s.indexOf(q) >= 0) w = 6;
        else if (t.indexOf(q) >= 0) w = 3;
        else if (x.indexOf(q) >= 0) w = 1;
        else return 0;
        total += w;
      }
      return total + (e.s ? 0 : -0.5);
    };
    var mark = function (text, terms) {
      var out = esc(text);
      terms.forEach(function (q) {
        var re = new RegExp("(" + esc(q).replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + ")", "ig");
        out = out.replace(re, "<mark>$1</mark>");
      });
      return out;
    };
    var snippet = function (x, terms) {
      var lx = x.toLowerCase(), at = -1;
      terms.forEach(function (q) { var i = lx.indexOf(q); if (i >= 0 && (at < 0 || i < at)) at = i; });
      if (at < 0) return x.slice(0, 140);
      var start = Math.max(0, at - 50);
      return (start ? "…" : "") + x.slice(start, start + 160) + (start + 160 < x.length ? "…" : "");
    };
    var setActive = function (i) {
      var items = box.querySelectorAll(".sr");
      active = items.length ? (i + items.length) % items.length : -1;
      items.forEach(function (el, j) { el.setAttribute("aria-selected", String(j === active)); });
      if (active >= 0) items[active].scrollIntoView({ block: "nearest" });
    };
    var close = function () { box.hidden = true; input.setAttribute("aria-expanded", "false"); active = -1; };
    var run = function () {
      var q = input.value.trim().toLowerCase();
      if (q.length < 2) { close(); return; }
      load(function () {
        var terms = q.split(/\s+/).filter(Boolean);
        hits = index.map(function (e) { return { e: e, s: score(e, terms) }; })
          .filter(function (h) { return h.s > 0; })
          .sort(function (a, b) { return b.s - a.s; }).slice(0, 8);
        if (!hits.length) {
          box.innerHTML = '<p class="sr-empty">No results for <b>' + esc(input.value.trim()) + "</b></p>";
        } else {
          box.innerHTML = hits.map(function (h, i) {
            var e = h.e, where = e.t + (e.k ? " · " + e.k : "");
            return '<a class="sr" role="option" id="sr-' + i + '" href="' + esc(base + e.u) + '">' +
              '<span class="sr-where">' + esc(where) + "</span>" +
              "<b>" + mark(e.s || e.t, terms) + "</b>" +
              (e.x ? "<small>" + mark(snippet(e.x, terms), terms) + "</small>" : "") + "</a>";
          }).join("");
        }
        box.hidden = false;
        input.setAttribute("aria-expanded", "true");
        setActive(hits.length ? 0 : -1);
      });
    };
    input.addEventListener("input", run);
    input.addEventListener("focus", function () { load(function () {}); if (input.value.trim().length >= 2) run(); });
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "ArrowDown") { ev.preventDefault(); setActive(active + 1); }
      else if (ev.key === "ArrowUp") { ev.preventDefault(); setActive(active - 1); }
      else if (ev.key === "Enter") {
        var items = box.querySelectorAll(".sr");
        if (items.length) { ev.preventDefault(); window.location.href = items[Math.max(active, 0)].href; close(); }
      } else if (ev.key === "Escape") { if (input.value) { input.value = ""; close(); } else input.blur(); }
    });
    box.addEventListener("click", function (ev) { if (ev.target.closest(".sr")) close(); });
    document.addEventListener("click", function (ev) { if (!search.contains(ev.target)) close(); });
    document.addEventListener("keydown", function (ev) {
      var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName) ||
                   document.activeElement.isContentEditable;
      if ((ev.key === "/" && !typing) || (ev.key.toLowerCase() === "k" && (ev.metaKey || ev.ctrlKey))) {
        ev.preventDefault();
        input.focus();
        input.select();
      }
    });
  }

  // ---- configuration reference: filter the settings tables as you type
  var cfgInput = document.querySelector(".cfg-filter input");
  if (cfgInput) {
    var cfgRows = Array.prototype.map.call(document.querySelectorAll(".cfg-sec tr[id]"), function (tr) {
      return { tr: tr, text: tr.textContent.toLowerCase() };
    });
    var cfgSecs = document.querySelectorAll(".cfg-sec");
    var cfgCount = document.querySelector(".cfg-count"), cfgNone = document.querySelector(".cfg-none");
    var filter = function () {
      var terms = cfgInput.value.trim().toLowerCase().split(/\s+/).filter(Boolean), shown = 0;
      cfgRows.forEach(function (r) {
        var ok = terms.every(function (q) { return r.text.indexOf(q) >= 0; });
        r.tr.hidden = !ok;
        if (ok) shown++;
      });
      cfgSecs.forEach(function (sec) { sec.hidden = !sec.querySelector("tr[id]:not([hidden])"); });
      cfgCount.textContent = terms.length ? shown + " of " + cfgRows.length : "";
      cfgNone.hidden = shown > 0;
    };
    cfgInput.addEventListener("input", filter);
    cfgInput.addEventListener("keydown", function (ev) { if (ev.key === "Escape") { cfgInput.value = ""; filter(); } });
  }

  var items = document.querySelectorAll(".reveal");
  if ("IntersectionObserver" in window) {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add("in"); io.unobserve(e.target); }
      });
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    items.forEach(function (el) { io.observe(el); });
  } else {
    items.forEach(function (el) { el.classList.add("in"); });
  }
  // ---- wide diagrams (C4, sequence): "Expand" opens the figure at full width, because the doc column is narrow
  var figs = document.querySelectorAll("figure.wide-fig");
  figs.forEach(function (fig) {
    var open = document.createElement("button");
    open.type = "button";
    open.className = "fig-expand";
    open.textContent = "Expand";
    open.setAttribute("aria-label", "Expand this diagram");
    fig.insertBefore(open, fig.firstChild);
    open.addEventListener("click", function () {
      var overlay = document.createElement("div");
      overlay.className = "fig-overlay";
      overlay.setAttribute("role", "dialog");
      overlay.setAttribute("aria-modal", "true");
      overlay.setAttribute("aria-label", "Diagram");
      var panel = document.createElement("div");
      panel.className = "fig-panel";
      var close = document.createElement("button");
      close.type = "button";
      close.className = "fig-close";
      close.textContent = "Close";
      panel.appendChild(close);
      var body = fig.cloneNode(true);
      var stale = body.querySelector(".fig-expand");
      if (stale) stale.remove();
      panel.appendChild(body);
      overlay.appendChild(panel);
      document.body.appendChild(overlay);
      document.body.classList.add("fig-open");
      close.focus();
      function done() {
        document.removeEventListener("keydown", onKey);
        overlay.remove();
        document.body.classList.remove("fig-open");
        open.focus();
      }
      function onKey(e) { if (e.key === "Escape") done(); }
      document.addEventListener("keydown", onKey);
      close.addEventListener("click", done);
      overlay.addEventListener("click", function (e) { if (e.target === overlay) done(); });
    });
  });
  // ---- home page "how it works": click or use the arrow keys to move between steps
  document.querySelectorAll("[data-stepper]").forEach(function (st) {
    var buttons = Array.prototype.slice.call(st.querySelectorAll(".stepper-list button"));
    var panels = st.querySelectorAll(".step-panel");
    function show(i, focus) {
      buttons.forEach(function (b, k) { b.setAttribute("aria-selected", String(k === i)); b.tabIndex = k === i ? 0 : -1; });
      panels.forEach(function (p, k) { p.classList.toggle("active", k === i); });
      if (focus) buttons[i].focus();
    }
    buttons.forEach(function (b, i) {
      b.addEventListener("click", function () { show(i, false); });
      b.addEventListener("keydown", function (e) {
        var next = e.key === "ArrowDown" || e.key === "ArrowRight" ? i + 1
                 : e.key === "ArrowUp" || e.key === "ArrowLeft" ? i - 1 : null;
        if (next === null) return;
        e.preventDefault();
        show((next + buttons.length) % buttons.length, true);
      });
    });
    show(0, false);
  });
})();
