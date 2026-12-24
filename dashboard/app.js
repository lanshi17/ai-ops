(function () {
  "use strict";

  var PAGE = document.body.getAttribute("data-page") || "login";
  var STACKSTORM_UI_URL = typeof window.AIOPS_STACKSTORM_UI_URL === "string"
    ? window.AIOPS_STACKSTORM_UI_URL
    : "";

  var state = {
    principal: null,
    machines: [],
    incidents: [],
    users: [],
    platformAudit: [],
    offset: 0,
    limit: 50,
    total: 0,
    machineId: null,
    incidentId: null
  };
  var realtimeSource = null;
  var realtimeRefreshTimer = null;

  var PAGE_META = {
    incidents: { label: "故障事件中心", href: "/dashboard/incidents/" },
    incident: { label: "Incident 详情", href: "/dashboard/incidents/" },
    machines: { label: "机器中心", href: "/dashboard/machines/" },
    machine: { label: "机器详情", href: "/dashboard/machines/" },
    users: { label: "用户管理", href: "/dashboard/users/" },
    audit: { label: "审计查询", href: "/dashboard/audit/" }
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function normalizeClass(value) {
    return String(value || "unknown")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "");
  }

  function inferMessageTone(text) {
    if (/失败|错误|无效|invalid|unauthenticated/i.test(text)) return "error";
    if (/加载中|正在刷新|查询中|提交中|正在验证/.test(text)) return "loading";
    if (/已保存|已清除|已创建|已更新|已吊销|已确认|已提交|已人工关闭|已注册|成功/.test(text)) {
      return "success";
    }
    return "";
  }

  function setNodeMessage(node, message) {
    if (!node) return;
    var text = message || "";
    node.textContent = text;
    if (text) {
      var tone = inferMessageTone(text);
      if (tone) node.dataset.tone = tone;
      else delete node.dataset.tone;
    } else {
      delete node.dataset.tone;
    }
  }

  function setMessage(message, nodeId) {
    setNodeMessage(byId(nodeId || "status-message"), message);
  }

  function clearChildren(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function element(tag, text, className) {
    var node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function badge(text, className) {
    return element("span", text || "-", "badge" + (className ? " " + className : ""));
  }

  function rowLink(text, href) {
    var link = element("a", text, "row-link");
    link.href = href;
    return link;
  }

  function formatTime(value) {
    if (!value) return "-";
    var date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString();
  }

  function svgIcon(paths, viewBox) {
    var namespace = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(namespace, "svg");
    svg.setAttribute("viewBox", viewBox || "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.5");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    paths.forEach(function (d) {
      var path = document.createElementNS(namespace, "path");
      path.setAttribute("d", d);
      svg.appendChild(path);
    });
    return svg;
  }

  function setIdentity(text, authenticated) {
    var identity = byId("current-user");
    if (!identity) return;
    identity.textContent = text;
    identity.classList.toggle("is-authenticated", Boolean(authenticated));
  }

  function apiRequest(path, options) {
    var opts = options || {};
    return fetch(path, {
      method: opts.method || "GET",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      body: opts.body ? JSON.stringify(opts.body) : undefined
    }).then(function (response) {
      return response.json().catch(function () { return null; }).then(function (body) {
        if (!response.ok) {
          var message = body && body.message ? body.message : ("HTTP " + response.status);
          if (body && body.code) message = body.code + ": " + message;
          if (response.status === 401 && !opts.suppressAuthRedirect) expireSession();
          throw new Error(message);
        }
        return body;
      });
    });
  }

  function safeDecode(value) {
    try {
      return decodeURIComponent(value);
    } catch (error) {
      return value;
    }
  }

  function legacyHashTarget() {
    var hash = window.location.hash || "";
    var match = hash.match(/^#incident\/([^/?#]+)$/);
    if (match) return "/dashboard/incidents/" + encodeURIComponent(safeDecode(match[1]));
    match = hash.match(/^#machine\/([^/?#]+)$/);
    if (match) return "/dashboard/machines/" + encodeURIComponent(safeDecode(match[1]));
    if (hash === "#incidents") return "/dashboard/incidents/";
    if (hash === "#machines") return "/dashboard/machines/";
    if (hash === "#audit") return "/dashboard/audit/";
    if (hash === "#users") return "/dashboard/users/";
    return "";
  }

  function resolveLoginTarget() {
    var params = new URLSearchParams(window.location.search);
    var next = params.get("next") || "";
    if (next.indexOf("/dashboard/") === 0 && next.indexOf("//") !== 0 && next.indexOf("\\") < 0) {
      return next;
    }
    var legacy = legacyHashTarget();
    if (legacy) return legacy;
    return "/dashboard/incidents/";
  }

  function renderLoginView() {
    var view = byId("login-view");
    if (!view) return;
    clearChildren(view);
    var card = element("section", undefined, "login-card");
    card.setAttribute("aria-labelledby", "login-title");
    var header = element("div", undefined, "login-brand");
    var mark = element("div", undefined, "brand-mark");
    mark.appendChild(svgIcon(["M3.5 12h4l2.2-5.3 4.1 10.6L16 12h4.5"], "0 0 24 24"));
    header.appendChild(mark);
    var heading = element("div");
    heading.appendChild(element("p", "Unified AIOps", "login-product"));
    var title = element("h1", "管理员登录");
    title.id = "login-title";
    heading.appendChild(title);
    header.appendChild(heading);
    card.appendChild(header);
    card.appendChild(element("p", "使用部署时配置的管理员账号和密码登录控制台。", "login-caption"));

    var form = element("form", undefined, "login-form");
    form.id = "login-form";
    form.setAttribute("aria-label", "管理员登录");
    var usernameField = element("label", undefined, "field");
    usernameField.appendChild(document.createTextNode("管理员账号"));
    var username = document.createElement("input");
    username.id = "login-username";
    username.name = "username";
    username.type = "text";
    username.autocomplete = "username";
    username.required = true;
    usernameField.appendChild(username);
    form.appendChild(usernameField);
    var passwordField = element("label", undefined, "field");
    passwordField.appendChild(document.createTextNode("密码"));
    var password = document.createElement("input");
    password.id = "login-password";
    password.name = "password";
    password.type = "password";
    password.autocomplete = "current-password";
    password.required = true;
    passwordField.appendChild(password);
    form.appendChild(passwordField);
    var submit = element("button", "登录");
    submit.id = "login-submit";
    submit.type = "submit";
    form.appendChild(submit);
    card.appendChild(form);
    var message = element("p", undefined, "status-message");
    message.id = "login-message";
    message.setAttribute("role", "alert");
    card.appendChild(message);
    view.appendChild(card);
  }

  function navIcon(paths) {
    var span = element("span", undefined, "nav-icon");
    span.appendChild(svgIcon(paths));
    return span;
  }

  function renderShell() {
    var sidebar = byId("sidebar");
    var topbar = byId("topbar");
    if (!sidebar || !topbar) return;
    clearChildren(sidebar);
    clearChildren(topbar);

    var brand = element("div", undefined, "sidebar-brand");
    var brandMark = element("div", undefined, "brand-mark");
    brandMark.appendChild(svgIcon(["M3.5 12h4l2.2-5.3 4.1 10.6L16 12h4.5"], "0 0 24 24"));
    brand.appendChild(brandMark);
    var brandCopy = element("div", undefined, "brand-copy");
    brandCopy.appendChild(element("p", "Unified AIOps", "brand-title"));
    brandCopy.appendChild(element("p", "Incident 运维控制台"));
    brand.appendChild(brandCopy);
    sidebar.appendChild(brand);

    var nav = element("nav", undefined, "sidebar-nav");
    nav.setAttribute("aria-label", "工作区");
    nav.appendChild(element("p", "工作台", "nav-label"));
    var navItems = [
      {
        key: "incidents",
        href: "/dashboard/incidents/",
        text: "故障事件中心",
        icon: ["M10.3 4.2 2.8 17.5A1.8 1.8 0 0 0 4.3 20h15.4a1.8 1.8 0 0 0 1.5-2.5L13.7 4.2a1.9 1.9 0 0 0-3.4 0Z", "M12 9v4.5", "M12 16.8h.01"]
      },
      {
        key: "machines",
        href: "/dashboard/machines/",
        text: "机器中心",
        icon: ["M4 5h16v5H4z", "M4 14h16v5H4z", "M7 7.5h.01", "M7 16.5h.01"]
      },
      {
        key: "audit",
        href: "/dashboard/audit/",
        text: "审计查询",
        icon: ["M14 3v4a1 1 0 0 0 1 1h4", "M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2Z", "M9 17v-5", "M12 17v-2", "M15 17v-7"]
      }
    ];
    var activeKey = PAGE === "incident" ? "incidents" : (PAGE === "machine" ? "machines" : PAGE);
    navItems.forEach(function (item) {
      var link = element("a", undefined, "nav-row" + (item.key === activeKey ? " is-active" : ""));
      link.href = item.href;
      link.dataset.nav = item.key;
      if (item.key === activeKey) link.setAttribute("aria-current", "page");
      link.appendChild(navIcon(item.icon));
      link.appendChild(element("span", item.text, "nav-text"));
      nav.appendChild(link);
    });
    nav.appendChild(element("div", undefined, "nav-divider"));
    nav.appendChild(element("p", "管理", "nav-label"));
    var usersLink = element("a", undefined, "nav-row hidden");
    usersLink.id = "nav-user-admin";
    usersLink.href = "/dashboard/users/";
    usersLink.dataset.nav = "users";
    if (activeKey === "users") {
      usersLink.classList.add("is-active");
      usersLink.setAttribute("aria-current", "page");
    }
    usersLink.appendChild(navIcon(["M9 8a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z", "M3.5 19a5.5 5.5 0 0 1 11 0", "M16 8h4", "M18 6v4"]));
    usersLink.appendChild(element("span", "用户管理", "nav-text"));
    nav.appendChild(usersLink);
    sidebar.appendChild(nav);

    var foot = element("div", undefined, "sidebar-foot");
    var footCard = element("div", undefined, "sidebar-foot-card");
    footCard.appendChild(element("span", "数据源", "mini-label"));
    footCard.appendChild(element("span", "Incident API · /api/v1", "sidebar-foot-value"));
    footCard.appendChild(element("span", "管理员会话保存在 HttpOnly Cookie", "sidebar-foot-note"));
    foot.appendChild(footCard);
    sidebar.appendChild(foot);

    var left = element("div", undefined, "topbar-left");
    var menu = element("button", undefined, "menu-toggle");
    menu.id = "menu-toggle";
    menu.type = "button";
    menu.setAttribute("aria-controls", "sidebar");
    menu.setAttribute("aria-expanded", "false");
    menu.setAttribute("aria-label", "打开导航");
    menu.appendChild(svgIcon(["M4 7h16", "M4 12h16", "M4 17h16"]));
    left.appendChild(menu);
    var path = element("div", undefined, "topbar-path");
    path.appendChild(element("span", "工作区", "topbar-label"));
    var current = element("span", (PAGE_META[PAGE] || { label: "控制台" }).label, "topbar-current");
    current.id = "topbar-current";
    path.appendChild(current);
    left.appendChild(path);
    topbar.appendChild(left);

    var right = element("div", undefined, "topbar-right");
    var realtime = element("span", "实时：未连接", "realtime-status");
    realtime.id = "realtime-status";
    realtime.dataset.state = "idle";
    right.appendChild(realtime);
    var identity = element("span", "未登录", "identity");
    identity.id = "current-user";
    identity.setAttribute("aria-live", "polite");
    right.appendChild(identity);
    var actions = element("div", undefined, "topbar-actions");
    var refresh = element("button", "刷新", "secondary");
    refresh.id = "refresh-page";
    refresh.type = "button";
    actions.appendChild(refresh);
    var logout = element("button", "退出登录", "secondary");
    logout.id = "logout-button";
    logout.type = "button";
    actions.appendChild(logout);
    right.appendChild(actions);
    topbar.appendChild(right);
  }

  function setLoginMessage(message) {
    setNodeMessage(byId("login-message"), message);
  }

  function hideAuthLoading() {
    var loading = byId("auth-loading");
    if (loading) loading.classList.add("hidden");
  }

  function showLoginView(message) {
    hideAuthLoading();
    var app = byId("app-shell");
    if (app) app.classList.add("hidden");
    var view = byId("login-view");
    if (view) view.classList.remove("hidden");
    setLoginMessage(message || "");
    var username = byId("login-username");
    var password = byId("login-password");
    if (password) password.value = "";
    if (username && username.value.trim() && password) password.focus();
    else if (username) username.focus();
  }

  function showAppScreen() {
    hideAuthLoading();
    var view = byId("login-view");
    if (view) view.classList.add("hidden");
    var app = byId("app-shell");
    if (app) app.classList.remove("hidden");
    setLoginMessage("");
  }

  function expireSession() {
    state.principal = null;
    if (realtimeSource) {
      realtimeSource.close();
      realtimeSource = null;
    }
    setRealtimeState("实时：未连接", "idle");
    setIdentity("未登录", false);
    var adminLink = byId("nav-user-admin");
    if (adminLink) adminLink.classList.add("hidden");
    showLoginView("会话已过期，请重新登录。");
  }

  function loadWhoami() {
    return apiRequest("/api/v1/auth/whoami", { suppressAuthRedirect: true }).then(function (data) {
      state.principal = data;
      var scopeText = Array.isArray(data.machine_scope) && data.machine_scope.length
        ? " · 机器 " + data.machine_scope.join(", ")
        : "";
      setIdentity((data.display_name || data.username) + " · " + data.role + scopeText, true);
      var adminLink = byId("nav-user-admin");
      if (adminLink) adminLink.classList.toggle("hidden", data.role !== "admin");
      return data;
    });
  }

  function loginWithPassword(event) {
    event.preventDefault();
    var username = byId("login-username").value.trim();
    var password = byId("login-password").value;
    if (!username || !password) {
      setLoginMessage("请输入管理员账号和密码。");
      (username ? byId("login-password") : byId("login-username")).focus();
      return;
    }
    var submit = byId("login-submit");
    submit.disabled = true;
    submit.textContent = "登录中...";
    setLoginMessage("正在登录...");
    apiRequest("/api/v1/auth/login", {
      method: "POST",
      body: { username: username, password: password },
      suppressAuthRedirect: true
    }).then(function () {
      byId("login-password").value = "";
      if (PAGE === "login") {
        window.location.assign(resolveLoginTarget());
      } else {
        window.location.reload();
      }
    }).catch(function (error) {
      byId("login-password").value = "";
      setLoginMessage("登录失败: " + error.message);
      byId("login-password").focus();
      submit.disabled = false;
      submit.textContent = "登录";
    });
  }

  function logoutSession() {
    var button = byId("logout-button");
    if (button) button.disabled = true;
    apiRequest("/api/v1/auth/logout", {
      method: "POST",
      suppressAuthRedirect: true
    }).catch(function () {
      return null;
    }).then(function () {
      window.location.assign("/dashboard/");
    });
  }

  function setMobileNav(open) {
    var sidebar = byId("sidebar");
    var scrim = byId("sidebar-scrim");
    var toggle = byId("menu-toggle");
    if (!sidebar || !scrim || !toggle) return;
    sidebar.classList.toggle("is-open", open);
    document.body.classList.toggle("nav-open", open);
    toggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      scrim.hidden = false;
      window.requestAnimationFrame(function () {
        scrim.classList.add("is-visible");
      });
    } else {
      scrim.classList.remove("is-visible");
      scrim.hidden = true;
    }
  }

  function bindCommonEvents() {
    var loginForm = byId("login-form");
    if (loginForm) loginForm.addEventListener("submit", loginWithPassword);
    var logout = byId("logout-button");
    if (logout) logout.addEventListener("click", logoutSession);
    var refresh = byId("refresh-page");
    if (refresh) {
      refresh.addEventListener("click", function () {
        if (typeof window.AIOPS_PAGE_REFRESH === "function") window.AIOPS_PAGE_REFRESH();
        else window.location.reload();
      });
    }
    var menu = byId("menu-toggle");
    if (menu) {
      menu.addEventListener("click", function () {
        setMobileNav(!byId("sidebar").classList.contains("is-open"));
      });
    }
    var scrim = byId("sidebar-scrim");
    if (scrim) {
      scrim.addEventListener("click", function () {
        setMobileNav(false);
      });
    }
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && byId("sidebar") && byId("sidebar").classList.contains("is-open")) {
        setMobileNav(false);
        byId("menu-toggle").focus();
      }
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 1023) setMobileNav(false);
    });
  }

  function setRealtimeState(text, status) {
    var node = byId("realtime-status");
    if (!node) return;
    node.textContent = text;
    node.dataset.state = status;
  }

  function scheduleRealtimeRefresh() {
    if (realtimeRefreshTimer) window.clearTimeout(realtimeRefreshTimer);
    realtimeRefreshTimer = window.setTimeout(function () {
      realtimeRefreshTimer = null;
      if (typeof window.AIOPS_PAGE_REFRESH === "function") window.AIOPS_PAGE_REFRESH();
    }, 450);
  }

  function connectRealtime() {
    if (typeof window.EventSource !== "function" || realtimeSource) return;
    realtimeSource = new window.EventSource("/api/v1/events/stream?lookback_seconds=0");
    realtimeSource.onopen = function () {
      setRealtimeState("实时：已连接", "online");
    };
    realtimeSource.onerror = function () {
      setRealtimeState("实时：重连中", "offline");
    };
    ["incident_event", "job", "job_log"].forEach(function (eventType) {
      realtimeSource.addEventListener(eventType, function (event) {
        var payload = null;
        try {
          payload = JSON.parse(event.data);
        } catch (error) {
          payload = null;
        }
        if (payload && PAGE === "incident" && payload.incident_id && payload.incident_id !== state.incidentId) {
          return;
        }
        if (payload && PAGE === "machine" && payload.machine_id && payload.machine_id !== state.machineId) {
          return;
        }
        setRealtimeState("实时：已更新", "online");
        scheduleRealtimeRefresh();
      });
    });
  }

  function currentOperator() {
    return state.principal && state.principal.username ? state.principal.username : null;
  }

  function newRequestId(prefix) {
    return prefix + "-" + String(Date.now()) + "-" + Math.random().toString(16).slice(2, 10);
  }

  function approvalActionable(incident, approval) {
    if (approval.decision !== "pending") return false;
    if (incident.status !== "AWAITING_HUMAN") return false;
    if (!approval.approval_id || !approval.approved_action) return false;
    if (!approval.approved_params_hash || approval.approved_params_hash === "sha256:unbound") return false;
    var expiry = Date.parse(approval.expires_at);
    if (!Number.isFinite(expiry) || expiry <= Date.now()) return false;
    return true;
  }

  function incidentMutable(incident) {
    return Boolean(incident && incident.status !== "CLOSED" && incident.status !== "SUPPRESSED");
  }

  // ---------------------------------------------------------------- incidents list

  function buildIncidentQuery() {
    var params = new URLSearchParams();
    var fields = [
      ["service", "filter-service"],
      ["severity", "filter-severity"],
      ["status", "filter-status"],
      ["fingerprint", "filter-fingerprint"],
      ["machine_id", "filter-machine"]
    ];
    fields.forEach(function (pair) {
      var node = byId(pair[1]);
      if (!node) return;
      var value = node.value.trim();
      if (value) params.set(pair[0], value);
    });
    var fromValue = byId("filter-from") ? byId("filter-from").value : "";
    var toValue = byId("filter-to") ? byId("filter-to").value : "";
    if (fromValue) params.set("from", new Date(fromValue).toISOString());
    if (toValue) params.set("to", new Date(toValue).toISOString());
    params.set("limit", String(state.limit));
    params.set("offset", String(state.offset));
    return params.toString();
  }

  function populateMachineFilter() {
    var select = byId("filter-machine");
    if (!select) return;
    var current = select.value;
    clearChildren(select);
    var all = element("option", "全部");
    all.value = "";
    select.appendChild(all);
    state.machines.forEach(function (machine) {
      var option = element("option", machine.machine_id);
      option.value = machine.machine_id;
      select.appendChild(option);
    });
    if (current && state.machines.some(function (item) { return item.machine_id === current; })) {
      select.value = current;
    }
  }

  function loadMachineFilterOptions() {
    return apiRequest("/api/v1/machines", { suppressAuthRedirect: true }).then(function (data) {
      state.machines = Array.isArray(data.items) ? data.items : [];
      populateMachineFilter();
    }).catch(function () {
      return null;
    });
  }

  function loadIncidents() {
    setMessage("加载中...");
    return apiRequest("/api/v1/incidents?" + buildIncidentQuery()).then(function (data) {
      state.incidents = Array.isArray(data.items) ? data.items : [];
      state.total = Number(data.total || 0);
      renderIncidents();
      renderPagination();
      setMessage("共 " + state.total + " 条 Incident");
    }).catch(function (error) {
      setMessage("加载失败: " + error.message);
    });
  }

  function renderIncidents() {
    var tbody = byId("incident-rows");
    clearChildren(tbody);
    if (state.incidents.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "没有匹配的 Incident", "empty-cell");
      emptyCell.colSpan = 8;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.incidents.forEach(function (incident) {
      var row = element("tr");
      row.className = "clickable incident-row";
      row.dataset.incidentId = incident.incident_id;
      var href = "/dashboard/incidents/" + encodeURIComponent(incident.incident_id);
      var idCell = element("td", undefined, "cell-id");
      idCell.appendChild(rowLink(incident.incident_id, href));
      row.appendChild(idCell);
      var statusCell = element("td", undefined, "cell-status");
      statusCell.appendChild(badge(incident.status, normalizeClass(incident.status)));
      row.appendChild(statusCell);
      var severityCell = element("td", undefined, "cell-severity");
      severityCell.appendChild(badge(incident.severity, normalizeClass(incident.severity)));
      row.appendChild(severityCell);
      row.appendChild(element("td", incident.service, "cell-service"));
      row.appendChild(element("td", incident.target || "-", "cell-target"));
      row.appendChild(element("td", incident.machine_id || "-", "cell-code"));
      row.appendChild(element("td", String(incident.duplicate_count || 0), "cell-num"));
      row.appendChild(element("td", formatTime(incident.created_at), "cell-time cell-nowrap"));
      row.addEventListener("click", function (event) {
        if (event.target.closest("a,button")) return;
        window.location.assign(href);
      });
      tbody.appendChild(row);
    });
  }

  function renderPagination() {
    var container = byId("pagination");
    clearChildren(container);
    if (state.total <= state.limit) return;
    var previous = element("button", "上一页", "secondary");
    previous.type = "button";
    previous.disabled = state.offset <= 0;
    previous.addEventListener("click", function () {
      state.offset = Math.max(0, state.offset - state.limit);
      loadIncidents();
    });
    var next = element("button", "下一页", "secondary");
    next.type = "button";
    next.disabled = state.offset + state.limit >= state.total;
    next.addEventListener("click", function () {
      state.offset += state.limit;
      loadIncidents();
    });
    container.appendChild(previous);
    container.appendChild(element(
      "span",
      "第 " + (state.offset + 1) + " - " + Math.min(state.offset + state.limit, state.total) +
        " 条，共 " + state.total + " 条",
      "pagination-summary"
    ));
    container.appendChild(next);
  }

  function initIncidentsPage() {
    byId("filters").addEventListener("submit", function (event) {
      event.preventDefault();
      state.offset = 0;
      loadIncidents();
    });
    window.AIOPS_PAGE_REFRESH = function () {
      loadMachineFilterOptions();
      loadIncidents();
    };
    return Promise.all([loadMachineFilterOptions(), loadIncidents()]);
  }

  // ---------------------------------------------------------------- incident detail

  function incidentIdFromLocation() {
    var match = window.location.pathname.match(/\/dashboard\/incidents\/([^/]+)\/?$/);
    return match ? safeDecode(match[1]) : "";
  }

  function renderIncidentActions(incident) {
    var container = byId("incident-actions");
    clearChildren(container);
    if (incident.machine_id) {
      var machineLink = element("a", "查看机器详情", "button-link");
      machineLink.href = "/dashboard/machines/" + encodeURIComponent(incident.machine_id);
      container.appendChild(machineLink);
    }
    if (!incidentMutable(incident)) {
      container.appendChild(element("span", "Incident 已终态，无可用处置操作", "meta"));
    }
  }

  function renderHandlingForms(incident) {
    var mutable = incidentMutable(incident);
    var forms = byId("action-forms");
    var hint = byId("handling-hint");
    var guidanceBox = byId("current-guidance");
    var latestGuidance = incident.triage_guidance;
    if (guidanceBox) {
      if (latestGuidance && latestGuidance.guidance) {
        guidanceBox.textContent = "当前给 dsh-pi 的方向：" + latestGuidance.guidance +
          "（" + (latestGuidance.operator || "system") + " · " +
          formatTime(latestGuidance.requested_at) + "）";
        guidanceBox.classList.remove("hidden");
      } else {
        guidanceBox.textContent = "";
        guidanceBox.classList.add("hidden");
      }
    }
    if (forms) forms.classList.toggle("hidden", !mutable);
    if (hint) {
      hint.textContent = mutable
        ? "可将处理方向交给 dsh-pi 重新分析；确认告警会记录说明并写入时间线；人工关闭必须填写关闭说明并记录到 resolution。"
        : "Incident 已处于终态，不能再次确认、关闭或交给 dsh-pi。";
    }
  }

  function renderApprovalCard(incident, approval) {
    var card = element("div", undefined, "approval-card " + approval.decision);
    card.appendChild(element("div", "Action: " + approval.approved_action));
    card.appendChild(element("div", "Approval ID: " + approval.approval_id));
    card.appendChild(element("div", "Params hash: " + approval.approved_params_hash));
    card.appendChild(element("div", "Decision: " + approval.decision + (approval.approved_by ? (" · " + approval.approved_by) : "")));
    card.appendChild(element("div", "Expires: " + formatTime(approval.expires_at)));
    if (!approvalActionable(incident, approval)) {
      var locked = "不可执行：" + (approval.decision !== "pending" ? ("决定已为 " + approval.decision) : "等待条件不满足");
      card.appendChild(element("div", locked, "meta"));
      return card;
    }
    var actions = element("div", undefined, "actions");
    var approveButton = element("button", "批准");
    approveButton.type = "button";
    approveButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "approve");
    });
    var rejectButton = element("button", "拒绝", "danger");
    rejectButton.type = "button";
    rejectButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "reject");
    });
    actions.appendChild(approveButton);
    actions.appendChild(rejectButton);
    card.appendChild(actions);
    return card;
  }

  function renderIncidentDetail(incident, events, approvals, jobLogs) {
    byId("detail-title").textContent = "Incident " + incident.incident_id;
    var statusBadge = byId("detail-status-badge");
    clearChildren(statusBadge);
    statusBadge.appendChild(badge(incident.status, normalizeClass(incident.status)));
    document.title = "Incident " + incident.incident_id + " · Unified AIOps";

    var summary = byId("detail-summary");
    clearChildren(summary);
    var fields = [
      ["来源", incident.source],
      ["Service", incident.service],
      ["Target", incident.target],
      ["Machine", incident.machine_id || "-"],
      ["等级", incident.severity],
      ["Fingerprint", incident.fingerprint],
      ["重复次数", incident.duplicate_count],
      ["Occurred", formatTime(incident.occurred_at)],
      ["Created", formatTime(incident.created_at)],
      ["Updated", formatTime(incident.updated_at)],
      ["Closed", formatTime(incident.closed_at)]
    ];
    fields.forEach(function (pair) {
      var box = element("div", undefined, "detail-field");
      box.appendChild(element("strong", pair[0]));
      box.appendChild(element("span", pair[1] === null || pair[1] === undefined ? "-" : String(pair[1])));
      summary.appendChild(box);
    });
    byId("alert-payload").textContent = incident.alert
      ? JSON.stringify(incident.alert, null, 2)
      : "无告警载荷";
    renderIncidentActions(incident);
    renderHandlingForms(incident);

    var timeline = byId("timeline");
    clearChildren(timeline);
    events.forEach(function (event) {
      var item = element("li", undefined, "timeline-event");
      item.appendChild(element("div", event.event_type + " · " + event.stage, "timeline-title"));
      item.appendChild(element("div", formatTime(event.created_at) + " · " + event.operator, "meta"));
      if (event.request_id) item.appendChild(element("div", "request: " + event.request_id, "meta"));
      timeline.appendChild(item);
    });

    var approvalsContainer = byId("approvals");
    clearChildren(approvalsContainer);
    if (approvals.length === 0) {
      approvalsContainer.appendChild(element("p", "暂无审批记录。", "empty-state"));
    }
    approvals.forEach(function (approval) {
      approvalsContainer.appendChild(renderApprovalCard(incident, approval));
    });

    byId("ai-diagnosis").textContent = incident.ai_diagnosis
      ? JSON.stringify(incident.ai_diagnosis, null, 2)
      : "暂无 AI 诊断";
    byId("resolution").textContent = incident.resolution
      ? JSON.stringify(incident.resolution, null, 2)
      : "暂无执行/恢复记录";
    var logBox = byId("job-logs");
    if (logBox) {
      var logs = Array.isArray(jobLogs) ? jobLogs : [];
      logBox.textContent = logs.length
        ? logs.map(function (item) {
            return formatTime(item.created_at) + " [" + (item.level || "info") + "] " + (item.job_id || "-") + " · " + (item.message || "");
          }).join("\n")
        : "暂无任务执行日志";
    }
    var linkBox = byId("stackstorm-link");
    clearChildren(linkBox);
    if (STACKSTORM_UI_URL) {
      var anchor = element("a", "在 StackStorm 管理界面查看工作流");
      anchor.href = STACKSTORM_UI_URL;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      linkBox.appendChild(anchor);
    }
  }

  function loadIncidentPage() {
    var incidentId = state.incidentId;
    if (!incidentId) {
      setMessage("缺少 Incident ID。", "detail-message");
      return Promise.resolve();
    }
    setMessage("加载中...", "detail-message");
    return Promise.all([
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId)),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/timeline"),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/approvals"),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/job-logs")
    ]).then(function (results) {
      renderIncidentDetail(results[0], results[1].events || [], results[2].approvals || [], results[3].items || []);
      setNodeMessage(byId("detail-message"), "");
    }).catch(function (error) {
      setMessage("读取 Incident 详情失败: " + error.message, "detail-message");
    });
  }

  function submitAckForm(event) {
    event.preventDefault();
    var operator = currentOperator();
    if (!operator) return;
    var note = byId("ack-note").value.trim();
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) + "/ack",
      {
        method: "POST",
        body: {
          request_id: newRequestId("dash-ack"),
          operator: operator,
          note: note || null
        }
      }
    ).then(function () {
      byId("ack-note").value = "";
      setMessage("告警已确认，正在刷新...", "detail-message");
      return loadIncidentPage();
    }).catch(function (error) {
      setMessage("确认失败: " + error.message, "detail-message");
    });
  }

  function submitGuidanceForm(event) {
    event.preventDefault();
    var operator = currentOperator();
    if (!operator) return;
    var guidance = byId("guidance-note").value.trim();
    if (!guidance) {
      setMessage("请填写交给 dsh-pi 的处理方向。", "detail-message");
      byId("guidance-note").focus();
      return;
    }
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) + "/guidance",
      {
        method: "POST",
        body: {
          request_id: newRequestId("dash-guidance"),
          operator: operator,
          guidance: guidance
        }
      }
    ).then(function () {
      byId("guidance-note").value = "";
      return loadIncidentPage().then(function () {
        setMessage("处理方向已交给 dsh-pi，等待重新分析结果；可点击刷新查看最新诊断。", "detail-message");
      });
    }).catch(function (error) {
      setMessage("提交处理方向失败: " + error.message, "detail-message");
    });
  }

  function submitManualCloseForm(event) {
    event.preventDefault();
    var operator = currentOperator();
    if (!operator) return;
    var note = byId("close-note").value.trim();
    if (!note) {
      setMessage("人工关闭需要填写关闭说明。", "detail-message");
      byId("close-note").focus();
      return;
    }
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) + "/resolve",
      {
        method: "POST",
        body: {
          request_id: newRequestId("dash-close"),
          operator: operator,
          manual_close: true,
          resolution: "manual disposition from Incident Dashboard: " + note,
          note: note
        }
      }
    ).then(function () {
      byId("close-note").value = "";
      setMessage("Incident 已人工关闭，正在刷新...", "detail-message");
      return loadIncidentPage();
    }).catch(function (error) {
      setMessage("人工关闭失败: " + error.message, "detail-message");
    });
  }

  function submitDecision(incidentId, approval, decision) {
    var operator = currentOperator();
    if (!operator) return;
    var payload = {
      approval_id: approval.approval_id,
      approved_action: approval.approved_action,
      approved_params_hash: approval.approved_params_hash,
      operator: operator
    };
    if (decision === "reject") payload.reason = "rejected from Incident Dashboard";
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(incidentId) + "/" + decision,
      { method: "POST", body: payload }
    ).then(function () {
      setMessage("审批已提交，正在刷新...", "detail-message");
      return loadIncidentPage();
    }).catch(function (error) {
      setMessage("审批提交失败: " + error.message, "detail-message");
    });
  }

  function initIncidentPage() {
    state.incidentId = incidentIdFromLocation();
    byId("guidance-form").addEventListener("submit", submitGuidanceForm);
    byId("ack-form").addEventListener("submit", submitAckForm);
    byId("close-form").addEventListener("submit", submitManualCloseForm);
    window.AIOPS_PAGE_REFRESH = loadIncidentPage;
    return loadIncidentPage();
  }

  // ---------------------------------------------------------------- machines list

  function renderMachines() {
    var tbody = byId("machine-rows");
    clearChildren(tbody);
    if (state.machines.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无机器", "empty-cell");
      emptyCell.colSpan = 7;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.machines.forEach(function (machine) {
      var row = element("tr");
      row.className = "clickable";
      row.dataset.machineId = machine.machine_id;
      var href = "/dashboard/machines/" + encodeURIComponent(machine.machine_id);
      var machineIdCell = element("td", undefined, "cell-id");
      machineIdCell.appendChild(rowLink(machine.machine_id, href));
      row.appendChild(machineIdCell);
      row.appendChild(element("td", machine.name, "cell-name"));
      row.appendChild(element("td", machine.transport, "cell-muted"));
      row.appendChild(element("td", machine.environment, "cell-muted"));
      var statusCell = element("td");
      statusCell.appendChild(badge(machine.status, normalizeClass(machine.status)));
      row.appendChild(statusCell);
      row.appendChild(element("td", formatTime(machine.last_seen_at), "cell-nowrap"));
      var inventory = machine.latest_inventory;
      var runtimeSuffix = "";
      if (inventory && inventory.runtime_ok === true) runtimeSuffix = " · runtime 一致";
      if (inventory && inventory.runtime_ok === false) {
        runtimeSuffix = " · runtime 异常(" + String(inventory.runtime_uncovered_count || 0) + ")";
      }
      if (inventory && inventory.secret_ok === false) {
        runtimeSuffix += " · secret 发现(" + String(inventory.secret_findings_count || 0) + ")";
      }
      if (inventory && Number(inventory.unreadable_count || 0) > 0) {
        runtimeSuffix += " · unreadable " + String(inventory.unreadable_count);
      }
      var inventoryText = inventory
        ? ((inventory.ok ? "一致" : "异常") + " · managed " + ((inventory.counts || {}).managed || 0) + runtimeSuffix)
        : "-";
      row.appendChild(element("td", inventoryText, "cell-inventory"));
      row.addEventListener("click", function (event) {
        if (event.target.closest("a,button")) return;
        window.location.assign(href);
      });
      tbody.appendChild(row);
    });
  }

  function loadMachines() {
    setMessage("加载中...", "machine-message");
    return apiRequest("/api/v1/machines").then(function (data) {
      state.machines = Array.isArray(data.items) ? data.items : [];
      renderMachines();
      setMessage("共 " + state.machines.length + " 台机器", "machine-message");
    }).catch(function (error) {
      setMessage("机器加载失败: " + error.message, "machine-message");
    });
  }

  function registerMachine(event) {
    event.preventDefault();
    var tags = byId("machine-tags").value.split(",")
      .map(function (item) { return item.trim(); })
      .filter(function (item) { return item; });
    var payload = {
      machine_id: byId("machine-id").value.trim(),
      name: byId("machine-name").value.trim() || null,
      address: byId("machine-address").value.trim() || null,
      transport: byId("machine-transport").value,
      environment: byId("machine-environment").value.trim() || "production",
      tags: tags,
      ssh_user: byId("machine-ssh-user").value.trim() || null,
      ssh_key_env: byId("machine-ssh-key-env").value.trim() || null,
      manifest_path: byId("machine-manifest").value.trim() || null
    };
    apiRequest("/api/v1/machines", { method: "POST", body: payload }).then(function () {
      setMessage("机器已注册: " + payload.machine_id, "machine-message");
      byId("machine-form").reset();
      return loadMachines();
    }).catch(function (error) {
      setMessage("机器注册失败: " + error.message, "machine-message");
    });
  }

  function initMachinesPage() {
    byId("machine-form").addEventListener("submit", registerMachine);
    byId("refresh-machines").addEventListener("click", loadMachines);
    window.AIOPS_PAGE_REFRESH = loadMachines;
    return loadMachines();
  }

  // ---------------------------------------------------------------- machine detail

  function machineIdFromLocation() {
    var match = window.location.pathname.match(/\/dashboard\/machines\/([^/]+)\/?$/);
    return match ? safeDecode(match[1]) : "";
  }

  function buildMachineScriptQuery() {
    var params = new URLSearchParams();
    var fields = [
      ["status", "machine-filter-status"],
      ["policy_category", "machine-filter-category"],
      ["q", "machine-filter-q"]
    ];
    fields.forEach(function (pair) {
      var node = byId(pair[1]);
      if (!node) return;
      var value = node.value.trim();
      if (value) params.set(pair[0], value);
    });
    params.set("limit", "200");
    return params.toString();
  }

  function renderMachineRuntime(scriptData) {
    var runtime = (scriptData && scriptData.runtime_bindings) || null;
    var uncovered = runtime && Array.isArray(runtime.uncovered_references)
      ? runtime.uncovered_references
      : [];
    byId("machine-runtime-findings").textContent = uncovered.length
      ? JSON.stringify(uncovered, null, 2)
      : (runtime ? "无未覆盖引用" : "暂无 runtime 审计数据");
  }

  function renderMachineSecrets(scriptData) {
    var scan = (scriptData && scriptData.secret_scan) || null;
    var findings = scan && Array.isArray(scan.findings) ? scan.findings : [];
    byId("machine-secret-findings").textContent = scan
      ? (findings.length ? JSON.stringify(findings, null, 2) : "未发现内联凭据")
      : "未执行凭据扫描";
  }

  function renderMachineInventoryNotes(scriptData) {
    var notes = {
      unreadable: scriptData && Array.isArray(scriptData.unreadable) ? scriptData.unreadable : [],
      unreadable_policy_categories: scriptData && scriptData.unreadable_policy_categories
        ? scriptData.unreadable_policy_categories
        : {},
      duplicate_groups: scriptData && Array.isArray(scriptData.duplicate_groups)
        ? scriptData.duplicate_groups
        : []
    };
    var hasNotes = notes.unreadable.length > 0 || notes.duplicate_groups.length > 0;
    byId("machine-inventory-notes").textContent = hasNotes
      ? JSON.stringify(notes, null, 2)
      : "无不可读文件或重复组";
  }

  function renderMachineScripts(data) {
    var tbody = byId("machine-script-rows");
    clearChildren(tbody);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = Number(data.total || 0);
    var offset = Number(data.offset || 0);
    var shownEnd = offset + items.length;
    byId("machine-script-total").textContent =
      "共 " + total + " 条脚本，显示第 " + (items.length ? (offset + 1) : 0) + " - " + shownEnd + " 条";
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "没有匹配的脚本", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", item.path || "-", "cell-path"));
      var statusCell = element("td");
      statusCell.appendChild(badge(item.status || "-", normalizeClass(item.status)));
      row.appendChild(statusCell);
      row.appendChild(element("td", item.policy_category || "-", "cell-muted"));
      row.appendChild(element("td", item.policy_reason || "-"));
      var digest = item.sha256 ? String(item.sha256).slice(0, 16) : "-";
      row.appendChild(element("td", digest, "cell-code"));
      row.appendChild(element("td", String(item.duplicate_count || 0), "cell-num"));
      tbody.appendChild(row);
    });
  }

  function renderMachineDetail(machine, scriptData) {
    byId("machine-detail-title").textContent = "机器 " + machine.machine_id + " · " + machine.status;
    var summary = byId("machine-detail-summary");
    clearChildren(summary);
    var inventory = machine.latest_inventory || {};
    var fields = [
      ["Machine ID", machine.machine_id],
      ["名称", machine.name],
      ["传输", machine.transport],
      ["地址", machine.address],
      ["环境", machine.environment],
      ["状态", machine.status],
      ["Registered via", machine.registered_via],
      ["Tags", (machine.tags || []).join(", ") || "-"],
      ["最近心跳", formatTime(machine.last_seen_at)],
      ["盘点一致", inventory.ok === undefined ? "-" : (inventory.ok ? "是" : "否")],
      ["Runtime", inventory.runtime_ok === undefined || inventory.runtime_ok === null
        ? "-"
        : (inventory.runtime_ok ? "一致" : "异常(" + String(inventory.runtime_uncovered_count || 0) + ")")],
      ["凭据扫描", inventory.secret_ok === undefined || inventory.secret_ok === null
        ? "-"
        : (inventory.secret_ok ? "无发现" : "发现 " + String(inventory.secret_findings_count || 0) + " 条")]
    ];
    fields.forEach(function (pair) {
      var box = element("div", undefined, "detail-field");
      box.appendChild(element("strong", pair[0]));
      box.appendChild(element("span", pair[1] === null || pair[1] === undefined ? "-" : String(pair[1])));
      summary.appendChild(box);
    });
    renderMachineRuntime(scriptData);
    renderMachineSecrets(scriptData);
    renderMachineInventoryNotes(scriptData);
    renderMachineScripts(scriptData);
  }

  function renderMachineHistory(data) {
    var tbody = byId("machine-history-rows");
    clearChildren(tbody);
    var items = Array.isArray(data.items)
      ? data.items
      : (Array.isArray(data.events) ? data.events : []);
    var total = Number(data.total || 0);
    byId("machine-history-total").textContent = "共 " + total + " 条盘点上报历史";
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无盘点上报历史", "empty-cell");
      emptyCell.colSpan = 9;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (event) {
      var details = event.details || {};
      var counts = details.counts || {};
      var row = element("tr");
      row.appendChild(element("td", formatTime(event.created_at), "cell-nowrap"));
      row.appendChild(element("td", event.actor || "-", "cell-operator"));
      row.appendChild(element("td", formatTime(details.generated_at), "cell-nowrap"));
      row.appendChild(element("td",
        details.ok === true ? "一致" : (details.ok === false ? "异常" : "-"), "cell-muted"));
      row.appendChild(element("td",
        details.runtime_ok === true
          ? "一致"
          : (details.runtime_ok === false
            ? "异常(" + String(details.runtime_uncovered_count || 0) + ")"
            : "-"), "cell-muted"));
      row.appendChild(element("td",
        details.masked_scan_ok === true
          ? "无发现"
          : (details.masked_scan_ok === false
            ? "发现(" + String(details.masked_findings_count || 0) + ")"
            : "-"), "cell-muted"));
      row.appendChild(element("td",
        details.action_catalog_count === undefined || details.action_catalog_count === null
          ? "-"
          : String(details.action_catalog_count), "cell-num"));
      var snapshotCell = element("td");
      var snapshotId = details.snapshot_id;
      if (Number.isInteger(snapshotId) && snapshotId > 0) {
        snapshotCell.appendChild(element("span", String(snapshotId)));
        var diffButton = element("button", "查看差异", "secondary machine-diff-button");
        diffButton.type = "button";
        diffButton.addEventListener("click", function () {
          loadMachineDiff(state.machineId, snapshotId);
        });
        snapshotCell.appendChild(diffButton);
      } else {
        snapshotCell.textContent = "-";
      }
      row.appendChild(snapshotCell);
      var change = details.inventory_changes || null;
      var changeSuffix = "";
      if (change) {
        if (change.available === false) {
          changeSuffix = " · 首次上报";
        } else if (change.changed === true) {
          changeSuffix = " · 变更 +" + String(change.scripts_added || 0) +
            "/-" + String(change.scripts_removed || 0) +
            " status " + String(change.scripts_status_changed || 0) +
            " meta " + String(change.scripts_metadata_changed || 0) +
            " manifest " + String(
              (change.manifest_added || 0) +
              (change.manifest_removed || 0) +
              (change.manifest_changed || 0)
            ) +
            " catalog " + String(
              (change.action_catalog_added || 0) +
              (change.action_catalog_removed || 0) +
              (change.action_catalog_changed || 0)
            ) +
            " counts " + String(change.counts_changes || 0);
        } else {
          changeSuffix = " · 无变更";
        }
      }
      row.appendChild(element("td",
        "scanned " + String(counts.scanned || 0) +
        " / managed " + String(counts.managed || 0) +
        " / unmanaged " + String(counts.unmanaged || 0) + changeSuffix, "cell-summary"));
      tbody.appendChild(row);
    });
  }

  function loadMachineHistory(machineId) {
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) + "/inventory/history?limit=20"
    ).then(function (data) {
      renderMachineHistory(data);
    }).catch(function (error) {
      clearChildren(byId("machine-history-rows"));
      byId("machine-history-total").textContent = "盘点历史加载失败: " + error.message;
    });
  }

  function loadMachineDiff(machineId, toSnapshotId) {
    if (!machineId || !Number.isInteger(toSnapshotId) || toSnapshotId <= 0) {
      byId("machine-diff").textContent = "差异加载失败: invalid snapshot id";
      return Promise.resolve();
    }
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) +
      "/inventory/diff?to_snapshot_id=" + encodeURIComponent(String(toSnapshotId))
    ).then(function (data) {
      renderMachineDiff(data);
    }).catch(function (error) {
      byId("machine-diff").textContent = "差异加载失败: " + error.message;
    });
  }

  function renderMachineDiff(data) {
    byId("machine-diff").textContent = JSON.stringify(data, null, 2);
  }

  function renderMachineActions(data) {
    var tbody = byId("machine-action-rows");
    clearChildren(tbody);
    var rawActions = data.items || data.actions || [];
    var actions = Array.isArray(rawActions) ? rawActions : [];
    byId("machine-actions-total").textContent = "共 " + actions.length + " 个已登记 Actions";
    if (actions.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", data.error || "暂无已登记 Actions", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    actions.forEach(function (action) {
      var row = element("tr");
      row.appendChild(element("td", action.name || "-", "cell-code"));
      var riskCell = element("td");
      riskCell.appendChild(badge(action.risk_level || "unknown", normalizeClass(action.risk_level)));
      row.appendChild(riskCell);
      row.appendChild(element("td", action.requires_human ? "是" : "否", "cell-muted"));
      row.appendChild(element("td", action.read_only ? "是" : "否", "cell-muted"));
      row.appendChild(element("td", action.timeout_seconds, "cell-num"));
      row.appendChild(element("td", action.source_script || "-", "cell-path"));
      tbody.appendChild(row);
    });
  }

  function loadMachineActions(machineId) {
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) + "/actions"
    ).then(function (data) {
      renderMachineActions(data);
    }).catch(function (error) {
      renderMachineActions({ items: [], error: "Actions 加载失败: " + error.message });
    });
  }

  function loadMachineScripts() {
    if (!state.machineId) return Promise.resolve();
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/scripts?" + buildMachineScriptQuery()
    ).then(function (data) {
      renderMachineRuntime(data);
      renderMachineSecrets(data);
      renderMachineInventoryNotes(data);
      renderMachineScripts(data);
    }).catch(function (error) {
      byId("machine-script-total").textContent = "脚本加载失败: " + error.message;
    });
  }

  function loadMachinePage() {
    var machineId = state.machineId;
    if (!machineId) {
      setMessage("缺少 Machine ID。", "machine-message");
      return Promise.resolve();
    }
    setMessage("加载中...", "machine-message");
    return Promise.all([
      apiRequest("/api/v1/machines/" + encodeURIComponent(machineId)),
      apiRequest(
        "/api/v1/machines/" + encodeURIComponent(machineId) +
        "/scripts?" + buildMachineScriptQuery()
      )
    ]).then(function (results) {
      renderMachineDetail(results[0], results[1]);
      setNodeMessage(byId("machine-message"), "");
      return Promise.all([
        loadMachineHistory(machineId),
        loadMachineActions(machineId)
      ]);
    }).catch(function (error) {
      setMessage("读取机器详情失败: " + error.message, "machine-message");
    });
  }

  function initMachinePage() {
    state.machineId = machineIdFromLocation();
    byId("machine-script-filters").addEventListener("submit", function (event) {
      event.preventDefault();
      loadMachineScripts();
    });
    window.AIOPS_PAGE_REFRESH = loadMachinePage;
    return loadMachinePage();
  }

  // ---------------------------------------------------------------- users

  function setUserMessage(message) {
    setNodeMessage(byId("user-admin-message"), message);
  }

  function splitCommaList(value) {
    return String(value || "").split(",")
      .map(function (item) { return item.trim(); })
      .filter(function (item) { return item; });
  }

  function renderUsers() {
    var tbody = byId("user-rows");
    clearChildren(tbody);
    var activeCount = state.users.filter(function (user) { return user.active; }).length;
    var adminCount = state.users.filter(function (user) { return user.role === "admin"; }).length;
    byId("user-admin-summary").textContent =
      "共 " + state.users.length + " 个用户 · 启用 " + activeCount + " · admin " + adminCount;
    if (state.users.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无用户", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
    }
    state.users.forEach(function (user) {
      var row = element("tr");
      row.dataset.username = user.username;
      row.dataset.userId = user.user_id;
      var userCell = element("td", undefined, "cell-user");
      userCell.appendChild(element("div", user.username));
      userCell.appendChild(element("div", user.user_id, "subtitle"));
      row.appendChild(userCell);
      var displayCell = element("td", undefined, "cell-display");
      var displayInput = document.createElement("input");
      displayInput.type = "text";
      displayInput.className = "user-display-name";
      displayInput.value = user.display_name || "";
      displayInput.maxLength = 256;
      displayCell.appendChild(displayInput);
      row.appendChild(displayCell);
      var roleCell = element("td", undefined, "cell-role");
      var roleSelect = document.createElement("select");
      roleSelect.className = "user-role";
      ["viewer", "operator", "admin"].forEach(function (role) {
        var option = element("option", role);
        option.value = role;
        roleSelect.appendChild(option);
      });
      roleSelect.value = user.role;
      roleCell.appendChild(roleSelect);
      row.appendChild(roleCell);
      var scopeCell = element("td", undefined, "cell-scope");
      var scopeInput = document.createElement("input");
      scopeInput.type = "text";
      scopeInput.className = "user-scope";
      scopeInput.value = (user.machine_scope || []).join(", ");
      scopeCell.appendChild(scopeInput);
      row.appendChild(scopeCell);
      var activeCell = element("td", undefined, "cell-active");
      var activeInput = document.createElement("input");
      activeInput.type = "checkbox";
      activeInput.className = "user-active";
      activeInput.checked = Boolean(user.active);
      activeCell.appendChild(activeInput);
      row.appendChild(activeCell);
      var actionCell = element("td", undefined, "cell-actions");
      var saveButton = element("button", "保存", "secondary user-save");
      saveButton.type = "button";
      saveButton.addEventListener("click", function () {
        saveUser(user, displayInput, roleSelect, activeInput, scopeInput);
      });
      actionCell.appendChild(saveButton);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  function loadUsers() {
    return apiRequest("/api/v1/users").then(function (data) {
      state.users = Array.isArray(data.items) ? data.items : [];
      renderUsers();
      return loadPlatformAudit();
    }).catch(function (error) {
      setUserMessage("用户加载失败: " + error.message);
    });
  }

  function createUser(event) {
    event.preventDefault();
    var payload = {
      username: byId("user-username").value.trim(),
      display_name: byId("user-display-name").value.trim() || null,
      role: byId("user-role").value,
      active: byId("user-active").checked,
      machine_scope: splitCommaList(byId("user-machine-scope").value)
    };
    apiRequest("/api/v1/users", { method: "POST", body: payload }).then(function (data) {
      setUserMessage("用户已创建: " + data.username);
      byId("user-create-form").reset();
      byId("user-active").checked = true;
      return loadUsers();
    }).catch(function (error) {
      setUserMessage("创建用户失败: " + error.message);
    });
  }

  function saveUser(user, displayInput, roleSelect, activeInput, scopeInput) {
    apiRequest("/api/v1/users/" + encodeURIComponent(user.user_id), {
      method: "PATCH",
      body: {
        display_name: displayInput.value.trim() || null,
        role: roleSelect.value,
        active: activeInput.checked,
        machine_scope: splitCommaList(scopeInput.value)
      }
    }).then(function () {
      setUserMessage("用户已更新: " + user.username);
      return loadUsers();
    }).catch(function (error) {
      setUserMessage("更新用户失败: " + error.message);
    });
  }

  function renderPlatformAudit() {
    var tbody = byId("platform-audit-rows");
    clearChildren(tbody);
    byId("platform-audit-total").textContent = "显示最近 " + state.platformAudit.length + " 条";
    if (state.platformAudit.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无平台管理审计", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.platformAudit.forEach(function (event) {
      var row = element("tr");
      row.appendChild(element("td", formatTime(event.created_at), "cell-nowrap"));
      row.appendChild(element("td", event.actor || "-", "cell-operator"));
      row.appendChild(element("td", event.actor_role || "-", "cell-muted"));
      row.appendChild(element("td", event.action || "-", "cell-code"));
      row.appendChild(element("td", (event.resource_type || "-") + " " + (event.resource_id || ""), "cell-resource"));
      row.appendChild(element("td", event.request_id || "-", "cell-code"));
      tbody.appendChild(row);
    });
  }

  function loadPlatformAudit() {
    if (!state.principal || state.principal.role !== "admin") return Promise.resolve();
    return apiRequest("/api/v1/audit/platform?limit=50").then(function (data) {
      state.platformAudit = Array.isArray(data.items) ? data.items : [];
      renderPlatformAudit();
    }).catch(function (error) {
      setUserMessage("平台审计加载失败: " + error.message);
    });
  }

  function initUsersPage() {
    if (state.principal.role !== "admin") {
      byId("user-admin-panel").classList.add("hidden");
      byId("forbidden-panel").classList.remove("hidden");
      return Promise.resolve();
    }
    byId("user-create-form").addEventListener("submit", createUser);
    byId("platform-audit-refresh").addEventListener("click", loadPlatformAudit);
    window.AIOPS_PAGE_REFRESH = function () {
      loadUsers();
      loadPlatformAudit();
    };
    return loadUsers();
  }

  // ---------------------------------------------------------------- audit

  function loadAudit() {
    if (!state.principal) return Promise.resolve();
    var params = new URLSearchParams();
    var fields = [
      ["incident_id", "audit-incident"],
      ["operator", "audit-operator"],
      ["event_type", "audit-event-type"],
      ["stage", "audit-stage"]
    ];
    fields.forEach(function (pair) {
      var node = byId(pair[1]);
      if (!node) return;
      var value = node.value.trim();
      if (value) params.set(pair[0], value);
    });
    params.set("limit", "200");
    setMessage("查询中...", "audit-message");
    return apiRequest("/api/v1/audit/events?" + params.toString()).then(function (data) {
      var tbody = byId("audit-rows");
      clearChildren(tbody);
      var items = data.items || [];
      if (items.length === 0) {
        var emptyRow = element("tr");
        var emptyCell = element("td", "没有匹配的审计事件", "empty-cell");
        emptyCell.colSpan = 6;
        emptyRow.appendChild(emptyCell);
        tbody.appendChild(emptyRow);
      } else {
        items.forEach(function (event) {
          var row = element("tr");
          row.appendChild(element("td", formatTime(event.created_at), "cell-nowrap"));
          row.appendChild(element("td", event.incident_id, "cell-id"));
          row.appendChild(element("td", event.stage, "cell-muted"));
          row.appendChild(element("td", event.event_type, "cell-code"));
          row.appendChild(element("td", event.operator, "cell-operator"));
          row.appendChild(element("td", event.request_id || "-", "cell-code"));
          tbody.appendChild(row);
        });
      }
      setMessage("共 " + items.length + " 条审计事件", "audit-message");
    }).catch(function (error) {
      setMessage("审计查询失败: " + error.message, "audit-message");
    });
  }

  function initAuditPage() {
    byId("audit-form").addEventListener("submit", function (event) {
      event.preventDefault();
      loadAudit();
    });
    window.AIOPS_PAGE_REFRESH = loadAudit;
    return loadAudit();
  }

  // ---------------------------------------------------------------- boot

  function initPage() {
    if (PAGE === "incidents") return initIncidentsPage();
    if (PAGE === "incident") return initIncidentPage();
    if (PAGE === "machines") return initMachinesPage();
    if (PAGE === "machine") return initMachinePage();
    if (PAGE === "users") return initUsersPage();
    if (PAGE === "audit") return initAuditPage();
    return Promise.resolve();
  }

  function initialize() {
    renderLoginView();
    renderShell();
    bindCommonEvents();
    if (PAGE === "login") {
      return loadWhoami().then(function () {
        window.location.replace(resolveLoginTarget());
      }).catch(function (error) {
        var message = error.message && error.message.indexOf("AUTH_NOT_CONFIGURED") >= 0
          ? "服务端尚未配置管理员登录凭据。"
          : "";
        showLoginView(message);
      });
    }
    return loadWhoami().then(function () {
      showAppScreen();
      connectRealtime();
      return initPage();
    }).catch(function (error) {
      var message = error.message && error.message.indexOf("AUTH_NOT_CONFIGURED") >= 0
        ? "服务端尚未配置管理员登录凭据。"
        : "";
      showLoginView(message);
    });
  }

  window.AIOPS_DASHBOARD = {
    approvalActionable: approvalActionable,
    incidentMutable: incidentMutable,
    buildIncidentQuery: buildIncidentQuery,
    buildMachineScriptQuery: buildMachineScriptQuery,
    legacyHashTarget: legacyHashTarget,
    resolveLoginTarget: resolveLoginTarget
  };

  document.addEventListener("DOMContentLoaded", function () {
    initialize().catch(function () {
      hideAuthLoading();
      showLoginView("页面初始化失败，请刷新重试。");
    });
  });
})();
