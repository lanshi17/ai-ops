(function () {
  "use strict";

  var PAGE = document.body.getAttribute("data-page") || "login";
  var STACKSTORM_UI_URL = typeof window.AIOPS_STACKSTORM_UI_URL === "string"
    ? window.AIOPS_STACKSTORM_UI_URL
    : "";

  var state = {
    principal: null,
    machines: [],
    machinesQuickItems: [],
    machinesQuickTotal: 0,
    incidents: [],
    users: [],
    platformAudit: [],
    offset: 0,
    limit: 50,
    total: 0,
    machineId: null,
    incidentId: null,
    overview: null,
    currentIncident: null,
    currentEvents: [],
    currentApprovals: [],
    guidanceSubmitting: false,
    approvalHistoryOpen: false,
    permissionModeDirty: false,
    permissionModeDraft: "",
    machineSection: "overview",
    machineListFrom: "",
    machineDiffSnapshot: "",
    incidentListFrom: "",
    pendingScrollRestore: null,
    userDrafts: {},
    networkEvents: [],
    networkBlocks: [],
    networkFindings: [],
    networkExposure: [],
    networkDriftMachine: "",
    networkExposureDetailMachine: "",
    networkOverview: null,
    pagers: {}
  };
  var realtimeSource = null;
  var realtimeRefreshTimer = null;

  var PAGE_META = {
    overview: { label: "数据面板", href: "/dashboard/overview/" },
    incidents: { label: "故障事件中心", href: "/dashboard/incidents/" },
    "incidents-list": { label: "故障事件列表", href: "/dashboard/incidents/list/" },
    incident: { label: "Incident 详情", href: "/dashboard/incidents/" },
    machines: { label: "机器中心", href: "/dashboard/machines/" },
    "machines-list": { label: "机器列表与注册", href: "/dashboard/machines/list/" },
    machine: { label: "机器详情", href: "/dashboard/machines/" },
    "network-security": { label: "网络安全", href: "/dashboard/network-security/" },
    "network-security-events": { label: "网络攻击事件监控", href: "/dashboard/network-security/events/" },
    "network-security-blocklist": { label: "预防封禁名单", href: "/dashboard/network-security/blocklist/" },
    "network-security-exposure": { label: "暴露面与风险发现", href: "/dashboard/network-security/exposure/" },
    users: { label: "用户管理", href: "/dashboard/users/" },
    "users-manage": { label: "用户管理明细", href: "/dashboard/users/manage/" },
    audit: { label: "审计查询", href: "/dashboard/audit/" },
    "audit-events": { label: "审计事件明细", href: "/dashboard/audit/events/" }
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

  function stringValue(value) {
    if (value === null || value === undefined) return "-";
    if (typeof value === "string") return value || "-";
    if (typeof value === "boolean") return value ? "是" : "否";
    if (typeof value === "number") return String(value);
    try {
      return JSON.stringify(value);
    } catch (error) {
      return String(value);
    }
  }

  function pagerFor(key, defaultLimit) {
    if (!state.pagers[key]) {
      state.pagers[key] = {
        offset: 0,
        limit: defaultLimit || 20,
        total: 0
      };
    }
    return state.pagers[key];
  }

  function renderPager(containerId, pager, load) {
    var container = byId(containerId);
    if (!container) return;
    clearChildren(container);
    if (pager.total <= pager.limit) return;
    var previous = element("button", "上一页", "secondary");
    previous.type = "button";
    previous.disabled = pager.offset <= 0;
    previous.addEventListener("click", function () {
      pager.offset = Math.max(0, pager.offset - pager.limit);
      load();
    });
    var next = element("button", "下一页", "secondary");
    next.type = "button";
    next.disabled = pager.offset + pager.limit >= pager.total;
    next.addEventListener("click", function () {
      pager.offset += pager.limit;
      load();
    });
    container.appendChild(previous);
    container.appendChild(element(
      "span",
      "第 " + (pager.offset + 1) + " - " + Math.min(pager.offset + pager.limit, pager.total) +
        " 条，共 " + pager.total + " 条",
      "pagination-summary"
    ));
    container.appendChild(next);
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
    if (hash === "#overview") return "/dashboard/overview/";
    if (hash === "#network-security") return "/dashboard/network-security/";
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
        key: "overview",
        href: "/dashboard/overview/",
        text: "数据面板",
        icon: ["M4 19V9", "M10 19V5", "M16 19v-7", "M22 19H2"]
      },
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
        key: "network-security",
        href: "/dashboard/network-security/",
        text: "网络安全",
        icon: ["M12 3 4.5 6v5.5c0 4.4 3.1 8.1 7.5 9.5 4.4-1.4 7.5-5.1 7.5-9.5V6L12 3Z", "M9 12.2l2.2 2.2L15.2 10"]
      },
      {
        key: "audit",
        href: "/dashboard/audit/",
        text: "审计查询",
        icon: ["M14 3v4a1 1 0 0 0 1 1h4", "M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2Z", "M9 17v-5", "M12 17v-2", "M15 17v-7"]
      }
    ];
    var activeKey = PAGE;
    if (PAGE === "incident" || PAGE === "incidents-list") activeKey = "incidents";
    if (PAGE === "machine" || PAGE === "machines-list") activeKey = "machines";
    if (PAGE.indexOf("network-security") === 0) activeKey = "network-security";
    if (PAGE === "users-manage") activeKey = "users";
    if (PAGE === "audit-events") activeKey = "audit";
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
    if (window.history && "scrollRestoration" in window.history) {
      window.history.scrollRestoration = "manual";
    }
    window.addEventListener("scroll", scheduleScrollMemorySave, { passive: true });
    window.addEventListener("pagehide", saveScrollMemory);
    window.addEventListener("pageshow", function (event) {
      if (event.persisted) restoreRememberedScroll();
    });
    window.addEventListener("popstate", function () {
      window.setTimeout(restoreRememberedScroll, 0);
    });
    document.addEventListener("click", function (event) {
      var target = event.target;
      var link = target && typeof target.closest === "function"
        ? target.closest("a[href]")
        : null;
      if (!link) return;
      var href = link.getAttribute("href") || "";
      if (href.indexOf("/dashboard/") === 0) saveScrollMemory();
    }, true);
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

  var scrollMemoryTimer = null;

  function currentPageLocation() {
    return window.location.pathname + window.location.search;
  }

  function currentScrollY() {
    return Math.round(window.scrollY || window.pageYOffset || 0);
  }

  function normalizedPath(pathname) {
    var value = String(pathname || "/");
    if (value.length > 1) value = value.replace(/\/+$/, "");
    return value || "/";
  }

  function referrerUrl() {
    if (!document.referrer) return null;
    try {
      var url = new URL(document.referrer);
      return url.origin === window.location.origin ? url : null;
    } catch (error) {
      return null;
    }
  }

  function validDashboardFrom(from) {
    return typeof from === "string" &&
      from.indexOf("/dashboard/") === 0 &&
      from.indexOf("//") !== 0 &&
      from.indexOf("\\") < 0;
  }

  function mergeHistoryState(patch) {
    var current = window.history && window.history.state && typeof window.history.state === "object"
      ? window.history.state
      : {};
    return Object.assign({}, current, patch || {});
  }

  function replaceHistoryUrl(url, patch) {
    if (!window.history || typeof window.history.replaceState !== "function") return;
    var next = mergeHistoryState(patch || {});
    if (!next.path) next.path = url;
    window.history.replaceState(next, "", url);
  }

  function updateHistoryState(patch) {
    if (!window.history || typeof window.history.replaceState !== "function") return;
    window.history.replaceState(mergeHistoryState(patch || {}), "");
  }

  function saveScrollMemory() {
    updateHistoryState({
      path: currentPageLocation(),
      scrollY: currentScrollY()
    });
  }

  function scheduleScrollMemorySave() {
    if (scrollMemoryTimer) return;
    scrollMemoryTimer = window.setTimeout(function () {
      scrollMemoryTimer = null;
      saveScrollMemory();
    }, 120);
  }

  function restoreScrollPosition() {
    if (!window.history || !window.history.state) return;
    var saved = window.history.state;
    if (!saved || saved.path !== currentPageLocation() || typeof saved.scrollY !== "number") return;
    window.requestAnimationFrame(function () {
      window.scrollTo(0, Math.max(0, saved.scrollY));
    });
  }

  function applyPendingScrollRestore() {
    if (typeof state.pendingScrollRestore !== "number") return;
    var target = Math.max(0, state.pendingScrollRestore);
    state.pendingScrollRestore = null;
    window.requestAnimationFrame(function () {
      window.scrollTo(0, target);
      var params = new URLSearchParams(window.location.search);
      if (params.has("_scroll")) {
        params.delete("_scroll");
        var query = params.toString();
        var next = window.location.pathname + (query ? "?" + query : "");
        replaceHistoryUrl(next, { path: next, scrollY: target });
      } else {
        updateHistoryState({ path: currentPageLocation(), scrollY: target });
      }
    });
  }

  function restoreRememberedScroll() {
    if (state.pendingScrollRestore !== null) applyPendingScrollRestore();
    else restoreScrollPosition();
  }

  function listScrollParamFromLocation() {
    var raw = new URLSearchParams(window.location.search).get("_scroll");
    if (!raw) return null;
    var value = Number(raw);
    return Number.isFinite(value) && value >= 0 ? value : null;
  }

  function syncQueryState(values) {
    var params = new URLSearchParams();
    Object.keys(values || {}).forEach(function (key) {
      var value = values[key];
      if (value !== null && value !== undefined && String(value) !== "") {
        params.set(key, String(value));
      }
    });
    var query = params.toString();
    var next = window.location.pathname + (query ? "?" + query : "");
    if (next === currentPageLocation()) return;
    replaceHistoryUrl(next, { path: next, scrollY: currentScrollY() });
  }

  function queryText(name) {
    return new URLSearchParams(window.location.search).get(name) || "";
  }

  function queryOffset(name) {
    var value = parseInt(queryText(name || "offset"), 10);
    return Number.isFinite(value) && value > 0 ? value : 0;
  }

  function hrefWithReturnScroll(href) {
    var separator = href.indexOf("?");
    if (separator < 0) return href;
    var params = new URLSearchParams(href.slice(separator + 1));
    if (!params.has("from")) return href;
    var listUrl = currentPageLocation();
    var listSeparator = listUrl.indexOf("?") >= 0 ? "&" : "?";
    params.set(
      "from",
      listUrl + listSeparator + "_scroll=" +
        encodeURIComponent(String(currentScrollY()))
    );
    return href.slice(0, separator) + "?" + params.toString();
  }

  function detailHrefWithContext(href) {
    var separator = href.indexOf("?");
    var base = separator >= 0 ? href.slice(0, separator) : href;
    var params = new URLSearchParams(separator >= 0 ? href.slice(separator + 1) : "");
    params.set("from", currentPageLocation());
    return base + "?" + params.toString();
  }

  function navigateToDetail(href) {
    saveScrollMemory();
    window.location.assign(hrefWithReturnScroll(href));
  }

  function bindDetailNavigation(link, href) {
    if (!link) return;
    link.addEventListener("click", function (event) {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      event.preventDefault();
      navigateToDetail(href);
    });
  }

  function bindBackLinkMemory(backLink, targetPathPrefix) {
    if (!backLink) return;
    var referrer = referrerUrl();
    if (!referrer) return;
    var prefixes = Array.isArray(targetPathPrefix) ? targetPathPrefix : [targetPathPrefix];
    var pathname = normalizedPath(referrer.pathname);
    var matched = prefixes.some(function (prefix) {
      return pathname === normalizedPath(prefix);
    });
    if (!matched) return;
    backLink.addEventListener("click", function (event) {
      if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return;
      }
      if (window.history.length > 1) {
        event.preventDefault();
        window.history.back();
      }
    });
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

  var STATUS_LABELS = {
    RECEIVED: "已接收",
    REMEDIATING: "修复中",
    VERIFYING: "验证中",
    AI_ANALYZING: "AI 分析中",
    AWAITING_HUMAN: "等待人工审批/处理",
    CLOSED: "已关闭",
    ESCALATED: "已升级人工",
    FAILED: "失败",
    SUPPRESSED: "已抑制"
  };

  var DECISION_LABELS = {
    pending: "待审批",
    approved: "已批准",
    rejected: "已拒绝",
    superseded: "已失效（被提示词替代）"
  };

  var DSH_PI_PERMISSION_LABELS = {
    "read-only": "read-only（只读）",
    "workspace-write": "workspace-write（工作区可写，越权需批准）",
    "danger-full-access": "danger-full-access（完全访问）"
  };

  var DSH_PI_PERMISSION_STATUS_LABELS = {
    pending: "待批准",
    approved: "已批准（单次）",
    rejected: "已拒绝",
    cancelled: "已取消",
    expired: "已过期"
  };

  var EVENT_LABELS = {
    operator_guidance: "用户提示词",
    ai_diagnosis_received: "Agent 诊断回应",
    status_transition: "状态变更",
    alert_acknowledged: "告警已确认",
    incident_closed_manually: "人工关闭",
    incident_resolved: "健康检查通过并关闭",
    approval_requested: "待审批方案创建",
    approval_approved: "方案已批准",
    approval_rejected: "方案已拒绝",
    recovery_workflow_requested: "恢复工作流请求",
    notification_action_bound: "通知动作绑定审批",
    health_check_passed: "健康检查通过",
    health_check_failed: "健康检查失败",
    dsh_pi_permission_mode_changed: "dsh-pi 权限模式切换",
    dsh_pi_permission_requested: "dsh-pi 权限请求",
    dsh_pi_permission_decided: "dsh-pi 权限决策"
  };

  function asObject(value) {
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  }

  function parseTimeMs(value) {
    if (!value) return null;
    var ms = Date.parse(value);
    return Number.isFinite(ms) ? ms : null;
  }

  function formatConfidence(value) {
    if (typeof value !== "number" || !Number.isFinite(value)) return "-";
    return Math.round(value * 100) + "% (" + value + ")";
  }

  function latestEventByType(events, eventType) {
    var list = Array.isArray(events) ? events : [];
    var latest = null;
    var latestTime = null;
    list.forEach(function (item) {
      if (!item || item.event_type !== eventType) return;
      var time = parseTimeMs(item.created_at);
      if (latest === null) {
        latest = item;
        latestTime = time;
        return;
      }
      if (time !== null && latestTime === null) {
        latest = item;
        latestTime = time;
        return;
      }
      if (time !== null && latestTime !== null) {
        if (time > latestTime || time === latestTime) {
          latest = item;
          latestTime = time;
        }
        return;
      }
      if (time === null && latestTime === null) {
        latest = item;
      }
    });
    return latest;
  }

  function eventHappensAfter(candidate, reference, events) {
    if (!candidate || !reference) return false;
    var candidateTime = parseTimeMs(candidate.created_at);
    var referenceTime = parseTimeMs(reference.created_at);
    if (candidateTime !== null && referenceTime !== null && candidateTime !== referenceTime) {
      return candidateTime > referenceTime;
    }
    var list = Array.isArray(events) ? events : [];
    var candidateIndex = list.indexOf(candidate);
    var referenceIndex = list.indexOf(reference);
    if (candidateIndex >= 0 && referenceIndex >= 0 && candidateIndex !== referenceIndex) {
      return candidateIndex > referenceIndex;
    }
    var candidateId = Number(candidate.id);
    var referenceId = Number(reference.id);
    if (Number.isFinite(candidateId) && Number.isFinite(referenceId) && candidateId !== referenceId) {
      return candidateId > referenceId;
    }
    return false;
  }

  function guidanceFromIncident(incident, events) {
    var stored = asObject(incident && incident.triage_guidance);
    var latestEvent = latestEventByType(events, "operator_guidance");
    var output = asObject(latestEvent && latestEvent.output);
    var input = asObject(latestEvent && latestEvent.input);
    var text = stored && typeof stored.guidance === "string" && stored.guidance
      ? stored.guidance
      : (output && typeof output.guidance === "string" ? output.guidance : "");
    if (!text) return null;
    return {
      guidance: text,
      operator: (stored && stored.operator) || (input && input.operator) ||
        (latestEvent && latestEvent.operator) || "system",
      requested_at: (stored && stored.requested_at) || (latestEvent && latestEvent.created_at) || null,
      request_id: (stored && stored.request_id) || (latestEvent && latestEvent.request_id) || null,
      previous_status: (stored && stored.previous_status) || (input && input.previous_status) || null,
      event_id: latestEvent ? latestEvent.id : null
    };
  }

  function decisionLabel(decision) {
    return DECISION_LABELS[decision] || decision || "unknown";
  }

  function approvalBlockedReason(incident, approval) {
    if (!approval) return "缺少审批方案";
    if (approval.decision !== "pending") {
      if (approval.decision === "superseded") {
        return "方案已失效（superseded）：已被用户提示词替代";
      }
      if (approval.decision === "approved") return "方案已批准（approved）";
      if (approval.decision === "rejected") return "方案已拒绝（rejected）";
      return "决定已为 " + approval.decision;
    }
    if (!incident || incident.status !== "AWAITING_HUMAN") {
      return "Incident 当前状态为 " + ((incident && incident.status) || "-") + "，不能审批";
    }
    if (!approval.approval_id || !approval.approved_action) return "缺少审批绑定信息，无法执行";
    if (!approval.approved_params_hash || approval.approved_params_hash === "sha256:unbound") {
      return "审批参数未绑定，不能批准";
    }
    var expiry = parseTimeMs(approval.expires_at);
    if (expiry === null || expiry <= Date.now()) return "审批已过期，需要重新分析";
    return "";
  }

  function buildDiagnosisLabel(view) {
    if (!view.hasDiagnosis) {
      if (view.waitingForReanalysis) return "等待重新分析（尚无新诊断）";
      if (view.status === "AI_ANALYZING") return "等待 dsh-pi 首次分析";
      return "暂无 AI 诊断";
    }
    if (view.diagnosisIsOld) {
      return view.waitingForReanalysis ? "旧结论（等待重新分析）" : "旧结论（输入提示前）";
    }
    if (view.hasGuidance && view.diagnosisAfterGuidance) {
      return "最新诊断（已按你的提示更新）";
    }
    return "最新诊断";
  }

  function guidanceStateText(view) {
    if (!view.guidance) return "";
    if (!view.mutable) {
      return view.diagnosisIsOld
        ? "事件已终态，不再重新分析（当前展示的是旧结论）"
        : "事件已终态，不再重新分析";
    }
    if (view.waitingForReanalysis) return "等待 dsh-pi 重新分析（当前展示的是旧结论）";
    if (view.hasDiagnosis && view.diagnosisAfterGuidance) {
      return "dsh-pi 已按此提示返回最新诊断";
    }
    if (view.diagnosisIsOld) return "新诊断尚未返回（当前展示的是旧结论）";
    if (!view.hasDiagnosis && view.status === "AI_ANALYZING") {
      return "等待 dsh-pi 重新分析（新诊断尚未返回）";
    }
    return "已发送，未返回新诊断";
  }

  function buildDiagnosisSummary(view) {
    if (!view.hasDiagnosis || !view.diagnosis) {
      if (view.waitingForReanalysis) {
        return "诊断摘要：已收到你的提示词，等待 dsh-pi 重新分析；新诊断尚未返回。";
      }
      if (view.status === "AI_ANALYZING") {
        return "诊断摘要：dsh-pi 正在分析，等待首次诊断结果。";
      }
      return "诊断摘要：暂无 AI 诊断。";
    }
    var diagnosis = view.diagnosis;
    var parts = [];
    if (diagnosis.diagnosis) parts.push(String(diagnosis.diagnosis));
    else if (diagnosis.recommendation) parts.push(String(diagnosis.recommendation));
    else parts.push("暂无诊断结论");
    if (view.diagnosisIsOld) {
      parts.push(view.waitingForReanalysis ? "旧结论，等待重新分析" : "旧结论，未返回新诊断");
    }
    if (diagnosis.proposed_action) parts.push("建议动作：" + diagnosis.proposed_action);
    if (diagnosis.risk_level) parts.push("风险等级：" + diagnosis.risk_level);
    return "诊断摘要：" + parts.join(" · ");
  }

  function buildGuidanceImpact(view) {
    var pending = (view && view.pendingApprovals) || [];
    var actions = pending.map(function (item) { return item.approved_action; }).filter(Boolean);
    if (actions.length > 0) {
      return "发送提示词会让 dsh-pi 按新方向重新分析，并替代当前待审批方案（" +
        actions.join("、") + " 将标记为 superseded）。发送提示词不代表批准任何方案，" +
        "新的分析结果仍需按原策略审批。";
    }
    return "发送提示词会让 dsh-pi 按新方向重新分析，并替代任何待审批方案" +
      "（旧方案标记为 superseded）。发送提示词不代表批准任何方案，新的分析结果仍需按原策略审批。";
  }

  function buildNextStep(incident, view) {
    var pendingActions = view.pendingApprovals
      .map(function (item) { return item.approved_action; })
      .filter(Boolean);
    var actionText = pendingActions.length ? ("：" + pendingActions.join("、")) : "";
    if (view.status === "CLOSED") {
      return "下一步：事件已关闭，无待办操作；可查看审计时间线与原始记录。";
    }
    if (view.status === "SUPPRESSED") {
      return "下一步：事件已抑制，无待办操作。";
    }
    if (view.status === "AWAITING_HUMAN") {
      if (view.actionableApprovals.length > 0) {
        return "下一步：等待你的审批——请查看下方待审批方案" + actionText +
          " 的风险，并选择批准或拒绝。";
      }
      if (view.pendingApprovals.length > 0) {
        return "下一步：待审批方案" + actionText + " 当前不可执行（" +
          approvalBlockedReason(incident, view.pendingApprovals[0]) +
          "）；可输入提示词让 dsh-pi 继续排查，或人工关闭。";
      }
      return "下一步：等待人工处理——可输入提示词让 dsh-pi 继续排查，或人工关闭。";
    }
    if (view.status === "AI_ANALYZING") {
      if (view.guidance) {
        return "下一步：等待 dsh-pi 重新分析——已收到你的提示词，下方当前诊断仍是输入提示前的旧结论。";
      }
      return "下一步：等待 dsh-pi 分析告警并返回诊断。";
    }
    if (view.status === "RECEIVED") {
      return "下一步：等待自动分诊 Worker 开始分析。";
    }
    if (view.status === "REMEDIATING") {
      return "下一步：修复 Job 进行中——等待执行结果与恢复验证。";
    }
    if (view.status === "VERIFYING") {
      return "下一步：等待健康检查与恢复验证。";
    }
    if (view.status === "ESCALATED") {
      return "下一步：已升级人工——请查看升级原因与诊断，可输入提示词让 dsh-pi 继续排查，或人工关闭。";
    }
    if (view.status === "FAILED") {
      return "下一步：处理失败——请查看任务日志与诊断，可输入提示词继续排查，或人工关闭。";
    }
    return "下一步：请查看最新诊断、审批状态与时间线。";
  }

  function deriveIncidentView(incident, events, approvals) {
    var safe = asObject(incident) || {};
    var eventList = Array.isArray(events) ? events : [];
    var approvalList = (Array.isArray(approvals) ? approvals : []).filter(Boolean);
    var status = String(safe.status || "").toUpperCase();
    var mutable = incidentMutable(safe);
    var guidance = guidanceFromIncident(safe, eventList);
    var hasGuidance = Boolean(guidance);
    var diagnosis = asObject(safe.ai_diagnosis);
    var hasDiagnosis = Boolean(diagnosis && Object.keys(diagnosis).length > 0);
    var latestGuidanceEvent = latestEventByType(eventList, "operator_guidance");
    var latestGuidanceTime = parseTimeMs(guidance && guidance.requested_at);
    if (latestGuidanceTime === null && latestGuidanceEvent) {
      latestGuidanceTime = parseTimeMs(latestGuidanceEvent.created_at);
    }
    var latestDiagnosisEvent = latestEventByType(eventList, "ai_diagnosis_received");
    var latestDiagnosisTime = latestDiagnosisEvent ? parseTimeMs(latestDiagnosisEvent.created_at) : null;
    var diagnosisAfterGuidance = false;
    if (hasGuidance) {
      if (latestDiagnosisEvent && latestGuidanceEvent) {
        diagnosisAfterGuidance = eventHappensAfter(latestDiagnosisEvent, latestGuidanceEvent, eventList);
      } else if (latestGuidanceTime !== null && latestDiagnosisTime !== null) {
        diagnosisAfterGuidance = latestDiagnosisTime > latestGuidanceTime;
      } else if (latestGuidanceTime !== null && latestDiagnosisTime === null) {
        diagnosisAfterGuidance = status !== "AI_ANALYZING" && hasDiagnosis;
      } else if (latestGuidanceTime === null && latestDiagnosisTime !== null) {
        diagnosisAfterGuidance = false;
      } else {
        diagnosisAfterGuidance = status !== "AI_ANALYZING" && hasDiagnosis;
      }
    }
    var diagnosisIsOld = hasDiagnosis && hasGuidance && !diagnosisAfterGuidance;
    var waitingForReanalysis = hasGuidance && status === "AI_ANALYZING" && !diagnosisAfterGuidance;
    var waitingForInitialAnalysis = !hasGuidance && status === "AI_ANALYZING";
    var pendingApprovals = approvalList.filter(function (item) {
      return item.decision === "pending";
    });
    var actionableApprovals = pendingApprovals.filter(function (item) {
      return approvalActionable(safe, item);
    });
    var sortedApprovals = approvalList.slice().sort(function (left, right) {
      var leftPending = left.decision === "pending" ? 0 : 1;
      var rightPending = right.decision === "pending" ? 0 : 1;
      if (leftPending !== rightPending) return leftPending - rightPending;
      var leftTime = parseTimeMs(left.created_at);
      var rightTime = parseTimeMs(right.created_at);
      if (leftTime !== null && rightTime !== null && leftTime !== rightTime) {
        return rightTime - leftTime;
      }
      return String(right.approval_id || "").localeCompare(String(left.approval_id || ""));
    });
    var riskLevel = "unknown";
    if (diagnosis && diagnosis.risk_level) riskLevel = String(diagnosis.risk_level);
    else if (safe.risk_level) riskLevel = String(safe.risk_level);
    var view = {
      status: status,
      mutable: mutable,
      hasGuidance: hasGuidance,
      guidance: guidance,
      hasDiagnosis: hasDiagnosis,
      diagnosis: diagnosis,
      latestDiagnosisEventId: latestDiagnosisEvent ? latestDiagnosisEvent.id : null,
      latestDiagnosisTime: latestDiagnosisTime,
      latestGuidanceTime: latestGuidanceTime,
      diagnosisAfterGuidance: diagnosisAfterGuidance,
      diagnosisIsOld: diagnosisIsOld,
      waitingForReanalysis: waitingForReanalysis,
      waitingForInitialAnalysis: waitingForInitialAnalysis,
      pendingApprovals: pendingApprovals,
      actionableApprovals: actionableApprovals,
      sortedApprovals: sortedApprovals,
      activePendingApproval: actionableApprovals.length ? actionableApprovals[0] : null,
      selectedApproval: actionableApprovals.length
        ? actionableApprovals[0]
        : (pendingApprovals.length ? pendingApprovals[0] : (sortedApprovals.length ? sortedApprovals[0] : null)),
      riskLevel: riskLevel,
      statusLabel: STATUS_LABELS[status] || status || "未知"
    };
    view.diagnosisLabel = buildDiagnosisLabel(view);
    view.diagnosisSummary = buildDiagnosisSummary(view);
    view.guidanceState = guidanceStateText(view);
    view.guidanceImpact = buildGuidanceImpact(view);
    view.nextStep = buildNextStep(safe, view);
    return view;
  }

  // ---------------------------------------------------------------- incidents list

  function incidentListFilterValues() {
    var values = {};
    var mapping = [
      ["service", "filter-service"],
      ["severity", "filter-severity"],
      ["status", "filter-status"],
      ["fingerprint", "filter-fingerprint"],
      ["machine_id", "filter-machine"],
      ["from", "filter-from"],
      ["to", "filter-to"]
    ];
    mapping.forEach(function (pair) {
      var node = byId(pair[1]);
      if (!node) return;
      var value = trimmedValueOf(node);
      if (value) values[pair[0]] = value;
    });
    return values;
  }

  function trimmedValueOf(node) {
    return String(node.value || "").trim();
  }

  function setSelectValue(select, value) {
    if (!select) return;
    var next = value === null || value === undefined ? "" : String(value);
    if (next) {
      var exists = false;
      for (var index = 0; index < select.options.length; index += 1) {
        if (select.options[index].value === next) {
          exists = true;
          break;
        }
      }
      if (!exists) {
        var option = element("option", next);
        option.value = next;
        select.appendChild(option);
      }
    }
    select.value = next;
  }

  function setControlValue(node, value) {
    if (!node) return;
    if (node.tagName === "SELECT") setSelectValue(node, value);
    else node.value = value === null || value === undefined ? "" : String(value);
  }

  function incidentListFiltersActive() {
    return Object.keys(incidentListFilterValues()).length > 0;
  }

  function restoreIncidentListStateFromLocation() {
    var mapping = [
      ["service", "filter-service"],
      ["severity", "filter-severity"],
      ["status", "filter-status"],
      ["fingerprint", "filter-fingerprint"],
      ["machine_id", "filter-machine"],
      ["from", "filter-from"],
      ["to", "filter-to"]
    ];
    mapping.forEach(function (pair) {
      var node = byId(pair[1]);
      if (node) setControlValue(node, queryText(pair[0]));
    });
    state.offset = queryOffset("offset");
  }

  function syncIncidentListUrl() {
    var values = incidentListFilterValues();
    if (state.offset > 0) values.offset = String(state.offset);
    syncQueryState(values);
  }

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
    setSelectValue(select, current);
  }

  function loadMachineFilterOptions() {
    return apiRequest("/api/v1/machines?limit=200&offset=0", { suppressAuthRedirect: true }).then(function (data) {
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
      syncIncidentListUrl();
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
      if (incidentListFiltersActive() || state.offset > 0) {
        href += "?from=" + encodeURIComponent(currentPageLocation());
      }
      var idCell = element("td", undefined, "cell-id");
      var incidentLink = rowLink(incident.incident_id, href);
      bindDetailNavigation(incidentLink, href);
      idCell.appendChild(incidentLink);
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
        navigateToDetail(href);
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

  function loadIncidentsSummary() {
    setMessage("加载中...", "incidents-summary-message");
    return apiRequest("/api/v1/dashboard/incidents/summary").then(function (data) {
      setOverviewMetric(
        "incidents-kpi-total",
        stringValue(data.total),
        "活跃 " + stringValue(data.active) + " · 近24h 新建 " + stringValue(data.last_24h_created)
      );
      setOverviewMetric(
        "incidents-kpi-active",
        stringValue(data.active),
        "待人工 " + stringValue(data.awaiting_human) +
          " · 升级 " + stringValue(data.escalated) +
          " · 失败 " + stringValue(data.failed)
      );
      setOverviewMetric(
        "incidents-kpi-created",
        stringValue(data.last_24h_created),
        "最近 24 小时新建 Incident"
      );
      setOverviewMetric(
        "incidents-kpi-closed",
        stringValue(data.last_24h_closed),
        "最近 24 小时关闭 Incident"
      );
      var statusOrder = ["RECEIVED", "REMEDIATING", "VERIFYING", "AI_ANALYZING", "AWAITING_HUMAN", "ESCALATED", "FAILED", "CLOSED", "SUPPRESSED"];
      var byStatus = data.by_status || {};
      renderOverviewBars(
        "incidents-chart-status",
        statusOrder.map(function (status) {
          return { label: status, count: Number(byStatus[status] || 0), tone: overviewTone(status) };
        })
      );
      var severityOrder = ["critical", "high", "medium", "low", "info", "warning"];
      var bySeverity = data.by_severity || {};
      renderOverviewBars(
        "incidents-chart-severity",
        severityOrder.map(function (severity) {
          return { label: severity, count: Number(bySeverity[severity] || 0), tone: toneForSeverity(severity) };
        })
      );
      renderOverviewTrend(data.trend || [], "incidents-chart-trend");
      renderOverviewBars(
        "incidents-chart-services",
        (Array.isArray(data.top_services) ? data.top_services : []).map(function (item) {
          return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
        })
      );
      setMessage("已更新 · " + formatTime(data.generated_at), "incidents-summary-message");
    }).catch(function (error) {
      setMessage("故障概览加载失败: " + error.message, "incidents-summary-message");
    });
  }

  function initIncidentsEntryPage() {
    var refresh = byId("refresh-incidents-summary");
    if (refresh) refresh.addEventListener("click", loadIncidentsSummary);
    window.AIOPS_PAGE_REFRESH = loadIncidentsSummary;
    return loadIncidentsSummary();
  }

  function initIncidentsPage() {
    restoreIncidentListStateFromLocation();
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

  function incidentListContextFromLocation() {
    var from = queryText("from");
    return validDashboardFrom(from) ? from : "";
  }

  function focusGuidanceInput() {
    var note = byId("guidance-note");
    if (!note) return;
    if (typeof note.focus === "function") note.focus();
    if (typeof note.scrollIntoView === "function") {
      note.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function focusApprovalDecision() {
    var card = document.querySelector("#approvals .approval-card[data-actionable='true']");
    var section = byId("decision-section") || byId("approvals");
    var target = card || section;
    var focusTarget = (card && card.querySelector(".approval-approve")) || target;
    if (focusTarget && typeof focusTarget.focus === "function") focusTarget.focus();
    if (target && typeof target.scrollIntoView === "function") {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function renderNextStep(incident, view) {
    var panel = byId("detail-next-step");
    if (!panel) return;
    panel.dataset.status = normalizeClass(view.status);
    panel.className = "next-step-panel tone-" + normalizeClass(view.status);
    var statusNode = byId("detail-next-step-status");
    if (statusNode) {
      clearChildren(statusNode);
      statusNode.appendChild(badge(view.status, normalizeClass(view.status)));
      statusNode.appendChild(element("span", " " + view.statusLabel, "next-step-status-label"));
    }
    var nextNode = byId("detail-next-step-text");
    if (nextNode) nextNode.textContent = view.nextStep;
    var facts = byId("detail-facts");
    if (facts) {
      var parts = [];
      if (incident.machine_id) parts.push("机器：" + incident.machine_id);
      if (incident.service) parts.push("Service：" + incident.service);
      if (incident.target) parts.push("Target：" + incident.target);
      if (incident.severity) parts.push("等级：" + incident.severity);
      facts.textContent = parts.join(" · ");
    }
    var summaryNode = byId("detail-diagnosis-summary");
    if (summaryNode) summaryNode.textContent = view.diagnosisSummary || "";
    var actionsNode = byId("next-step-actions");
    if (actionsNode) {
      actionsNode.classList.toggle("hidden", !view.mutable);
      actionsNode.hidden = !view.mutable;
    }
    var guidanceButton = byId("next-step-guidance-button");
    if (guidanceButton) {
      guidanceButton.classList.toggle("hidden", !view.mutable);
      guidanceButton.hidden = !view.mutable;
      guidanceButton.disabled = !view.mutable;
    }
    var approvalButton = byId("next-step-approval-button");
    var canJumpToApproval = view.mutable && view.actionableApprovals.length > 0;
    if (approvalButton) {
      approvalButton.classList.toggle("hidden", !canJumpToApproval);
      approvalButton.hidden = !canJumpToApproval;
      approvalButton.disabled = !canJumpToApproval;
    }
  }

  function renderIncidentActions(incident) {
    var container = byId("incident-actions");
    clearChildren(container);
    if (incident.machine_id) {
      var machineLink = element("a", "查看机器详情", "button-link");
      var machineHref = detailHrefWithContext(
        "/dashboard/machines/" + encodeURIComponent(incident.machine_id)
      );
      machineLink.href = machineHref;
      bindDetailNavigation(machineLink, machineHref);
      container.appendChild(machineLink);
    }
    if (!incidentMutable(incident)) {
      container.appendChild(element("span", "Incident 已终态，无可用处置操作", "meta"));
    }
  }

  function approvalRiskLevel(incident, approval, view) {
    if (!approval || approval.decision !== "pending") return "";
    var diagnosis = (view && view.diagnosis) || asObject(incident && incident.ai_diagnosis);
    if (!diagnosis || !diagnosis.risk_level) return "";
    if (view && (view.diagnosisIsOld || view.waitingForReanalysis)) return "";
    if (view && view.hasGuidance && !view.diagnosisAfterGuidance) return "";
    if (!diagnosis.proposed_action || !approval.approved_action) return "";
    if (String(diagnosis.proposed_action) !== String(approval.approved_action)) return "";
    return String(diagnosis.risk_level);
  }

  function renderApprovalCard(incident, approval, view) {
    var card = element("div", undefined, "approval-card " + normalizeClass(approval.decision || "unknown"));
    card.dataset.approvalId = approval.approval_id || "";
    card.dataset.decision = approval.decision || "";
    card.dataset.actionable = approvalActionable(incident, approval) ? "true" : "false";
    var historical = approval.decision !== "pending";
    var heading = element("div", undefined, "approval-heading");
    heading.appendChild(element("span", historical ? "历史动作" : "待审批动作", "approval-kicker"));
    heading.appendChild(element("strong", approval.approved_action || "-", "approval-action"));
    card.appendChild(heading);
    var risk = approvalRiskLevel(incident, approval, view);
    var badges = element("div", undefined, "approval-badges");
    if (risk) {
      badges.appendChild(element("span", "风险等级：" + risk, "badge risk-" + normalizeClass(risk)));
    } else if (!historical) {
      badges.appendChild(element("span", "风险等级：-", "badge risk-unknown"));
    }
    badges.appendChild(element(
      "span",
      "决定：" + (approval.decision || "-") + "（" + decisionLabel(approval.decision) + "）",
      "badge decision-" + normalizeClass(approval.decision)
    ));
    card.appendChild(badges);
    card.appendChild(element("div", "Approval ID: " + (approval.approval_id || "-"), "meta"));
    card.appendChild(element("div", "参数摘要: " + (approval.approved_params_hash || "-"), "meta approval-hash"));
    card.appendChild(element("div", "审批过期时间: " + formatTime(approval.expires_at), "meta"));
    if (approval.created_at) {
      card.appendChild(element("div", "创建时间: " + formatTime(approval.created_at), "meta"));
    }
    if (approval.decided_at) {
      card.appendChild(element("div", "决定时间: " + formatTime(approval.decided_at), "meta"));
    }
    if (approval.approved_by) {
      card.appendChild(element("div", "处理人: " + approval.approved_by, "meta"));
    }
    if (approval.reason) {
      card.appendChild(element("div", "原因: " + approval.reason, "meta"));
    }
    var blocked = approvalBlockedReason(incident, approval);
    if (blocked) {
      card.appendChild(element("div", "不可执行：" + blocked, "meta approval-locked"));
      return card;
    }
    var consequences = element("div", undefined, "approval-consequences");
    consequences.appendChild(element("p", "批准后：将按该动作创建修复 Job，并通过受控 Action Wrapper 执行。"));
    consequences.appendChild(element("p", "拒绝后：不会执行该动作，事件将升级为 ESCALATED；仍可输入提示词继续排查或人工关闭。"));
    card.appendChild(consequences);
    var actions = element("div", undefined, "actions");
    var approveButton = element("button", "批准", "approval-approve");
    approveButton.type = "button";
    approveButton.dataset.decision = "approve";
    approveButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "approve");
    });
    var rejectButton = element("button", "拒绝", "danger approval-reject");
    rejectButton.type = "button";
    rejectButton.dataset.decision = "reject";
    rejectButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "reject");
    });
    actions.appendChild(approveButton);
    actions.appendChild(rejectButton);
    card.appendChild(actions);
    return card;
  }

  function renderApprovals(incident, approvals, view) {
    var container = byId("approvals");
    if (!container) return;
    clearChildren(container);
    var sorted = view && Array.isArray(view.sortedApprovals)
      ? view.sortedApprovals
      : (Array.isArray(approvals) ? approvals : []);
    if (sorted.length === 0) {
      container.appendChild(element("p", "暂无审批记录。当前没有待审批方案。", "empty-state"));
      return;
    }
    var pending = sorted.filter(function (approval) {
      return approval && approval.decision === "pending";
    });
    var historical = sorted.filter(function (approval) {
      return approval && approval.decision !== "pending";
    });
    if (pending.length === 0) {
      container.appendChild(element("p", "当前没有待审批方案。", "empty-state"));
    } else {
      pending.forEach(function (approval) {
        container.appendChild(renderApprovalCard(incident, approval, view));
      });
    }
    if (historical.length > 0) {
      var history = element("details", undefined, "approval-history");
      history.id = "approval-history";
      history.open = Boolean(state.approvalHistoryOpen);
      var toggle = element("summary", "历史审批（" + historical.length + " 条）", "approval-history-toggle");
      toggle.id = "approval-history-toggle";
      history.appendChild(toggle);
      var historyList = element("div", undefined, "approvals approval-history-list");
      historyList.id = "approval-history-list";
      historical.forEach(function (approval) {
        historyList.appendChild(renderApprovalCard(incident, approval, view));
      });
      history.appendChild(historyList);
      container.appendChild(history);
      history.addEventListener("toggle", function () {
        state.approvalHistoryOpen = history.open;
      });
    }
  }

  function renderDshPiPermissionMode(incident) {
    var select = byId("dsh-pi-permission-mode");
    var button = byId("save-dsh-pi-permission-mode");
    var hint = byId("dsh-pi-permission-mode-hint");
    if (!select) return;
    var mode = incident.dsh_pi_permission_mode || "workspace-write";
    if (!DSH_PI_PERMISSION_LABELS[mode]) mode = "workspace-write";
    var draftMode = state.permissionModeDirty && DSH_PI_PERMISSION_LABELS[state.permissionModeDraft]
      ? state.permissionModeDraft
      : mode;
    select.value = draftMode;
    var mutable = incidentMutable(incident);
    select.disabled = !mutable;
    if (button) button.disabled = !mutable;
    if (hint) {
      var baseHint = mutable
        ? "当前：" + (DSH_PI_PERMISSION_LABELS[mode] || mode) +
          "。切换后对下一次 dsh-pi 诊断生效；workspace-write/read-only 下的权限请求可在下方批准一次或拒绝。"
        : "Incident 已处于终态，不能切换 dsh-pi 权限模式。";
      if (mutable && state.permissionModeDirty) {
        baseHint += " 已选择 " + (DSH_PI_PERMISSION_LABELS[draftMode] || draftMode) + "，尚未切换。";
      }
      hint.textContent = baseHint;
    }
  }

  function renderDshPiPermissions(data) {
    var container = byId("dsh-pi-permissions");
    if (!container) return;
    clearChildren(container);
    var pager = pagerFor("dshPiPermissions", 20);
    var items = Array.isArray(data && data.items) ? data.items : [];
    pager.total = Number(data && data.total ? data.total : items.length);
    renderPager("dsh-pi-permissions-pagination", pager, loadDshPiPermissions);
    if (items.length === 0) {
      container.appendChild(element("p", "暂无 dsh-pi 权限请求。", "empty-state"));
      return;
    }
    var incident = state.currentIncident;
    var mutable = incidentMutable(incident);
    items.forEach(function (item) {
      if (!item) return;
      var status = String(item.status || "pending");
      var expiry = Date.parse(item.expires_at || "");
      var expired = status === "pending" && Number.isFinite(expiry) && expiry <= Date.now();
      var displayStatus = expired ? "expired" : status;
      var card = element("article", undefined, "approval-card dsh-pi-permission-card " + normalizeClass(displayStatus));
      card.dataset.dshPiPermissionId = item.request_id || "";
      card.dataset.status = displayStatus;
      var heading = element("div", undefined, "approval-heading");
      heading.appendChild(element("span", "工具权限", "approval-kicker"));
      heading.appendChild(element("strong", item.tool_name || "unknown", "approval-action"));
      card.appendChild(heading);
      var badges = element("div", undefined, "approval-badges");
      badges.appendChild(element(
        "span",
        "状态：" + (DSH_PI_PERMISSION_STATUS_LABELS[displayStatus] || displayStatus),
        "badge decision-" + normalizeClass(displayStatus)
      ));
      card.appendChild(badges);
      if (item.reason) card.appendChild(element("div", "原因: " + item.reason, "meta"));
      card.appendChild(element("div", "Session: " + (item.session_id || "-"), "meta"));
      card.appendChild(element("div", "Call ID: " + (item.call_id || "-"), "meta"));
      card.appendChild(element("div", "请求时间: " + formatTime(item.created_at), "meta"));
      card.appendChild(element("div", "过期时间: " + formatTime(item.expires_at), "meta"));
      if (item.decided_at) {
        card.appendChild(element("div", "决定时间: " + formatTime(item.decided_at), "meta"));
      }
      if (item.operator) card.appendChild(element("div", "处理人: " + item.operator, "meta"));
      if (status === "pending" && !expired) {
        if (!mutable) {
          card.appendChild(element("div", "Incident 已终态，不能处理权限请求。", "meta"));
          container.appendChild(card);
          return;
        }
        var actions = element("div", undefined, "actions");
        var approveButton = element("button", "批准一次", "approval-approve");
        approveButton.type = "button";
        approveButton.addEventListener("click", function () {
          submitDshPiPermissionDecision(item.request_id, "approved");
        });
        var rejectButton = element("button", "拒绝", "danger approval-reject");
        rejectButton.type = "button";
        rejectButton.addEventListener("click", function () {
          submitDshPiPermissionDecision(item.request_id, "rejected");
        });
        actions.appendChild(approveButton);
        actions.appendChild(rejectButton);
        card.appendChild(actions);
      }
      container.appendChild(card);
    });
  }

  function loadDshPiPermissions() {
    if (!state.incidentId) return Promise.resolve();
    var pager = pagerFor("dshPiPermissions", 20);
    return apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) +
      "/dsh-pi/permission-requests?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      renderDshPiPermissions(data);
      syncIncidentDetailUrl();
    }).catch(function (error) {
      var container = byId("dsh-pi-permissions");
      if (container) {
        clearChildren(container);
        container.appendChild(element("p", "dsh-pi 权限请求加载失败: " + error.message, "empty-state"));
      }
    });
  }

  function submitDshPiPermissionMode(event) {
    event.preventDefault();
    if (!state.currentIncident || !incidentMutable(state.currentIncident)) {
      setNodeMessage(byId("dsh-pi-permission-message"), "Incident 已处于终态，不能切换权限模式。");
      return;
    }
    var select = byId("dsh-pi-permission-mode");
    if (!select) return;
    setNodeMessage(byId("dsh-pi-permission-message"), "正在切换权限模式...");
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) + "/dsh-pi/permission-mode",
      { method: "PATCH", body: { permission_mode: select.value } }
    ).then(function () {
      state.permissionModeDirty = false;
      state.permissionModeDraft = "";
      return loadIncidentPage().then(function () {
        setNodeMessage(
          byId("dsh-pi-permission-message"),
          "dsh-pi 权限模式已切换为 " + select.value + "，对下一次诊断生效。"
        );
      });
    }).catch(function (error) {
      setNodeMessage(byId("dsh-pi-permission-message"), "切换权限模式失败: " + error.message);
    });
  }

  function submitDshPiPermissionDecision(requestId, decision) {
    if (!requestId) return;
    if (!state.currentIncident || !incidentMutable(state.currentIncident)) {
      setNodeMessage(byId("dsh-pi-permission-message"), "Incident 已处于终态，不能处理权限请求。");
      return;
    }
    var actionText = decision === "approved" ? "批准一次" : "拒绝";
    setNodeMessage(byId("dsh-pi-permission-message"), "正在提交权限决策（" + actionText + "）...");
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(state.incidentId) +
      "/dsh-pi/permission-requests/" + encodeURIComponent(requestId) + "/decision",
      { method: "POST", body: { decision: decision } }
    ).then(function () {
      return loadIncidentPage().then(function () {
        setNodeMessage(
          byId("dsh-pi-permission-message"),
          "dsh-pi 权限请求已处理：" + actionText + "。"
        );
      });
    }).catch(function (error) {
      setNodeMessage(byId("dsh-pi-permission-message"), "权限决策提交失败: " + error.message);
    });
  }

  function renderDiagnosis(incident, events, approvals, view) {
    var container = byId("diagnosis-readable");
    if (!container) return;
    clearChildren(container);
    var bannerClass = "diagnosis-banner " + (view.diagnosisIsOld
      ? "is-old"
      : (view.hasDiagnosis ? "is-current" : "is-empty"));
    var banner = element("div", undefined, bannerClass);
    banner.appendChild(element("span", view.diagnosisLabel, "diagnosis-label"));
    if (view.latestDiagnosisTime !== null) {
      banner.appendChild(element(
        "span",
        "最近诊断事件：" + formatTime(new Date(view.latestDiagnosisTime).toISOString()),
        "meta"
      ));
    }
    if (view.hasGuidance && view.guidance && view.guidance.requested_at) {
      banner.appendChild(element(
        "span",
        "提示词时间：" + formatTime(view.guidance.requested_at),
        "meta"
      ));
    }
    container.appendChild(banner);
    var diagnosis = view.diagnosis;
    if (!view.hasDiagnosis || !diagnosis) {
      var waitingText = view.waitingForReanalysis
        ? "已收到你的提示词，等待 dsh-pi 重新分析；新诊断尚未返回。"
        : (view.status === "AI_ANALYZING"
          ? "dsh-pi 正在分析，等待首次诊断结果。"
          : "暂无 AI 诊断。");
      container.appendChild(element("p", waitingText, "empty-state diagnosis-empty"));
      return;
    }
    if (view.diagnosisIsOld) {
      container.appendChild(element(
        "p",
        view.waitingForReanalysis
          ? "当前展示的是输入提示前的旧结论；dsh-pi 正在按你的提示词重新分析，请等待新诊断。"
          : "当前展示的是输入提示前的旧结论；事件未返回新诊断。",
        "diagnosis-warning"
      ));
    }
    var grid = element("div", undefined, "diagnosis-grid");
    var fields = [
      ["诊断结论", diagnosis.diagnosis],
      ["建议", diagnosis.recommendation],
      ["建议动作", diagnosis.proposed_action],
      ["风险等级", diagnosis.risk_level],
      ["需要人工审批", typeof diagnosis.require_human === "boolean"
        ? (diagnosis.require_human ? "是" : "否")
        : "-"],
      ["置信度", formatConfidence(diagnosis.confidence)],
      ["推理摘要", diagnosis.reasoning_summary]
    ];
    fields.forEach(function (pair) {
      if (pair[1] === undefined || pair[1] === null || pair[1] === "") return;
      var block = element("div", undefined, "diagnosis-field");
      block.appendChild(element("strong", pair[0]));
      block.appendChild(element("span", String(pair[1])));
      grid.appendChild(block);
    });
    container.appendChild(grid);
    var evidence = Array.isArray(diagnosis.evidence) ? diagnosis.evidence : [];
    var evidenceBlock = element("div", undefined, "diagnosis-evidence-block");
    evidenceBlock.appendChild(element("strong", "证据"));
    if (evidence.length === 0) {
      evidenceBlock.appendChild(element("p", "无", "meta"));
    } else {
      var list = element("ul", undefined, "diagnosis-evidence");
      evidence.forEach(function (item) {
        var obj = asObject(item);
        if (!obj) return;
        list.appendChild(element("li", (obj.kind || "evidence") + ": " + (obj.ref || "-")));
      });
      evidenceBlock.appendChild(list);
    }
    container.appendChild(evidenceBlock);
    var proposedParams = asObject(diagnosis.proposed_params);
    if (proposedParams) {
      var paramsBlock = element("div", undefined, "diagnosis-params-block");
      paramsBlock.appendChild(element("strong", "建议参数"));
      paramsBlock.appendChild(element(
        "pre",
        JSON.stringify(proposedParams, null, 2),
        "code-block diagnosis-params"
      ));
      container.appendChild(paramsBlock);
    }
  }

  function renderHandlingForms(incident, events, view) {
    var mutable = view ? view.mutable : incidentMutable(incident);
    var forms = byId("action-forms");
    var hint = byId("handling-hint");
    var guidanceBox = byId("current-guidance");
    var latestGuidance = view ? view.guidance : asObject(incident.triage_guidance);
    if (guidanceBox) {
      if (latestGuidance && latestGuidance.guidance) {
        var stateText = view && view.guidanceState ? " —— " + view.guidanceState : "";
        guidanceBox.textContent = "你给 dsh-pi 的提示词（" +
          (latestGuidance.operator || "system") + " · " +
          formatTime(latestGuidance.requested_at) + "）：" +
          latestGuidance.guidance + stateText;
        guidanceBox.classList.remove("hidden");
        if (view) {
          guidanceBox.dataset.state = view.waitingForReanalysis
            ? "waiting"
            : (view.diagnosisAfterGuidance
              ? "answered"
              : (view.diagnosisIsOld ? "stale" : "sent"));
        }
      } else {
        guidanceBox.textContent = "";
        guidanceBox.classList.add("hidden");
        delete guidanceBox.dataset.state;
      }
    }
    var impact = byId("guidance-impact");
    if (impact) {
      impact.textContent = (view && view.guidanceImpact) ||
        buildGuidanceImpact(view || { pendingApprovals: [] });
    }
    if (forms) forms.classList.toggle("hidden", !mutable);
    if (hint) {
      if (!mutable) {
        hint.textContent = "Incident 已处于终态，不能再次确认、关闭或交给 dsh-pi。";
      } else if (view && view.pendingApprovals.length > 0) {
        hint.textContent = "发送提示词会让 dsh-pi 按新方向重新分析，并替代当前待审批方案（旧方案标记为 superseded）；发送提示词不代表批准。确认告警会记录说明并写入时间线；人工关闭必须填写关闭说明并记录到 resolution。";
      } else {
        hint.textContent = "可发送提示词让 dsh-pi 继续排查；发送提示词不代表批准任何方案。确认告警会记录说明并写入时间线；人工关闭必须填写关闭说明并记录到 resolution。";
      }
    }
  }

  function describeTimelineEvent(event, incident, view, events) {
    var type = event.event_type || "";
    var input = asObject(event.input) || {};
    var output = asObject(event.output) || {};
    var label = EVENT_LABELS[type] || type || "事件";
    var details = [];
    var eventTime = parseTimeMs(event.created_at);
    if (type === "operator_guidance") {
      var guidanceText = typeof output.guidance === "string" && output.guidance
        ? output.guidance
        : (view.guidance ? view.guidance.guidance : "");
      if (guidanceText) details.push("用户提示词：" + guidanceText);
      if (view.waitingForReanalysis) details.push("等待 dsh-pi 重新分析");
      else if (view.diagnosisAfterGuidance) details.push("dsh-pi 已按此提示返回新诊断");
    } else if (type === "ai_diagnosis_received") {
      var guidanceEvent = latestEventByType(events, "operator_guidance");
      var isOld = view.hasGuidance && (
        guidanceEvent
          ? !eventHappensAfter(event, guidanceEvent, events)
          : (view.latestGuidanceTime !== null && eventTime !== null &&
             eventTime <= view.latestGuidanceTime)
      );
      if (view.hasGuidance && isOld) label = "旧结论（输入提示前）";
      else if (view.hasGuidance) label = "Agent 新回应（已按提示重新分析）";
      else label = "Agent 诊断回应";
      if (event.id === view.latestDiagnosisEventId && view.diagnosis) {
        if (view.diagnosis.diagnosis) details.push("诊断：" + view.diagnosis.diagnosis);
        if (view.diagnosis.recommendation) details.push("建议：" + view.diagnosis.recommendation);
      }
      if (output.proposed_action) details.push("建议动作：" + output.proposed_action);
      if (output.risk_level) details.push("风险等级：" + output.risk_level);
      if (typeof output.require_human === "boolean") {
        details.push("需要人工审批：" + (output.require_human ? "是" : "否"));
      }
      if (typeof output.confidence === "number") {
        details.push("置信度：" + formatConfidence(output.confidence));
      }
    } else if (type === "status_transition" || type === "approval_approved" ||
               type === "approval_rejected" || type === "incident_closed_manually" ||
               type === "incident_resolved") {
      if (input.from || output.status) {
        details.push("状态：" + (input.from || "-") + " → " + (output.status || "-"));
      }
      if (input.reason) details.push("原因：" + input.reason);
      if (input.approved_action) details.push("动作：" + input.approved_action);
      if (input.approval_id) details.push("审批单：" + input.approval_id);
      if (type === "incident_closed_manually" && asObject(output.resolution)) {
        var resolution = output.resolution;
        if (resolution.note || resolution.summary) {
          details.push("关闭说明：" + (resolution.note || resolution.summary));
        }
      }
    } else if (type === "alert_acknowledged") {
      if (input.note) details.push("处置说明：" + input.note);
    } else if (type === "approval_requested") {
      if (input.approved_action) details.push("待审批动作：" + input.approved_action);
      if (input.approved_params_hash) details.push("参数摘要：" + input.approved_params_hash);
      if (output.expires_at) details.push("过期时间：" + formatTime(output.expires_at));
    } else if (type === "notification_action_bound") {
      if (input.approval_id) details.push("审批单：" + input.approval_id);
    } else if (type === "recovery_workflow_requested") {
      if (typeof output.triggered === "boolean") {
        details.push("恢复工作流：" + (output.triggered ? "已触发" : "未触发"));
      }
      if (output.reason) details.push("原因：" + output.reason);
    } else if (type === "health_check_passed" || type === "health_check_failed") {
      if (typeof output.passed === "boolean") {
        details.push("健康检查：" + (output.passed ? "通过" : "失败"));
      }
    } else if (type === "dsh_pi_permission_mode_changed") {
      if (output.permission_mode) {
        details.push("权限模式：" + (input.previous_mode || "-") + " → " + output.permission_mode);
      }
    } else if (type === "dsh_pi_permission_requested") {
      if (input.tool_name) details.push("工具：" + input.tool_name);
      if (output.reason) details.push("原因：" + output.reason);
      if (output.expires_at) details.push("过期时间：" + formatTime(output.expires_at));
    } else if (type === "dsh_pi_permission_decided") {
      if (input.tool_name) details.push("工具：" + input.tool_name);
      if (output.status) details.push("结果：" + (DSH_PI_PERMISSION_STATUS_LABELS[output.status] || output.status));
      if (output.operator) details.push("处理人：" + output.operator);
    }
    return { label: label, details: details };
  }

  function renderTimeline(incident, events, view) {
    var timeline = byId("timeline");
    if (!timeline) return;
    clearChildren(timeline);
    if (!Array.isArray(events) || events.length === 0) {
      timeline.appendChild(element("li", "暂无时间线事件", "timeline-empty"));
      return;
    }
    events.forEach(function (event) {
      if (!event) return;
      var info = describeTimelineEvent(event, incident, view, events);
      var item = element("li", undefined, "timeline-event");
      if (event.event_type === "operator_guidance") item.classList.add("is-guidance");
      if (event.event_type === "ai_diagnosis_received") item.classList.add("is-agent");
      item.appendChild(element(
        "div",
        info.label + " · " + (event.event_type || "event"),
        "timeline-title"
      ));
      var meta = formatTime(event.created_at) + " · " + (event.operator || "-");
      if (event.stage) meta += " · " + event.stage;
      item.appendChild(element("div", meta, "meta"));
      if (event.request_id) item.appendChild(element("div", "request: " + event.request_id, "meta"));
      info.details.forEach(function (line) {
        item.appendChild(element("div", line, "timeline-detail"));
      });
      timeline.appendChild(item);
    });
  }

  function renderIncidentDetail(incident, events, approvals, jobLogs, permissions) {
    var eventList = Array.isArray(events) ? events : [];
    var approvalList = Array.isArray(approvals) ? approvals : [];
    var view = deriveIncidentView(incident, eventList, approvalList);
    state.currentIncident = incident;
    state.currentEvents = eventList;
    state.currentApprovals = approvalList;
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
    renderNextStep(incident, view);
    renderIncidentActions(incident);
    renderApprovals(incident, approvalList, view);
    renderDshPiPermissionMode(incident);
    renderDshPiPermissions(permissions || { items: [], total: 0 });
    renderDiagnosis(incident, eventList, approvalList, view);
    renderHandlingForms(incident, eventList, view);
    renderTimeline(incident, eventList, view);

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

  function syncIncidentDetailUrl() {
    if (PAGE !== "incident" || !state.incidentId) return;
    var params = new URLSearchParams(window.location.search);
    params.delete("_scroll");
    params.delete("permission_offset");
    var offset = pagerFor("dshPiPermissions", 20).offset;
    if (offset > 0) params.set("permission_offset", String(offset));
    var query = params.toString();
    var next = window.location.pathname + (query ? "?" + query : "");
    if (next !== currentPageLocation()) {
      replaceHistoryUrl(next, { path: next, scrollY: currentScrollY() });
    }
  }

  function loadIncidentPage() {
    var incidentId = state.incidentId;
    if (!incidentId) {
      setMessage("缺少 Incident ID。", "detail-message");
      return Promise.resolve();
    }
    setMessage("加载中...", "detail-message");
    var permissionPager = pagerFor("dshPiPermissions", 20);
    return Promise.all([
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId)),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/timeline"),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/approvals"),
      apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/job-logs"),
      apiRequest(
        "/api/v1/incidents/" + encodeURIComponent(incidentId) +
        "/dsh-pi/permission-requests?limit=" + encodeURIComponent(String(permissionPager.limit)) +
        "&offset=" + encodeURIComponent(String(permissionPager.offset))
      )
    ]).then(function (results) {
      renderIncidentDetail(
        results[0],
        results[1].events || [],
        results[2].approvals || [],
        results[3].items || [],
        results[4] || { items: [], total: 0 }
      );
      syncIncidentDetailUrl();
      setNodeMessage(byId("detail-message"), "");
    }).catch(function (error) {
      var nextStepStatus = byId("detail-next-step-status");
      if (nextStepStatus) nextStepStatus.textContent = "加载失败";
      var nextStepText = byId("detail-next-step-text");
      if (nextStepText) nextStepText.textContent = "读取 Incident 详情失败: " + error.message;
      var diagnosisSummary = byId("detail-diagnosis-summary");
      if (diagnosisSummary) diagnosisSummary.textContent = "";
      setMessage("读取 Incident 详情失败: " + error.message, "detail-message");
    });
  }

  function submitAckForm(event) {
    event.preventDefault();
    var operator = currentOperator();
    if (!operator) return;
    if (!incidentMutable(state.currentIncident)) {
      setMessage("Incident 已处于终态，不能确认告警。", "detail-message");
      return;
    }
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
      return loadIncidentPage().then(function () {
        setMessage("告警已确认，已记录到时间线。", "detail-message");
      });
    }).catch(function (error) {
      setMessage("确认失败: " + error.message, "detail-message");
    });
  }

  function setGuidanceSubmitting(submitting) {
    state.guidanceSubmitting = Boolean(submitting);
    var form = byId("guidance-form");
    var button = form ? form.querySelector('button[type="submit"]') : null;
    if (button) {
      button.disabled = Boolean(submitting);
      button.setAttribute("aria-busy", submitting ? "true" : "false");
    }
    if (form) form.dataset.submitting = submitting ? "true" : "false";
  }

  function submitGuidanceForm(event) {
    event.preventDefault();
    if (state.guidanceSubmitting) return;
    var operator = currentOperator();
    if (!operator) return;
    if (!incidentMutable(state.currentIncident)) {
      setMessage("Incident 已处于终态，不能发送提示词。", "detail-message");
      return;
    }
    var noteNode = byId("guidance-note");
    var rawGuidance = noteNode.value;
    var guidance = rawGuidance.trim();
    if (!guidance) {
      setMessage("请填写交给 dsh-pi 的提示词。", "detail-message");
      noteNode.focus();
      return;
    }
    var preView = deriveIncidentView(
      state.currentIncident,
      state.currentEvents,
      state.currentApprovals
    );
    var hadPendingApproval = preView.pendingApprovals.length > 0;
    setGuidanceSubmitting(true);
    setMessage("正在提交提示词...", "detail-message");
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
      return loadIncidentPage().then(function () {
        if (noteNode.value === rawGuidance) noteNode.value = "";
        setGuidanceSubmitting(false);
        setMessage(
          hadPendingApproval
            ? "已交给 dsh-pi，等待重新分析；旧待审批方案已标记为 superseded（发送提示词不代表批准）。"
            : "已交给 dsh-pi，等待重新分析（发送提示词不代表批准）。",
          "detail-message"
        );
      });
    }).catch(function (error) {
      setGuidanceSubmitting(false);
      setMessage("提交提示词失败: " + error.message, "detail-message");
    });
  }

  function submitManualCloseForm(event) {
    event.preventDefault();
    var operator = currentOperator();
    if (!operator) return;
    if (!incidentMutable(state.currentIncident)) {
      setMessage("Incident 已处于终态，不能人工关闭。", "detail-message");
      return;
    }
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
      return loadIncidentPage().then(function () {
        setMessage("Incident 已人工关闭，关闭说明已记录到 resolution。", "detail-message");
      });
    }).catch(function (error) {
      setMessage("人工关闭失败: " + error.message, "detail-message");
    });
  }

  function submitDecision(incidentId, approval, decision) {
    var operator = currentOperator();
    if (!operator) return;
    if (!incidentMutable(state.currentIncident)) {
      setMessage("Incident 已处于终态，不能审批。", "detail-message");
      return;
    }
    var payload = {
      approval_id: approval.approval_id,
      approved_action: approval.approved_action,
      approved_params_hash: approval.approved_params_hash,
      operator: operator
    };
    if (decision === "reject") payload.reason = "rejected from Incident Dashboard";
    setMessage(decision === "approve" ? "正在提交批准..." : "正在提交拒绝...", "detail-message");
    apiRequest(
      "/api/v1/incidents/" + encodeURIComponent(incidentId) + "/" + decision,
      { method: "POST", body: payload }
    ).then(function () {
      return loadIncidentPage().then(function () {
        setMessage(
          decision === "approve"
            ? "审批已提交（批准）：方案已批准，修复 Job 已创建。"
            : "审批已提交（拒绝）：方案已拒绝，事件已升级人工。",
          "detail-message"
        );
      });
    }).catch(function (error) {
      setMessage("审批提交失败: " + error.message, "detail-message");
    });
  }

  function initIncidentPage() {
    state.incidentId = incidentIdFromLocation();
    state.incidentListFrom = incidentListContextFromLocation();
    pagerFor("dshPiPermissions", 20).offset = queryOffset("permission_offset");
    var backLink = document.querySelector("nav.page-toolbar a.back-link");
    if (backLink && state.incidentListFrom) {
      backLink.href = state.incidentListFrom;
      backLink.textContent = state.incidentListFrom.indexOf("/dashboard/incidents/list/") === 0
        ? "← 返回故障事件列表"
        : "← 返回上一页";
    } else {
      bindBackLinkMemory(backLink, "/dashboard/incidents/list/");
    }
    byId("guidance-form").addEventListener("submit", submitGuidanceForm);
    byId("ack-form").addEventListener("submit", submitAckForm);
    byId("close-form").addEventListener("submit", submitManualCloseForm);
    var permissionModeForm = byId("dsh-pi-permission-mode-form");
    if (permissionModeForm) {
      permissionModeForm.addEventListener("submit", submitDshPiPermissionMode);
    }
    var permissionModeSelect = byId("dsh-pi-permission-mode");
    if (permissionModeSelect) {
      permissionModeSelect.addEventListener("change", function () {
        var serverMode = (state.currentIncident && state.currentIncident.dsh_pi_permission_mode) || "workspace-write";
        state.permissionModeDraft = permissionModeSelect.value;
        state.permissionModeDirty = permissionModeSelect.value !== serverMode;
      });
    }
    var guidanceJump = byId("next-step-guidance-button");
    if (guidanceJump) guidanceJump.addEventListener("click", focusGuidanceInput);
    var approvalJump = byId("next-step-approval-button");
    if (approvalJump) approvalJump.addEventListener("click", focusApprovalDecision);
    window.AIOPS_PAGE_REFRESH = loadIncidentPage;
    return loadIncidentPage();
  }

  // ---------------------------------------------------------------- machines list

  var MACHINE_STATUS_LABELS = {
    online: "在线",
    offline: "离线",
    registered: "已登记未心跳",
    disabled: "已禁用"
  };

  function machineAttentionReasons(machine) {
    var reasons = [];
    var inventory = machine && machine.latest_inventory ? machine.latest_inventory : null;
    if (!machine) return reasons;
    if (machine.status === "offline") {
      reasons.push({ text: "离线", section: "", weight: 60 });
    } else if (machine.status === "disabled") {
      reasons.push({ text: "已禁用", section: "", weight: 55 });
    } else if (machine.status === "registered") {
      reasons.push({ text: "已登记未心跳", section: "", weight: 50 });
    }
    if (!inventory) {
      reasons.push({ text: "未上报盘点", section: "scripts", weight: 40 });
      return reasons;
    }
    if (inventory.ok === false) {
      reasons.push({ text: "盘点需关注", section: "scripts", weight: 30 });
    }
    if (inventory.runtime_ok === false) {
      reasons.push({
        text: "Runtime 未覆盖 " + stringValue(inventory.runtime_uncovered_count) + " 条",
        section: "runtime",
        weight: 35
      });
    }
    if (inventory.secret_ok === false) {
      reasons.push({
        text: "凭据发现 " + stringValue(inventory.secret_findings_count) + " 条",
        section: "secrets",
        weight: 35
      });
    }
    if (Number(inventory.unreadable_count || 0) > 0) {
      reasons.push({
        text: "不可读文件 " + String(inventory.unreadable_count) + " 个",
        section: "notes",
        weight: 20
      });
    }
    return reasons;
  }

  function machineAttentionScore(machine) {
    return machineAttentionReasons(machine).reduce(function (total, item) {
      return total + Number(item.weight || 0);
    }, 0);
  }

  function machineQuickMeta(machine) {
    var parts = [];
    if (machine.name && machine.name !== machine.machine_id) parts.push(machine.name);
    parts.push(MACHINE_STATUS_LABELS[machine.status] || machine.status || "-");
    parts.push(machine.environment || "-");
    parts.push(machine.transport || "-");
    parts.push("心跳 " + formatTime(machine.last_seen_at));
    return parts.join(" · ");
  }

  function machineQuickMatches(machine, query, attentionOnly) {
    if (attentionOnly && machineAttentionScore(machine) <= 0) return false;
    if (!query) return true;
    var haystack = [
      machine.machine_id,
      machine.name,
      machine.address,
      machine.environment,
      machine.transport,
      machine.status,
      (machine.tags || []).join(" "),
      (machine.aliases || []).join(" ")
    ].filter(function (part) { return Boolean(part); }).join(" ").toLowerCase();
    return haystack.indexOf(query) >= 0;
  }

  function restoreMachinesEntryStateFromLocation() {
    var search = byId("machines-quick-search");
    if (search) search.value = queryText("q");
    var attention = byId("machines-quick-attention-only");
    if (attention) attention.checked = queryText("attention") === "1";
  }

  function syncMachinesEntryUrl() {
    if (PAGE !== "machines") return;
    var values = {};
    var search = byId("machines-quick-search");
    if (search) {
      var query = trimmedValueOf(search);
      if (query) values.q = query;
    }
    var attention = byId("machines-quick-attention-only");
    if (attention && attention.checked) values.attention = "1";
    syncQueryState(values);
  }

  function renderMachinesQuickList() {
    var container = byId("machines-quick-list");
    if (!container) return;
    clearChildren(container);
    var items = state.machinesQuickItems || [];
    var total = Number(state.machinesQuickTotal || items.length);
    var searchNode = byId("machines-quick-search");
    var attentionNode = byId("machines-quick-attention-only");
    var clearButton = byId("machines-quick-clear");
    var query = searchNode ? searchNode.value.trim().toLowerCase() : "";
    var attentionOnly = Boolean(attentionNode && attentionNode.checked);
    var filtersActive = Boolean(query || attentionOnly);
    if (clearButton) clearButton.classList.toggle("hidden", !filtersActive);
    syncMachinesEntryUrl();
    if (!total) {
      var empty = element("div", undefined, "machine-quick-empty");
      empty.appendChild(element(
        "p",
        "暂无机器。注册本机或 SSH 机器后，即可在这里直接进入单机详情。",
        "empty-state"
      ));
      var registerLink = element("a", "前往机器列表注册 →", "button-link");
      registerLink.href = "/dashboard/machines/list/";
      empty.appendChild(registerLink);
      container.appendChild(empty);
      setMessage("", "machines-quick-message");
      return;
    }
    var ranked = items.filter(function (machine) {
      return machineQuickMatches(machine, query, attentionOnly);
    }).map(function (machine) {
      return {
        machine: machine,
        reasons: machineAttentionReasons(machine),
        score: machineAttentionScore(machine)
      };
    }).sort(function (left, right) {
      if (right.score !== left.score) return right.score - left.score;
      return String(left.machine.machine_id || "").localeCompare(String(right.machine.machine_id || ""));
    });
    if (!ranked.length) {
      var noResults = element("div", undefined, "machine-quick-empty");
      noResults.appendChild(element(
        "p",
        "没有匹配的机器，请调整搜索条件或取消“仅看需关注”。",
        "empty-state"
      ));
      container.appendChild(noResults);
      setMessage("筛选结果 0 台", "machines-quick-message");
      return;
    }
    var limit = 6;
    var visible = ranked.slice(0, limit);
    visible.forEach(function (entry) {
      var machine = entry.machine;
      var href = "/dashboard/machines/" + encodeURIComponent(machine.machine_id || "");
      var card = element(
        "a",
        undefined,
        "machine-quick-card" + (entry.score > 0 ? " is-attention" : "")
      );
      card.href = href;
      card.dataset.machineId = machine.machine_id || "";
      card.setAttribute("aria-label", "查看机器 " + (machine.machine_id || "") + " 详情");
      var head = element("div", undefined, "machine-quick-head");
      head.appendChild(element("span", machine.machine_id || "-", "machine-quick-id"));
      head.appendChild(badge(machine.status || "unknown", normalizeClass(machine.status)));
      card.appendChild(head);
      card.appendChild(element("span", machine.name || machine.machine_id || "-", "machine-quick-name"));
      card.appendChild(element("span", machineQuickMeta(machine), "machine-quick-meta"));
      var issueText = entry.reasons.length
        ? entry.reasons.slice(0, 2).map(function (item) { return item.text; }).join(" · ")
        : "未发现异常";
      card.appendChild(element(
        "span",
        issueText,
        "machine-quick-issues" + (entry.score > 0 ? " is-attention" : "")
      ));
      card.appendChild(element("span", "查看详情 →", "machine-quick-cta"));
      container.appendChild(card);
    });
    if (ranked.length > visible.length) {
      container.appendChild(element(
        "p",
        "筛选结果 " + ranked.length + " 台，当前显示最需关注的 " + visible.length + " 台。",
        "overview-card-caption machine-quick-more"
      ));
    }
    setMessage(
      "显示 " + ranked.length + " / 共 " + total + " 台机器 · 点击任意卡片进入单机详情",
      "machines-quick-message"
    );
  }

  function loadMachinesQuickList() {
    var container = byId("machines-quick-list");
    if (!container) return Promise.resolve();
    setMessage("加载中...", "machines-quick-message");
    return apiRequest("/api/v1/machines?limit=200&offset=0").then(function (data) {
      var items = Array.isArray(data.items) ? data.items : [];
      var total = Number(data.total || items.length);
      state.machinesQuickItems = items;
      state.machinesQuickTotal = total;
      renderMachinesQuickList();
    }).catch(function (error) {
      clearChildren(container);
      setMessage("机器快捷入口加载失败: " + error.message, "machines-quick-message");
    });
  }

  function machineListFilterValues() {
    return {
      q: byId("machine-filter-q") ? byId("machine-filter-q").value.trim() : "",
      status: byId("machine-filter-status") ? byId("machine-filter-status").value : "",
      environment: byId("machine-filter-environment")
        ? byId("machine-filter-environment").value.trim()
        : "",
      transport: byId("machine-filter-transport")
        ? byId("machine-filter-transport").value
        : ""
    };
  }

  function machineListFiltersActive() {
    var values = machineListFilterValues();
    return Boolean(values.q || values.status || values.environment || values.transport);
  }

  function resetMachineListFilterFields() {
    ["machine-filter-q", "machine-filter-status", "machine-filter-environment", "machine-filter-transport"]
      .forEach(function (id) {
        var node = byId(id);
        if (node) node.value = "";
      });
  }

  function restoreMachineListStateFromLocation() {
    var params = new URLSearchParams(window.location.search);
    var mapping = [
      ["q", "machine-filter-q"],
      ["status", "machine-filter-status"],
      ["environment", "machine-filter-environment"],
      ["transport", "machine-filter-transport"]
    ];
    mapping.forEach(function (pair) {
      var node = byId(pair[1]);
      if (node) node.value = params.get(pair[0]) || "";
    });
    var offset = parseInt(params.get("offset") || "0", 10);
    pagerFor("machines", 20).offset = Number.isFinite(offset) && offset > 0 ? offset : 0;
  }

  function buildMachineListQuery() {
    var pager = pagerFor("machines", 20);
    var values = machineListFilterValues();
    var params = new URLSearchParams();
    Object.keys(values).forEach(function (key) {
      if (values[key]) params.set(key, values[key]);
    });
    params.set("limit", String(pager.limit));
    params.set("offset", String(pager.offset));
    return params.toString();
  }

  function syncMachineListUrl() {
    var pager = pagerFor("machines", 20);
    var values = machineListFilterValues();
    if (pager.offset > 0) values.offset = String(pager.offset);
    syncQueryState(values);
  }

  function renderMachines() {
    var tbody = byId("machine-rows");
    clearChildren(tbody);
    if (state.machines.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element(
        "td",
        machineListFiltersActive() ? "没有匹配的机器，请调整或清除筛选条件" : "暂无机器",
        "empty-cell"
      );
      emptyCell.colSpan = 8;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.machines.forEach(function (machine) {
      var row = element("tr");
      row.className = "clickable";
      row.dataset.machineId = machine.machine_id;
      var listUrl = window.location.pathname + window.location.search;
      var href = "/dashboard/machines/" + encodeURIComponent(machine.machine_id);
      if (machineListFiltersActive() || pagerFor("machines", 20).offset > 0) {
        href += "?from=" + encodeURIComponent(listUrl);
      }
      var machineIdCell = element("td", undefined, "cell-id");
      var machineIdLink = rowLink(machine.machine_id, href);
      bindDetailNavigation(machineIdLink, href);
      machineIdCell.appendChild(machineIdLink);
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
      var actionCell = element("td", undefined, "cell-actions");
      var detailLink = element("a", "查看详情 →", "table-action-link");
      detailLink.href = href;
      detailLink.setAttribute("aria-label", "查看机器 " + (machine.machine_id || "") + " 详情");
      bindDetailNavigation(detailLink, href);
      actionCell.appendChild(detailLink);
      row.appendChild(actionCell);
      row.addEventListener("click", function (event) {
        if (event.target.closest("a,button")) return;
        navigateToDetail(href);
      });
      tbody.appendChild(row);
    });
  }

  function loadMachines() {
    var pager = pagerFor("machines", 20);
    setMessage("加载中...", "machine-message");
    return apiRequest(
      "/api/v1/machines?" + buildMachineListQuery()
    ).then(function (data) {
      state.machines = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.machines.length);
      syncMachineListUrl();
      renderMachines();
      renderPager("machine-pagination", pager, loadMachines);
      setMessage("共 " + pager.total + " 台机器 · 点击机器 ID 或“查看详情”进入单机详情", "machine-message");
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
      pagerFor("machines", 20).offset = 0;
      resetMachineListFilterFields();
      return loadMachines();
    }).catch(function (error) {
      setMessage("机器注册失败: " + error.message, "machine-message");
    });
  }

  function initMachinesPage() {
    byId("machine-form").addEventListener("submit", registerMachine);
    restoreMachineListStateFromLocation();
    var filters = byId("machine-list-filters");
    if (filters) {
      filters.addEventListener("submit", function (event) {
        event.preventDefault();
        pagerFor("machines", 20).offset = 0;
        loadMachines();
      });
    }
    var clearFilters = byId("machine-filter-clear");
    if (clearFilters) {
      clearFilters.addEventListener("click", function () {
        resetMachineListFilterFields();
        pagerFor("machines", 20).offset = 0;
        loadMachines();
        var search = byId("machine-filter-q");
        if (search) search.focus();
      });
    }
    byId("refresh-machines").addEventListener("click", loadMachines);
    window.AIOPS_PAGE_REFRESH = loadMachines;
    return loadMachines();
  }

  function loadMachinesSummary() {
    setMessage("加载中...", "machines-summary-message");
    return apiRequest("/api/v1/dashboard/machines/summary").then(function (data) {
      setOverviewMetric(
        "machines-kpi-total",
        stringValue(data.total),
        "启用 " + stringValue(data.enabled) + " · 禁用 " + stringValue(data.disabled)
      );
      setOverviewMetric(
        "machines-kpi-online",
        stringValue(data.online),
        "离线 " + stringValue(data.offline) + " · 已登记未心跳 " + stringValue(data.registered)
      );
      setOverviewMetric(
        "machines-kpi-inventory",
        stringValue(data.inventory_ok),
        "需关注 " + stringValue(data.inventory_attention) + " · 未上报 " + stringValue(data.inventory_missing)
      );
      setOverviewMetric(
        "machines-kpi-runtime",
        stringValue(data.runtime_ok),
        "异常 " + stringValue(data.runtime_attention) +
          " · 未知 " + stringValue(data.runtime_unknown) +
          " · 凭据发现 " + stringValue(data.secret_findings_total)
      );
      var byStatus = data.by_status || {};
      renderOverviewBars("machines-chart-status", [
        { label: "online", count: Number(byStatus.online || 0), tone: "success" },
        { label: "offline", count: Number(byStatus.offline || 0), tone: "danger" },
        { label: "registered", count: Number(byStatus.registered || 0), tone: "muted" },
        { label: "disabled", count: Number(byStatus.disabled || 0), tone: "muted" }
      ]);
      renderOverviewBars(
        "machines-chart-environment",
        keyCountEntries(data.by_environment || {})
      );
      renderOverviewBars("machines-chart-health", [
        { label: "盘点正常", count: Number(data.inventory_ok || 0), tone: "success" },
        { label: "盘点需关注", count: Number(data.inventory_attention || 0), tone: "warning" },
        { label: "未上报盘点", count: Number(data.inventory_missing || 0), tone: "muted" },
        { label: "Runtime 正常", count: Number(data.runtime_ok || 0), tone: "success" },
        { label: "Runtime 异常", count: Number(data.runtime_attention || 0), tone: "danger" },
        { label: "Runtime 未知", count: Number(data.runtime_unknown || 0), tone: "muted" }
      ]);
      var resources = data.resources || {};
      var kpiPercent = function (value) {
        return value === null || value === undefined ? "-" : Number(value).toFixed(1) + "%";
      };
      setOverviewMetric(
        "machines-kpi-cpu",
        kpiPercent(resources.avg_cpu_usage_percent),
        "最高 " + kpiPercent(resources.max_cpu_usage_percent) +
          " · 已采集 " + stringValue(resources.machines_reporting) +
          " / 陈旧 " + stringValue(resources.machines_stale)
      );
      setOverviewMetric(
        "machines-kpi-memory",
        kpiPercent(resources.avg_memory_usage_percent) + " / " + kpiPercent(resources.avg_disk_usage_percent),
        "内存最高 " + kpiPercent(resources.max_memory_usage_percent) +
          " · 磁盘最高 " + kpiPercent(resources.max_disk_usage_percent)
      );
      setOverviewMetric(
        "machines-kpi-gpu",
        resources.gpu_total ? kpiPercent(resources.gpu_avg_utilization_percent) : "无 GPU",
        "GPU " + stringValue(resources.gpu_total) +
          " · 显存 " + kpiPercent(resources.gpu_avg_memory_usage_percent)
      );
      var perMachine = Array.isArray(resources.per_machine) ? resources.per_machine : [];
      renderOverviewBars(
        "machines-chart-resources-cpu",
        perMachine.map(function (item) {
          var value = item.cpu_usage_percent === null || item.cpu_usage_percent === undefined
            ? 0
            : Number(item.cpu_usage_percent);
          return {
            label: item.machine_id + " · CPU " + value.toFixed(1) + "%",
            count: Math.round(value),
            tone: value >= 90 ? "danger" : (value >= 70 ? "warning" : "success")
          };
        })
      );
      var resourceEntries = [];
      perMachine.forEach(function (item) {
        if (item.memory_usage_percent !== null && item.memory_usage_percent !== undefined) {
          resourceEntries.push({
            label: item.machine_id + " · 内存",
            count: Math.round(Number(item.memory_usage_percent)),
            tone: Number(item.memory_usage_percent) >= 90 ? "danger" : "success"
          });
        }
        if (item.disk_usage_percent !== null && item.disk_usage_percent !== undefined) {
          resourceEntries.push({
            label: item.machine_id + " · 磁盘",
            count: Math.round(Number(item.disk_usage_percent)),
            tone: Number(item.disk_usage_percent) >= 90 ? "danger" : "success"
          });
        }
        if (item.gpu_count && item.gpu_avg_utilization_percent !== null && item.gpu_avg_utilization_percent !== undefined) {
          resourceEntries.push({
            label: item.machine_id + " · GPU",
            count: Math.round(Number(item.gpu_avg_utilization_percent)),
            tone: Number(item.gpu_avg_utilization_percent) >= 90 ? "danger" : "warning"
          });
        }
      });
      renderOverviewBars("machines-chart-resources-other", resourceEntries);
      setMessage("已更新 · " + formatTime(data.generated_at), "machines-summary-message");
    }).catch(function (error) {
      setMessage("机器概览加载失败: " + error.message, "machines-summary-message");
    });
  }

  function initMachinesEntryPage() {
    restoreMachinesEntryStateFromLocation();
    var refresh = byId("refresh-machines-summary");
    var search = byId("machines-quick-search");
    var attentionOnly = byId("machines-quick-attention-only");
    var clear = byId("machines-quick-clear");
    if (search) search.addEventListener("input", renderMachinesQuickList);
    if (attentionOnly) attentionOnly.addEventListener("change", renderMachinesQuickList);
    if (clear) {
      clear.addEventListener("click", function () {
        if (search) search.value = "";
        if (attentionOnly) attentionOnly.checked = false;
        renderMachinesQuickList();
        if (search) search.focus();
      });
    }
    var loadAll = function () {
      return Promise.all([loadMachinesSummary(), loadMachinesQuickList()]);
    };
    if (refresh) refresh.addEventListener("click", loadAll);
    window.AIOPS_PAGE_REFRESH = loadAll;
    return loadAll();
  }

  // ---------------------------------------------------------------- machine detail

  var MACHINE_DETAIL_SECTIONS = ["overview", "scripts", "runtime", "secrets", "notes", "history", "resources", "actions"];
  var MACHINE_SECTION_FILTERS = [
    { query: "scripts_status", id: "machine-filter-status" },
    { query: "scripts_category", id: "machine-filter-category" },
    { query: "scripts_q", id: "machine-filter-q" }
  ];
  var MACHINE_SECTION_PAGERS = [
    { query: "scripts_offset", pager: "machineScripts", limit: 25 },
    { query: "runtime_offset", pager: "machineRuntime", limit: 20 },
    { query: "secrets_offset", pager: "machineSecret", limit: 20 },
    { query: "secret_unreadable_offset", pager: "machineSecretUnreadable", limit: 20 },
    { query: "notes_offset", pager: "machineUnreadable", limit: 20 },
    { query: "duplicates_offset", pager: "machineDuplicateGroups", limit: 20 },
    { query: "history_offset", pager: "machineHistory", limit: 20 },
    { query: "resources_offset", pager: "machineResources", limit: 20 },
    { query: "actions_offset", pager: "machineActions", limit: 20 }
  ];
  var MACHINE_SECTION_QUERY_KEYS = MACHINE_SECTION_FILTERS.map(function (pair) {
    return pair.query;
  }).concat(MACHINE_SECTION_PAGERS.map(function (pair) {
    return pair.query;
  })).concat(["diff_snapshot"]);
  var machineDiffRequestSeq = 0;

  function machineLocationFromLocation() {
    var match = window.location.pathname.match(/\/dashboard\/machines\/([^/]+)(?:\/([^/]+))?\/?$/);
    if (!match) return { machineId: "", section: "overview" };
    var section = match[2] ? safeDecode(match[2]) : "overview";
    if (MACHINE_DETAIL_SECTIONS.indexOf(section) < 0) section = "overview";
    return { machineId: safeDecode(match[1]), section: section };
  }

  function machineIdFromLocation() {
    return machineLocationFromLocation().machineId;
  }

  function machineListContextFromLocation() {
    var from = new URLSearchParams(window.location.search).get("from") || "";
    return validDashboardFrom(from) ? from : "";
  }

  function machineSectionOffsetParam(value) {
    var number = parseInt(value || "0", 10);
    return Number.isFinite(number) && number > 0 ? number : 0;
  }

  function machineSectionQueryValues(section) {
    var targetSection = section || state.machineSection;
    var values = {};
    MACHINE_SECTION_FILTERS.forEach(function (pair) {
      var node = byId(pair.id);
      if (!node) return;
      var value = trimmedValueOf(node);
      if (value) values[pair.query] = value;
    });
    MACHINE_SECTION_PAGERS.forEach(function (pair) {
      var pager = state.pagers[pair.pager];
      var offset = pager ? Number(pager.offset || 0) : 0;
      if (offset > 0) values[pair.query] = String(offset);
    });
    if (targetSection === "history" && state.machineDiffSnapshot) {
      values.diff_snapshot = state.machineDiffSnapshot;
    }
    return values;
  }

  function restoreMachineSectionStateFromLocation() {
    var params = new URLSearchParams(window.location.search);
    MACHINE_SECTION_FILTERS.forEach(function (pair) {
      var node = byId(pair.id);
      if (node) node.value = params.get(pair.query) || "";
    });
    MACHINE_SECTION_PAGERS.forEach(function (pair) {
      pagerFor(pair.pager, pair.limit).offset = machineSectionOffsetParam(params.get(pair.query));
    });
    state.machineDiffSnapshot = params.get("diff_snapshot") || "";
  }

  function machineDetailQueryParams(section) {
    var params = new URLSearchParams(window.location.search);
    params.delete("_scroll");
    MACHINE_SECTION_QUERY_KEYS.forEach(function (key) {
      params.delete(key);
    });
    if (state.machineListFrom) params.set("from", state.machineListFrom);
    else params.delete("from");
    var values = machineSectionQueryValues(section);
    Object.keys(values).forEach(function (key) {
      params.set(key, values[key]);
    });
    return params;
  }

  function syncMachineDetailUrl() {
    if (PAGE !== "machine" || !state.machineId) return;
    var query = machineDetailQueryParams().toString();
    var next = window.location.pathname + (query ? "?" + query : "");
    if (next !== currentPageLocation()) {
      replaceHistoryUrl(next, { path: next, scrollY: currentScrollY() });
    }
    configureMachineSectionNav();
  }

  function machineSectionHref(section) {
    var base = "/dashboard/machines/" + encodeURIComponent(state.machineId || "");
    var href = section === "overview" ? base : base + "/" + section;
    var query = machineDetailQueryParams(section).toString();
    return href + (query ? "?" + query : "");
  }

  function configureMachineSectionNav() {
    var nav = byId("machine-detail-nav");
    if (!nav || !state.machineId) return;
    var links = nav.querySelectorAll(".section-link");
    for (var index = 0; index < links.length; index += 1) {
      var link = links[index];
      var section = link.dataset.machineSection;
      link.href = machineSectionHref(section);
      var active = section === state.machineSection;
      link.classList.toggle("is-active", active);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    }
  }

  function buildMachineSectionMeta(machine) {
    var inventory = machine && machine.latest_inventory ? machine.latest_inventory : null;
    var counts = inventory && inventory.counts ? inventory.counts : {};
    var hasInventory = Boolean(inventory);
    var scriptTotal = hasInventory ? Number(counts.scanned || 0) : null;
    var runtimeCount = inventory &&
      inventory.runtime_uncovered_count !== null &&
      inventory.runtime_uncovered_count !== undefined
      ? Number(inventory.runtime_uncovered_count)
      : null;
    var secretCount = inventory &&
      inventory.secret_findings_count !== null &&
      inventory.secret_findings_count !== undefined
      ? Number(inventory.secret_findings_count)
      : null;
    var unreadableCount = hasInventory ? Number(inventory.unreadable_count || 0) : null;
    var duplicateGroups = hasInventory
      ? Number(
        counts.duplicate_groups !== undefined && counts.duplicate_groups !== null
          ? counts.duplicate_groups
          : (counts.duplicate_group_count || 0)
      )
      : null;
    var actionCount = inventory &&
      inventory.action_catalog_count !== null &&
      inventory.action_catalog_count !== undefined
      ? Number(inventory.action_catalog_count)
      : null;
    var notesCount = hasInventory ? Number(unreadableCount || 0) + Number(duplicateGroups || 0) : null;
    var runtimeKnown = hasInventory &&
      inventory.runtime_ok !== null &&
      inventory.runtime_ok !== undefined;
    var secretKnown = hasInventory &&
      inventory.secret_ok !== null &&
      inventory.secret_ok !== undefined;
    return [
      {
        section: "scripts",
        title: "脚本盘点",
        statusText: hasInventory ? "已上报" : "未上报",
        tone: hasInventory ? "ok" : "unknown",
        summary: hasInventory
          ? "共 " + scriptTotal + " 条脚本 · managed " + Number(counts.managed || 0) +
            " · ignored " + Number(counts.ignored || 0) +
            " · duplicate " + Number(counts.duplicate || 0)
          : "尚未收到脚本盘点上报",
        navCount: hasInventory ? scriptTotal : null
      },
      {
        section: "runtime",
        title: "Runtime 未覆盖",
        statusText: runtimeKnown ? (inventory.runtime_ok ? "一致" : "异常") : "未上报",
        tone: runtimeKnown ? (inventory.runtime_ok ? "ok" : "attention") : "unknown",
        summary: runtimeKnown
          ? (inventory.runtime_ok
            ? "无未覆盖的 systemd/cron 脚本引用"
            : "共 " + Number(runtimeCount || 0) + " 条未覆盖引用")
          : "Runtime 绑定审计尚未上报",
        navCount: runtimeCount
      },
      {
        section: "secrets",
        title: "凭据扫描",
        statusText: secretKnown ? (inventory.secret_ok ? "无发现" : "发现 " + Number(secretCount || 0) + " 条") : "未执行",
        tone: secretKnown ? (inventory.secret_ok ? "ok" : "attention") : "unknown",
        summary: secretKnown
          ? (inventory.secret_ok
            ? "未发现内联凭据"
            : "发现 " + Number(secretCount || 0) + " 条脱敏凭据")
          : "尚未执行脱敏凭据扫描",
        navCount: secretCount
      },
      {
        section: "notes",
        title: "不可读与重复组",
        statusText: !hasInventory ? "未上报" : (notesCount > 0 ? "需关注 " + notesCount + " 项" : "无异常"),
        tone: !hasInventory ? "unknown" : (notesCount > 0 ? "attention" : "ok"),
        summary: hasInventory
          ? "不可读文件 " + Number(unreadableCount || 0) + " · 重复组 " + Number(duplicateGroups || 0)
          : "尚未收到不可读文件与重复组数据",
        navCount: notesCount
      },
      {
        section: "history",
        title: "盘点历史与差异",
        statusText: hasInventory ? "已上报" : "暂无",
        tone: hasInventory ? "ok" : "unknown",
        summary: hasInventory
          ? "最近接收 " + formatTime(inventory.received_at || inventory.generated_at) + " · 查看快照与差异"
          : "暂无盘点上报历史",
        navCount: null
      },
      {
        section: "resources",
        title: "硬件资源",
        statusText: "可查看",
        tone: "unknown",
        summary: "查看 CPU / 内存 / 磁盘 / GPU、网络接口与采集历史",
        navCount: null
      },
      {
        section: "actions",
        title: "Actions",
        statusText: actionCount === null ? "未上报" : (actionCount > 0 ? "已登记" : "未登记"),
        tone: actionCount === null ? "unknown" : (actionCount > 0 ? "ok" : "unknown"),
        summary: actionCount === null
          ? "尚未上报 Action 目录"
          : "共 " + actionCount + " 个已登记 Action",
        navCount: actionCount
      }
    ];
  }

  function renderMachineAttention(machine) {
    var container = byId("machine-attention-summary");
    if (!container) return;
    container.classList.remove("hidden");
    clearChildren(container);
    var reasons = machineAttentionReasons(machine);
    if (!reasons.length) {
      container.className = "machine-attention is-ok";
      container.appendChild(element("strong", "未发现异常", "machine-attention-title"));
      container.appendChild(element(
        "span",
        "心跳、盘点、Runtime 与凭据扫描均无待关注项",
        "machine-attention-text"
      ));
      return;
    }
    container.className = "machine-attention is-attention";
    container.appendChild(element("strong", "需要关注 " + reasons.length + " 项", "machine-attention-title"));
    var list = element("span", undefined, "machine-attention-list");
    reasons.forEach(function (item) {
      if (item.section) {
        var link = element("a", item.text, "machine-attention-link");
        link.href = machineSectionHref(item.section);
        list.appendChild(link);
      } else {
        list.appendChild(element("span", item.text, "machine-attention-item"));
      }
    });
    container.appendChild(list);
  }

  function renderMachineSectionCards(meta) {
    var container = byId("machine-section-cards");
    if (!container) return;
    clearChildren(container);
    meta.forEach(function (item) {
      var card = element("a", undefined, "machine-section-card is-" + item.tone);
      card.href = machineSectionHref(item.section);
      card.dataset.sectionCard = item.section;
      card.setAttribute("aria-label", "查看" + item.title + "：" + item.summary);
      var head = element("div", undefined, "machine-section-card-head");
      head.appendChild(element("strong", item.title, "machine-section-card-title"));
      head.appendChild(element(
        "span",
        item.statusText,
        "machine-section-card-status is-" + item.tone
      ));
      card.appendChild(head);
      card.appendChild(element("p", item.summary, "machine-section-card-summary"));
      card.appendChild(element("span", "查看" + item.title + " →", "machine-section-card-cta"));
      container.appendChild(card);
    });
  }

  function renderMachineNavCounts(meta) {
    var nav = byId("machine-detail-nav");
    if (!nav) return;
    var counts = {};
    meta.forEach(function (item) {
      if (item.navCount !== null && item.navCount !== undefined) {
        counts[item.section] = item.navCount;
      }
    });
    var links = nav.querySelectorAll(".section-link");
    for (var index = 0; index < links.length; index += 1) {
      var link = links[index];
      var section = link.dataset.machineSection;
      var existing = link.querySelector(".section-link-count");
      if (!(section in counts)) {
        if (existing) existing.remove();
        continue;
      }
      if (!existing) {
        existing = element("span", "", "section-link-count");
        link.appendChild(existing);
      }
      existing.textContent = String(counts[section]);
    }
  }

  function updateMachineSectionCard(section, statusText, tone, summary) {
    var card = document.querySelector(
      ".machine-section-card[data-section-card='" + section + "']"
    );
    if (!card) return;
    var status = card.querySelector(".machine-section-card-status");
    var summaryNode = card.querySelector(".machine-section-card-summary");
    card.className = "machine-section-card is-" + (tone || "unknown");
    if (status) {
      status.className = "machine-section-card-status is-" + (tone || "unknown");
      status.textContent = statusText;
    }
    if (summaryNode) summaryNode.textContent = summary;
  }

  function loadMachineOverviewResources(machineId) {
    if (!byId("machine-section-cards")) return Promise.resolve();
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) + "/resources?limit=1"
    ).then(function (data) {
      var latest = data && data.latest ? data.latest : null;
      if (!latest) {
        updateMachineSectionCard(
          "resources",
          "未采集",
          "unknown",
          "暂无硬件资源采集数据；可进入硬件资源查看采集历史与说明"
        );
        return;
      }
      var cpu = latest.cpu || {};
      var memory = latest.memory || {};
      var disk = latest.disk || {};
      var gpu = latest.gpu || {};
      var parts = [];
      if (cpu.usage_percent !== null && cpu.usage_percent !== undefined) {
        parts.push("CPU " + Number(cpu.usage_percent).toFixed(1) + "%");
      }
      if (memory.usage_percent !== null && memory.usage_percent !== undefined) {
        parts.push("内存 " + Number(memory.usage_percent).toFixed(1) + "%");
      }
      if (disk.usage_percent !== null && disk.usage_percent !== undefined) {
        parts.push("磁盘 " + Number(disk.usage_percent).toFixed(1) + "%");
      }
      if (gpu.count) parts.push("GPU " + String(gpu.count) + " 卡");
      if (latest.collected_at) parts.push("采集 " + formatTime(latest.collected_at));
      updateMachineSectionCard(
        "resources",
        "已采集",
        "ok",
        parts.length ? parts.join(" · ") : "已收到硬件资源快照"
      );
    }).catch(function (error) {
      updateMachineSectionCard(
        "resources",
        "加载失败",
        "attention",
        "硬件资源加载失败: " + error.message
      );
    });
  }

  function applyMachineSection() {
    var sections = document.querySelectorAll(".machine-section");
    for (var index = 0; index < sections.length; index += 1) {
      var node = sections[index];
      node.classList.toggle("hidden", node.dataset.machineSection !== state.machineSection);
    }
  }

  function buildMachineScriptQuery() {
    var pager = pagerFor("machineScripts", 25);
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
    params.set("limit", String(pager.limit));
    params.set("offset", String(pager.offset));
    params.set("include_details", "false");
    return params.toString();
  }

  function renderMachineRuntime(data) {
    var tbody = byId("machine-runtime-findings");
    clearChildren(tbody);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = Number(data.total || 0);
    var runtimeMeta = data.runtime_bindings || null;
    var statusText = data.runtime_ok === true
      ? "一致"
      : (data.runtime_ok === false ? "异常" : "未上报");
    byId("machine-runtime-total").textContent =
      "共 " + total + " 条未覆盖引用 · Runtime " + statusText;
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyText = runtimeMeta ? "无未覆盖引用" : "暂无 runtime 审计数据";
      var emptyCell = element("td", emptyText, "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", stringValue(item.source_type || item.source), "cell-muted"));
      row.appendChild(element("td", stringValue(item.unit || item.cron_file || item.target), "cell-path"));
      row.appendChild(element("td", stringValue(item.directive), "cell-code"));
      row.appendChild(element("td", stringValue(item.script_path_candidate || item.path), "cell-path"));
      row.appendChild(element("td", stringValue(item.inventory_classification || item.classification), "cell-muted"));
      row.appendChild(element("td", item.exists === undefined ? "-" : (item.exists ? "是" : "否"), "cell-muted"));
      tbody.appendChild(row);
    });
  }

  function loadMachineRuntimeFindings() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineRuntime", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/inventory/runtime-findings?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineRuntime(data);
      renderPager("machine-runtime-pagination", pager, loadMachineRuntimeFindings);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-runtime-findings"));
      byId("machine-runtime-total").textContent = "Runtime 加载失败: " + error.message;
    });
  }

  function renderMachineSecrets(data) {
    var tbody = byId("machine-secret-findings");
    clearChildren(tbody);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = Number(data.total || 0);
    var scan = data.secret_scan || null;
    var statusText = data.secret_ok === true
      ? "无发现"
      : (data.secret_ok === false ? "发现" : "未执行");
    byId("machine-secret-total").textContent =
      "共 " + total + " 条脱敏发现 · 凭据扫描 " + statusText;
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyText = scan ? "未发现内联凭据" : "未执行凭据扫描";
      var emptyCell = element("td", emptyText, "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", stringValue(item.path), "cell-path"));
      row.appendChild(element("td", stringValue(item.line), "cell-num"));
      row.appendChild(element("td", stringValue(item.kind), "cell-muted"));
      row.appendChild(element("td", stringValue(item.key), "cell-code"));
      var severityCell = element("td");
      severityCell.appendChild(badge(item.severity || "unknown", normalizeClass(item.severity)));
      row.appendChild(severityCell);
      row.appendChild(element("td", stringValue(item.fingerprint), "cell-code"));
      tbody.appendChild(row);
    });
  }

  function loadMachineSecrets() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineSecret", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/inventory/secret-findings?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineSecrets(data);
      renderPager("machine-secret-pagination", pager, loadMachineSecrets);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-secret-findings"));
      byId("machine-secret-total").textContent = "凭据扫描加载失败: " + error.message;
    });
  }

  function renderMachineSecretUnreadable(data) {
    var tbody = byId("machine-secret-unreadable-rows");
    clearChildren(tbody);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = Number(data.total || 0);
    byId("machine-secret-unreadable-total").textContent = "共 " + total + " 个扫描不可读文件";
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "无扫描不可读文件", "empty-cell");
      emptyCell.colSpan = 2;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", stringValue(item.path), "cell-path"));
      row.appendChild(element("td", stringValue(item.error_type || item.error), "cell-muted"));
      tbody.appendChild(row);
    });
  }

  function loadMachineSecretUnreadable() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineSecretUnreadable", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/inventory/secret-unreadable?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineSecretUnreadable(data);
      renderPager("machine-secret-unreadable-pagination", pager, loadMachineSecretUnreadable);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-secret-unreadable-rows"));
      byId("machine-secret-unreadable-total").textContent = "扫描不可读加载失败: " + error.message;
    });
  }

  function renderMachineUnreadable(data) {
    var tbody = byId("machine-unreadable-rows");
    clearChildren(tbody);
    var items = Array.isArray(data.items) ? data.items : [];
    var total = Number(data.total || 0);
    var categories = data.unreadable_policy_categories || {};
    var categoryParts = Object.keys(categories).map(function (key) {
      return key + " " + String(categories[key]);
    });
    byId("machine-unreadable-total").textContent =
      "共 " + total + " 条不可读文件" + (categoryParts.length ? " · " + categoryParts.join(" · ") : "");
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "无不可读文件", "empty-cell");
      emptyCell.colSpan = 4;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", stringValue(item.path), "cell-path"));
      row.appendChild(element("td", stringValue(item.error || item.error_type), "cell-muted"));
      row.appendChild(element("td", stringValue(item.policy_category), "cell-muted"));
      row.appendChild(element("td", stringValue(item.policy_reason), "cell-muted"));
      tbody.appendChild(row);
    });
  }

  function loadMachineUnreadable() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineUnreadable", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/inventory/unreadable?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineUnreadable(data);
      renderPager("machine-unreadable-pagination", pager, loadMachineUnreadable);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-unreadable-rows"));
      byId("machine-unreadable-total").textContent = "不可读文件加载失败: " + error.message;
    });
  }

  function formatPathList(items) {
    if (!Array.isArray(items)) return "-";
    var parts = items.map(function (item) {
      if (typeof item === "string") return item;
      if (item && typeof item === "object") {
        if (item.path) {
          return item.path + (item.status ? " [" + String(item.status) + "]" : "");
        }
        return stringValue(item);
      }
      return stringValue(item);
    });
    return parts.length ? parts.join(", ") : "-";
  }

  function renderMachineDuplicateGroups(data) {
    var tbody = byId("machine-duplicate-groups-rows");
    clearChildren(tbody);
    var groups = Array.isArray(data.duplicate_groups)
      ? data.duplicate_groups
      : (Array.isArray(data.items) ? data.items : []);
    var total = Number(data.total || 0);
    byId("machine-duplicate-groups-total").textContent = "共 " + total + " 个重复组";
    if (groups.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "无重复组", "empty-cell");
      emptyCell.colSpan = 5;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    groups.forEach(function (group) {
      var row = element("tr");
      var digest = group.sha256 ? String(group.sha256).slice(0, 16) : "-";
      row.appendChild(element("td", digest, "cell-code"));
      row.appendChild(element("td", formatPathList(group.paths), "cell-path"));
      row.appendChild(element("td", formatPathList(group.managed_paths), "cell-path"));
      row.appendChild(element("td", formatPathList(group.unreviewed_paths), "cell-path"));
      row.appendChild(element("td", formatPathList(group.dispositioned_paths), "cell-muted"));
      tbody.appendChild(row);
    });
  }

  function loadMachineDuplicateGroups() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineDuplicateGroups", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/inventory/duplicate-groups?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineDuplicateGroups(data);
      renderPager("machine-duplicate-groups-pagination", pager, loadMachineDuplicateGroups);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-duplicate-groups-rows"));
      byId("machine-duplicate-groups-total").textContent = "重复组加载失败: " + error.message;
    });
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
      var emptyCell = element("td", "没有匹配的脚本，请调整或清除筛选条件", "empty-cell");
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

  function renderMachineSummary(machine) {
    byId("machine-detail-title").textContent = "机器 " + machine.machine_id + " · " + machine.status;
    var caption = byId("machine-detail-caption");
    if (caption) {
      var captionParts = [];
      if (machine.name && machine.name !== machine.machine_id) captionParts.push(machine.name);
      captionParts.push("环境 " + (machine.environment || "-"));
      captionParts.push("传输 " + (machine.transport || "-"));
      if (machine.address) captionParts.push("地址 " + machine.address);
      captionParts.push("最近心跳 " + formatTime(machine.last_seen_at));
      caption.textContent = captionParts.join(" · ");
    }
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
    var sectionMeta = buildMachineSectionMeta(machine);
    renderMachineAttention(machine);
    renderMachineSectionCards(sectionMeta);
    renderMachineNavCounts(sectionMeta);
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
    var pager = pagerFor("machineHistory", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) +
      "/inventory/history?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineHistory(data);
      renderPager("machine-history-pagination", pager, function () {
        loadMachineHistory(machineId);
      });
      syncMachineDetailUrl();
      if (state.machineDiffSnapshot) {
        var restoredSnapshot = parseInt(state.machineDiffSnapshot, 10);
        if (Number.isFinite(restoredSnapshot) && restoredSnapshot > 0) {
          return loadMachineDiff(machineId, restoredSnapshot);
        }
      }
      return null;
    }).catch(function (error) {
      clearChildren(byId("machine-history-rows"));
      byId("machine-history-total").textContent = "盘点历史加载失败: " + error.message;
    });
  }

  function loadMachineDiff(machineId, toSnapshotId) {
    if (!machineId || !Number.isInteger(toSnapshotId) || toSnapshotId <= 0) {
      setMachineDiffMessage("差异加载失败: invalid snapshot id");
      return Promise.resolve();
    }
    state.machineDiffSnapshot = String(toSnapshotId);
    syncMachineDetailUrl();
    var requestSeq = ++machineDiffRequestSeq;
    setMachineDiffMessage("正在加载快照差异...");
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) +
      "/inventory/diff?to_snapshot_id=" + encodeURIComponent(String(toSnapshotId))
    ).then(function (data) {
      if (requestSeq !== machineDiffRequestSeq) return;
      renderMachineDiff(data);
    }).catch(function (error) {
      if (requestSeq !== machineDiffRequestSeq) return;
      setMachineDiffMessage("差异加载失败: " + error.message);
    });
  }

  function setMachineDiffMessage(message) {
    var container = byId("machine-diff");
    if (!container) return;
    clearChildren(container);
    container.className = "machine-diff";
    var node = element("p", message, "status-message");
    setNodeMessage(node, message);
    container.appendChild(node);
  }

  function diffValueText(value) {
    if (value === null || value === undefined) return "-";
    if (typeof value === "boolean") return value ? "是" : "否";
    if (typeof value === "object") return stringValue(value);
    return String(value);
  }

  function appendMachineDiffSection(container, title, items) {
    if (!items.length) return false;
    var section = element("section", undefined, "machine-diff-section");
    section.appendChild(element("h3", title, "machine-diff-title"));
    var list = element("ul", undefined, "machine-diff-list");
    items.forEach(function (text) {
      list.appendChild(element("li", text, "machine-diff-item"));
    });
    section.appendChild(list);
    container.appendChild(section);
    return true;
  }

  function renderMachineDiff(data) {
    var container = byId("machine-diff");
    if (!container) return;
    clearChildren(container);
    container.className = "machine-diff";
    var diff = data && data.changes && typeof data.changes === "object"
      ? data.changes
      : data;
    if (!data || data.available === false || !diff || diff.first_report === true) {
      container.appendChild(element("p", "首次上报，暂无历史快照可对比。", "empty-state"));
      return;
    }
    if (diff.changed !== true) {
      container.appendChild(element("p", "快照之间没有检测到变更。", "empty-state"));
      return;
    }
    var summary = element("div", undefined, "machine-diff-summary");
    summary.appendChild(badge("有变更", "pending"));
    summary.appendChild(element("span", "以下为快照差异明细", "machine-diff-summary-text"));
    container.appendChild(summary);
    var hasDetail = false;
    var countsChanges = Array.isArray(diff.counts_changes) ? diff.counts_changes : [];
    hasDetail = appendMachineDiffSection(
      container,
      "计数变化",
      countsChanges.map(function (item) {
        return (item.key || "-") + ": " + diffValueText(item.from) + " → " + diffValueText(item.to);
      })
    ) || hasDetail;
    var scriptsAdded = Array.isArray(diff.scripts_added) ? diff.scripts_added : [];
    hasDetail = appendMachineDiffSection(
      container,
      "新增脚本",
      scriptsAdded.map(function (path) { return "新增 · " + path; })
    ) || hasDetail;
    var scriptsRemoved = Array.isArray(diff.scripts_removed) ? diff.scripts_removed : [];
    hasDetail = appendMachineDiffSection(
      container,
      "移除脚本",
      scriptsRemoved.map(function (path) { return "移除 · " + path; })
    ) || hasDetail;
    var scriptsStatusChanged = Array.isArray(diff.scripts_status_changed)
      ? diff.scripts_status_changed
      : [];
    hasDetail = appendMachineDiffSection(
      container,
      "脚本状态变化",
      scriptsStatusChanged.map(function (item) {
        return (item.path || "-") + ": " + diffValueText(item.from) + " → " + diffValueText(item.to);
      })
    ) || hasDetail;
    var metadataItems = [];
    var scriptsMetadataChanged = Array.isArray(diff.scripts_metadata_changed)
      ? diff.scripts_metadata_changed
      : [];
    scriptsMetadataChanged.forEach(function (item) {
      var fields = Array.isArray(item.fields) ? item.fields : [];
      fields.forEach(function (field) {
        var fromValue = item.from && item.from[field];
        var toValue = item.to && item.to[field];
        metadataItems.push(
          (item.path || "-") + " · " + field + ": " +
          diffValueText(fromValue) + " → " + diffValueText(toValue)
        );
      });
      if (!fields.length) {
        metadataItems.push((item.path || "-") + " 元数据发生变化");
      }
    });
    hasDetail = appendMachineDiffSection(container, "脚本元数据变化", metadataItems) || hasDetail;
    var manifestAdded = Array.isArray(diff.manifest_added) ? diff.manifest_added : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Manifest 新增",
      manifestAdded.map(function (name) { return "+ " + name; })
    ) || hasDetail;
    var manifestRemoved = Array.isArray(diff.manifest_removed) ? diff.manifest_removed : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Manifest 移除",
      manifestRemoved.map(function (name) { return "- " + name; })
    ) || hasDetail;
    var manifestChanged = Array.isArray(diff.manifest_changed) ? diff.manifest_changed : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Manifest 变更",
      manifestChanged.map(function (item) {
        var fields = Array.isArray(item.fields) ? item.fields.join(", ") : "-";
        return (item.action || "-") + " · 字段: " + fields;
      })
    ) || hasDetail;
    var catalogAdded = Array.isArray(diff.action_catalog_added) ? diff.action_catalog_added : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Action 目录新增",
      catalogAdded.map(function (name) { return "+ " + name; })
    ) || hasDetail;
    var catalogRemoved = Array.isArray(diff.action_catalog_removed)
      ? diff.action_catalog_removed
      : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Action 目录移除",
      catalogRemoved.map(function (name) { return "- " + name; })
    ) || hasDetail;
    var catalogChanged = Array.isArray(diff.action_catalog_changed)
      ? diff.action_catalog_changed
      : [];
    hasDetail = appendMachineDiffSection(
      container,
      "Action 目录变更",
      catalogChanged.map(function (item) {
        var fields = Array.isArray(item.changed_fields) ? item.changed_fields.join(", ") : "-";
        return (item.name || "-") + " · 字段: " + fields;
      })
    ) || hasDetail;
    var stateChanges = [];
    if (diff.runtime_ok_changed) stateChanges.push("Runtime 审计状态发生变化");
    if (diff.masked_scan_ok_changed) stateChanges.push("脱敏凭据扫描状态发生变化");
    hasDetail = appendMachineDiffSection(container, "状态变化", stateChanges) || hasDetail;
    if (!hasDetail) {
      container.appendChild(element(
        "p",
        "检测到变更，但当前响应没有可展示的明细。",
        "empty-state"
      ));
    }
  }

  function renderMachineActions(data) {
    var tbody = byId("machine-action-rows");
    clearChildren(tbody);
    var rawActions = data.items || data.actions || [];
    var actions = Array.isArray(rawActions) ? rawActions : [];
    var total = data.total === undefined || data.total === null
      ? actions.length
      : Number(data.total);
    byId("machine-actions-total").textContent = "共 " + total + " 个已登记 Actions";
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
    var pager = pagerFor("machineActions", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) +
      "/actions?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineActions(data);
      renderPager("machine-action-pagination", pager, function () {
        loadMachineActions(machineId);
      });
      syncMachineDetailUrl();
    }).catch(function (error) {
      pager.total = 0;
      renderPager("machine-action-pagination", pager, function () {
        loadMachineActions(machineId);
      });
      renderMachineActions({ items: [], total: 0, error: "Actions 加载失败: " + error.message });
    });
  }

  function renderMachineResourceSummary(snapshot, rate) {
    var summary = byId("machine-resource-summary");
    if (!summary) return;
    clearChildren(summary);
    if (!snapshot) {
      summary.appendChild(element("p", "暂无硬件资源采集数据", "status-message"));
      return;
    }
    var cpu = snapshot.cpu || {};
    var memory = snapshot.memory || {};
    var disk = snapshot.disk || {};
    var gpu = snapshot.gpu || {};
    var network = snapshot.network || {};
    var networkRate = rate || {};
    function mb(value) {
      if (value === null || value === undefined) return "-";
      return (Number(value) / 1024 / 1024).toFixed(1) + " MB";
    }
    function gb(value) {
      if (value === null || value === undefined) return "-";
      return (Number(value) / 1024 / 1024 / 1024).toFixed(1) + " GB";
    }
    function pct(value) {
      if (value === null || value === undefined) return "-";
      return Number(value).toFixed(1) + "%";
    }
    function bytesPerSec(value) {
      if (value === null || value === undefined) return "-";
      var number = Number(value);
      if (number >= 1024 * 1024) return (number / 1024 / 1024).toFixed(2) + " MB/s";
      if (number >= 1024) return (number / 1024).toFixed(1) + " KB/s";
      return number.toFixed(0) + " B/s";
    }
    var fields = [
      ["主机 / 内核", (snapshot.hostname || "-") + " / " + (snapshot.kernel || "-")],
      ["采集时间", formatTime(snapshot.collected_at) + " · " + (snapshot.source || "-")],
      ["CPU", pct(cpu.usage_percent) + " · " + String(cpu.cores === undefined || cpu.cores === null ? "-" : cpu.cores) + " 核"],
      ["Load", String(cpu.load_1 === null || cpu.load_1 === undefined ? "-" : cpu.load_1) + " / " + String(cpu.load_5 === null || cpu.load_5 === undefined ? "-" : cpu.load_5) + " / " + String(cpu.load_15 === null || cpu.load_15 === undefined ? "-" : cpu.load_15)],
      ["内存", pct(memory.usage_percent) + " · " + gb(memory.used_bytes) + " / " + gb(memory.total_bytes)],
      ["Swap", gb(memory.swap_used_bytes) + " / " + gb(memory.swap_total_bytes)],
      ["根分区磁盘", pct(disk.usage_percent) + " · " + gb(disk.used_bytes) + " / " + gb(disk.total_bytes)],
      ["GPU", String(gpu.count === undefined || gpu.count === null ? 0 : gpu.count) + " 卡 · 利用率 " + pct(gpu.avg_utilization_percent) + " · 显存 " + pct(gpu.avg_memory_usage_percent)],
      ["网络累计", "收 " + gb(network.rx_bytes_total) + " / 发 " + gb(network.tx_bytes_total)],
      ["网络速率", "收 " + bytesPerSec(networkRate.rx_bytes_per_sec) + " / 发 " + bytesPerSec(networkRate.tx_bytes_per_sec)],
      ["运行时长", snapshot.uptime_seconds === null || snapshot.uptime_seconds === undefined
        ? "-"
        : (Number(snapshot.uptime_seconds) / 3600).toFixed(1) + " 小时"]
    ];
    fields.forEach(function (pair) {
      var box = element("div", undefined, "detail-field");
      box.appendChild(element("strong", pair[0]));
      box.appendChild(element("span", pair[1]));
      summary.appendChild(box);
    });
  }

  function renderMachineResources(data) {
    var latest = data.latest || null;
    var rate = data.network_rate || {};
    renderMachineResourceSummary(latest, rate);
    var gpuBody = byId("machine-resource-gpu");
    if (gpuBody) {
      clearChildren(gpuBody);
      var devices = latest && latest.gpu && Array.isArray(latest.gpu.devices)
        ? latest.gpu.devices
        : [];
      if (!devices.length) {
        var emptyGpu = element("tr");
        var gpuCell = element("td", "未检测到 GPU 或 nvidia-smi 不可用", "empty-cell");
        gpuCell.colSpan = 6;
        emptyGpu.appendChild(gpuCell);
        gpuBody.appendChild(emptyGpu);
      } else {
        devices.forEach(function (device) {
          var row = element("tr");
          row.appendChild(element("td", stringValue(device.index), "cell-num"));
          row.appendChild(element("td", device.name || "-", "cell-resource"));
          row.appendChild(element("td", device.memory_total_mb === null || device.memory_total_mb === undefined ? "-" : Number(device.memory_total_mb).toFixed(0), "cell-num"));
          row.appendChild(element("td", device.memory_used_mb === null || device.memory_used_mb === undefined ? "-" : Number(device.memory_used_mb).toFixed(0), "cell-num"));
          row.appendChild(element("td", device.utilization_percent === null || device.utilization_percent === undefined ? "-" : Number(device.utilization_percent).toFixed(1), "cell-num"));
          row.appendChild(element("td", device.temperature_c === null || device.temperature_c === undefined ? "-" : Number(device.temperature_c).toFixed(1), "cell-num"));
          gpuBody.appendChild(row);
        });
      }
    }
    var netBody = byId("machine-resource-network");
    if (netBody) {
      clearChildren(netBody);
      var interfaces = latest && latest.network && Array.isArray(latest.network.interfaces)
        ? latest.network.interfaces
        : [];
      if (!interfaces.length) {
        var emptyNet = element("tr");
        var netCell = element("td", "暂无网络接口数据", "empty-cell");
        netCell.colSpan = 6;
        emptyNet.appendChild(netCell);
        netBody.appendChild(emptyNet);
      } else {
        interfaces.forEach(function (item) {
          var row = element("tr");
          row.appendChild(element("td", item.name || "-", "cell-code"));
          row.appendChild(element("td", stringValue(item.rx_bytes), "cell-num"));
          row.appendChild(element("td", stringValue(item.tx_bytes), "cell-num"));
          row.appendChild(element("td", stringValue(item.rx_packets), "cell-num"));
          row.appendChild(element("td", stringValue(item.tx_packets), "cell-num"));
          row.appendChild(element("td", String(Number(item.rx_errors || 0) + Number(item.tx_errors || 0)), "cell-num"));
          netBody.appendChild(row);
        });
      }
    }
    var historyBody = byId("machine-resource-history-rows");
    if (historyBody) {
      clearChildren(historyBody);
      var items = Array.isArray(data.items) ? data.items : [];
      if (!items.length) {
        var emptyHistory = element("tr");
        var historyCell = element("td", "暂无硬件资源历史", "empty-cell");
        historyCell.colSpan = 9;
        emptyHistory.appendChild(historyCell);
        historyBody.appendChild(emptyHistory);
      } else {
        items.forEach(function (snapshot) {
          var cpu = snapshot.cpu || {};
          var memory = snapshot.memory || {};
          var disk = snapshot.disk || {};
          var gpu = snapshot.gpu || {};
          var network = snapshot.network || {};
          var row = element("tr");
          row.appendChild(element("td", formatTime(snapshot.collected_at), "cell-nowrap"));
          row.appendChild(element("td", cpu.usage_percent === null || cpu.usage_percent === undefined ? "-" : Number(cpu.usage_percent).toFixed(1), "cell-num"));
          row.appendChild(element("td", cpu.load_1 === null || cpu.load_1 === undefined ? "-" : Number(cpu.load_1).toFixed(2), "cell-num"));
          row.appendChild(element("td", memory.usage_percent === null || memory.usage_percent === undefined ? "-" : Number(memory.usage_percent).toFixed(1), "cell-num"));
          row.appendChild(element("td", disk.usage_percent === null || disk.usage_percent === undefined ? "-" : Number(disk.usage_percent).toFixed(1), "cell-num"));
          row.appendChild(element("td", stringValue(gpu.count), "cell-num"));
          row.appendChild(element("td", gpu.avg_utilization_percent === null || gpu.avg_utilization_percent === undefined ? "-" : Number(gpu.avg_utilization_percent).toFixed(1), "cell-num"));
          row.appendChild(element("td", stringValue(network.rx_bytes_total), "cell-num"));
          row.appendChild(element("td", stringValue(network.tx_bytes_total), "cell-num"));
          historyBody.appendChild(row);
        });
      }
    }
  }

  function loadMachineResources(machineId) {
    if (!byId("machine-resource-summary")) return Promise.resolve();
    var pager = pagerFor("machineResources", 20);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(machineId) +
      "/resources?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineResources(data);
      renderPager("machine-resource-history-pagination", pager, function () {
        loadMachineResources(machineId);
      });
      syncMachineDetailUrl();
      setMessage(
        data.available ? "资源已更新 · " + formatTime(data.latest && data.latest.collected_at) : "暂无资源采集数据",
        "machine-resource-message"
      );
    }).catch(function (error) {
      setMessage("硬件资源加载失败: " + error.message, "machine-resource-message");
    });
  }

  function loadMachineScripts() {
    if (!state.machineId) return Promise.resolve();
    var pager = pagerFor("machineScripts", 25);
    return apiRequest(
      "/api/v1/machines/" + encodeURIComponent(state.machineId) +
      "/scripts?" + buildMachineScriptQuery()
    ).then(function (data) {
      pager.total = Number(data.total || 0);
      renderMachineScripts(data);
      renderPager("machine-script-pagination", pager, loadMachineScripts);
      syncMachineDetailUrl();
    }).catch(function (error) {
      clearChildren(byId("machine-script-rows"));
      byId("machine-script-total").textContent = "脚本加载失败: " + error.message;
    });
  }

  function loadMachineSection(machineId, section) {
    if (section === "scripts") return loadMachineScripts();
    if (section === "runtime") return loadMachineRuntimeFindings();
    if (section === "secrets") return Promise.all([loadMachineSecrets(), loadMachineSecretUnreadable()]);
    if (section === "notes") {
      var notesPanel = byId("machine-inventory-notes");
      if (notesPanel) notesPanel.dataset.loaded = "true";
      return Promise.all([loadMachineUnreadable(), loadMachineDuplicateGroups()]);
    }
    if (section === "history") return loadMachineHistory(machineId);
    if (section === "resources") return loadMachineResources(machineId);
    if (section === "actions") return loadMachineActions(machineId);
    return Promise.resolve();
  }

  function loadMachinePage() {
    var machineId = state.machineId;
    if (!machineId) {
      setMessage("缺少 Machine ID。", "machine-message");
      return Promise.resolve();
    }
    setMessage("加载中...", "machine-message");
    configureMachineSectionNav();
    applyMachineSection();
    return apiRequest("/api/v1/machines/" + encodeURIComponent(machineId)).then(function (machine) {
      renderMachineSummary(machine);
      setNodeMessage(byId("machine-message"), "");
      if (state.machineSection === "overview") {
        loadMachineOverviewResources(machineId);
      }
      return loadMachineSection(machineId, state.machineSection);
    }).catch(function (error) {
      var caption = byId("machine-detail-caption");
      if (caption) caption.textContent = "机器信息读取失败";
      var attention = byId("machine-attention-summary");
      if (attention) {
        clearChildren(attention);
        attention.className = "machine-attention hidden";
      }
      setMessage("读取机器详情失败: " + error.message, "machine-message");
    });
  }

  function initMachinePage() {
    var location = machineLocationFromLocation();
    state.machineId = location.machineId;
    state.machineSection = location.section;
    state.machineListFrom = machineListContextFromLocation();
    restoreMachineSectionStateFromLocation();
    var backLink = document.querySelector(
      'nav.page-toolbar a.back-link[href^="/dashboard/machines/list/"]'
    );
    var referrer = referrerUrl();
    var entryReferrer = referrer && normalizedPath(referrer.pathname) === normalizedPath("/dashboard/machines/")
      ? referrer
      : null;
    var overviewLink = document.querySelector(
      'nav.page-toolbar a.back-link[href="/dashboard/machines/"]'
    );
    if (backLink && state.machineListFrom) {
      backLink.href = state.machineListFrom;
      if (state.machineListFrom.indexOf("/dashboard/machines/list/") === 0) {
        backLink.textContent = "← 返回机器列表";
      } else if (
        state.machineListFrom === "/dashboard/machines/" ||
        state.machineListFrom.indexOf("/dashboard/machines/?") === 0
      ) {
        backLink.textContent = "← 返回机器中心";
      } else {
        backLink.textContent = "← 返回上一页";
      }
    } else {
      if (backLink && entryReferrer) {
        backLink.href = entryReferrer.pathname + entryReferrer.search;
        backLink.textContent = "← 返回机器中心";
      }
      bindBackLinkMemory(backLink, ["/dashboard/machines/list/", "/dashboard/machines/"]);
    }
    if (overviewLink && entryReferrer) {
      overviewLink.href = entryReferrer.pathname + entryReferrer.search;
      bindBackLinkMemory(overviewLink, ["/dashboard/machines/"]);
    }
    byId("machine-script-filters").addEventListener("submit", function (event) {
      event.preventDefault();
      pagerFor("machineScripts", 25).offset = 0;
      loadMachineScripts();
    });
    var clearFilters = byId("machine-filter-clear");
    if (clearFilters) {
      clearFilters.addEventListener("click", function () {
        ["machine-filter-status", "machine-filter-category", "machine-filter-q"].forEach(function (id) {
          var input = byId(id);
          if (input) input.value = "";
        });
        pagerFor("machineScripts", 25).offset = 0;
        loadMachineScripts();
      });
    }
    configureMachineSectionNav();
    applyMachineSection();
    syncMachineDetailUrl();
    window.AIOPS_PAGE_REFRESH = loadMachinePage;
    return loadMachinePage();
  }

  // ---------------------------------------------------------------- overview

  function formatSeconds(value) {
    if (value === null || value === undefined) return "-";
    var seconds = Number(value);
    if (!Number.isFinite(seconds)) return "-";
    if (seconds < 1) return Math.round(seconds * 1000) + " ms";
    if (seconds < 60) return seconds.toFixed(1) + " s";
    if (seconds < 3600) return (seconds / 60).toFixed(1) + " min";
    return (seconds / 3600).toFixed(1) + " h";
  }

  function formatRate(value) {
    if (value === null || value === undefined) return "-";
    var numeric = Number(value);
    if (!Number.isFinite(numeric)) return "-";
    return Math.round(numeric * 100) + "%";
  }

  function formatUptime(value) {
    if (value === null || value === undefined) return "-";
    var total = Math.max(0, Math.round(Number(value)));
    if (!Number.isFinite(total)) return "-";
    var days = Math.floor(total / 86400);
    var hours = Math.floor((total % 86400) / 3600);
    var minutes = Math.floor((total % 3600) / 60);
    if (days > 0) return days + " 天 " + hours + " 小时";
    if (hours > 0) return hours + " 小时 " + minutes + " 分钟";
    return minutes + " 分钟 " + (total % 60) + " 秒";
  }

  function setOverviewMetric(prefix, value, sub) {
    var valueNode = byId(prefix + "-value");
    if (valueNode) valueNode.textContent = value === null || value === undefined ? "-" : String(value);
    var subNode = byId(prefix + "-sub");
    if (subNode && sub !== undefined) subNode.textContent = String(sub);
  }

  function setOverviewLatency(prefix, summary) {
    var data = summary || {};
    var value = data.p95_seconds === null || data.p95_seconds === undefined
      ? "-"
      : formatSeconds(data.p95_seconds);
    var samples = Number(data.samples || 0);
    var sub = samples
      ? "P95 · 平均 " + formatSeconds(data.avg_seconds) + " · " + samples + " 个样本"
      : "P95 · 暂无样本";
    setOverviewMetric(prefix, value, sub);
  }

  function overviewTone(value) {
    var key = String(value || "").toUpperCase();
    if (key === "CLOSED" || key === "SUCCEEDED" || key === "APPROVED") return "success";
    if (key === "FAILED" || key === "ESCALATED" || key === "REJECTED") return "danger";
    if (key === "AWAITING_HUMAN" || key === "AI_ANALYZING" || key === "QUEUED" || key === "CLAIMED" || key === "RUNNING") return "warning";
    if (key === "SUPPRESSED" || key === "CANCELED" || key === "EXPIRED" || key === "SUPERSEDED") return "muted";
    return "";
  }

  function toneForSeverity(value) {
    var key = String(value || "").toLowerCase();
    if (key === "critical" || key === "high") return "danger";
    if (key === "medium" || key === "warning") return "warning";
    if (key === "low" || key === "info") return "muted";
    return "";
  }

  function renderOverviewBars(containerId, entries) {
    var container = byId(containerId);
    if (!container) return;
    clearChildren(container);
    var items = Array.isArray(entries) ? entries : [];
    if (items.length === 0) {
      container.appendChild(element("p", "暂无数据", "overview-bar-empty"));
      return;
    }
    var maxCount = 0;
    items.forEach(function (item) {
      var count = Number(item.count || 0);
      if (count > maxCount) maxCount = count;
    });
    items.forEach(function (item) {
      var count = Number(item.count || 0);
      var row = element("div", undefined, "overview-bar-row");
      var head = element("div", undefined, "overview-bar-head");
      head.appendChild(element("span", item.label || "-", "overview-bar-label"));
      head.appendChild(element("span", String(count), "overview-bar-count"));
      row.appendChild(head);
      var track = element("div", undefined, "overview-bar-track");
      var fill = element("div", undefined, "overview-bar-fill" + (item.tone ? " tone-" + item.tone : ""));
      if (count > 0 && maxCount > 0) {
        fill.style.width = Math.max(2, Math.round(count / maxCount * 100)) + "%";
      } else {
        fill.style.width = "0%";
        fill.style.display = "none";
      }
      track.appendChild(fill);
      row.appendChild(track);
      container.appendChild(row);
    });
  }

  function keyCountEntries(mapping, labelMap) {
    var source = mapping && typeof mapping === "object" ? mapping : {};
    return Object.keys(source).map(function (key) {
      return {
        label: (labelMap && labelMap[key]) || key,
        count: Number(source[key] || 0),
        tone: overviewTone(key)
      };
    }).sort(function (left, right) {
      return right.count - left.count;
    });
  }

  function renderOverviewTrend(trend, containerId) {
    var container = byId(containerId || "overview-trend");
    if (!container) return;
    clearChildren(container);
    var days = Array.isArray(trend) ? trend : [];
    if (days.length === 0) {
      container.appendChild(element("p", "暂无趋势数据", "overview-bar-empty"));
      return;
    }
    var maxCount = 1;
    days.forEach(function (day) {
      maxCount = Math.max(maxCount, Number(day.created || 0), Number(day.closed || 0));
    });
    days.forEach(function (day) {
      var item = element("div", undefined, "overview-trend-day");
      var bars = element("div", undefined, "overview-trend-bars");
      var createdBar = element("div", undefined, "overview-trend-bar");
      createdBar.style.height = Math.max(2, Math.round(Number(day.created || 0) / maxCount * 68)) + "px";
      if (!Number(day.created || 0)) createdBar.style.opacity = "0.25";
      bars.appendChild(createdBar);
      var closedBar = element("div", undefined, "overview-trend-bar is-closed");
      closedBar.style.height = Math.max(2, Math.round(Number(day.closed || 0) / maxCount * 68)) + "px";
      if (!Number(day.closed || 0)) closedBar.style.opacity = "0.25";
      bars.appendChild(closedBar);
      item.appendChild(bars);
      item.appendChild(element("span", String(day.date || "").slice(5), "overview-trend-date"));
      container.appendChild(item);
    });
    var legend = element("div", undefined, "overview-trend-legend");
    var createdKey = element("span", undefined, "overview-trend-key");
    createdKey.appendChild(element("span", undefined, "overview-trend-swatch"));
    createdKey.appendChild(element("span", "新建"));
    legend.appendChild(createdKey);
    var closedKey = element("span", undefined, "overview-trend-key");
    closedKey.appendChild(element("span", undefined, "overview-trend-swatch is-closed"));
    closedKey.appendChild(element("span", "关闭"));
    legend.appendChild(closedKey);
    container.appendChild(legend);
  }

  function renderSingleSeriesTrend(containerId, entries, label) {
    var container = byId(containerId);
    if (!container) return;
    clearChildren(container);
    var days = Array.isArray(entries) ? entries : [];
    if (days.length === 0) {
      container.appendChild(element("p", "暂无趋势数据", "overview-bar-empty"));
      return;
    }
    var maxCount = 1;
    days.forEach(function (day) {
      maxCount = Math.max(maxCount, Number(day.count || 0));
    });
    days.forEach(function (day) {
      var item = element("div", undefined, "overview-trend-day");
      var bars = element("div", undefined, "overview-trend-bars");
      var bar = element("div", undefined, "overview-trend-bar");
      var count = Number(day.count || 0);
      bar.style.height = Math.max(2, Math.round(count / maxCount * 68)) + "px";
      if (!count) bar.style.opacity = "0.25";
      bars.appendChild(bar);
      item.appendChild(bars);
      item.appendChild(element("span", String(day.date || "").slice(5), "overview-trend-date"));
      container.appendChild(item);
    });
    var legend = element("div", undefined, "overview-trend-legend");
    var key = element("span", undefined, "overview-trend-key");
    key.appendChild(element("span", undefined, "overview-trend-swatch"));
    key.appendChild(element("span", label || "数量"));
    legend.appendChild(key);
    container.appendChild(legend);
  }

  function renderAttackTrend(containerId, entries) {
    var container = byId(containerId);
    if (!container) return;
    clearChildren(container);
    var days = Array.isArray(entries) ? entries : [];
    if (!days.length) {
      container.appendChild(element("p", "暂无攻击统计数据", "overview-bar-empty"));
      return;
    }
    var maxCount = 1;
    days.forEach(function (day) {
      maxCount = Math.max(maxCount, Number(day.attempts || 0), Number(day.blocked || 0));
    });
    days.forEach(function (day) {
      var item = element("div", undefined, "overview-trend-day");
      var bars = element("div", undefined, "overview-trend-bars");
      var attemptsBar = element("div", undefined, "overview-trend-bar");
      attemptsBar.style.height = Math.max(2, Math.round(Number(day.attempts || 0) / maxCount * 68)) + "px";
      if (!Number(day.attempts || 0)) attemptsBar.style.opacity = "0.25";
      bars.appendChild(attemptsBar);
      var blockedBar = element("div", undefined, "overview-trend-bar is-closed");
      blockedBar.style.height = Math.max(2, Math.round(Number(day.blocked || 0) / maxCount * 68)) + "px";
      if (!Number(day.blocked || 0)) blockedBar.style.opacity = "0.25";
      bars.appendChild(blockedBar);
      item.appendChild(bars);
      item.appendChild(element("span", String(day.date || "").slice(5), "overview-trend-date"));
      container.appendChild(item);
    });
    var legend = element("div", undefined, "overview-trend-legend");
    var attemptsKey = element("span", undefined, "overview-trend-key");
    attemptsKey.appendChild(element("span", undefined, "overview-trend-swatch"));
    attemptsKey.appendChild(element("span", "攻击尝试"));
    legend.appendChild(attemptsKey);
    var blockedKey = element("span", undefined, "overview-trend-key");
    blockedKey.appendChild(element("span", undefined, "overview-trend-swatch is-closed"));
    blockedKey.appendChild(element("span", "已拦截"));
    legend.appendChild(blockedKey);
    container.appendChild(legend);
  }

  function renderOverviewMachineRows(machines) {
    var tbody = byId("agent-machine-rows");
    if (!tbody) return;
    clearChildren(tbody);
    var items = (machines && Array.isArray(machines.items)) ? machines.items : [];
    if (items.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无机器 Agent 记录", "empty-cell");
      emptyCell.colSpan = 9;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (machine) {
      var row = element("tr");
      var machineHref = detailHrefWithContext(
        "/dashboard/machines/" + encodeURIComponent(machine.machine_id || "")
      );
      var machineCell = element("td", undefined, "cell-id");
      var machineLink = rowLink(machine.machine_id || "-", machineHref);
      bindDetailNavigation(machineLink, machineHref);
      machineCell.appendChild(machineLink);
      row.appendChild(machineCell);
      row.appendChild(element("td", machine.environment || "-", "cell-muted"));
      var statusCell = element("td");
      statusCell.appendChild(badge(machine.status || "unknown", normalizeClass(machine.status)));
      row.appendChild(statusCell);
      row.appendChild(element("td", formatTime(machine.last_seen_at), "cell-nowrap"));
      row.appendChild(element("td", machine.inventory_ok === true ? "正常" : (machine.inventory_ok === false ? "需关注" : "未上报")));
      row.appendChild(element("td", machine.runtime_ok === true ? "正常" : (machine.runtime_ok === false ? "异常" : "未上报")));
      row.appendChild(element("td", machine.secret_findings_count === null || machine.secret_findings_count === undefined ? "-" : String(machine.secret_findings_count), "cell-num"));
      var counts = machine.counts || {};
      var countParts = [];
      ["scanned", "managed", "ignored", "unmanaged"].forEach(function (key) {
        if (counts[key] !== undefined && counts[key] !== null) countParts.push(key + " " + counts[key]);
      });
      row.appendChild(element("td", countParts.length ? countParts.join(" · ") : "-", "cell-muted"));
      var actionCell = element("td", undefined, "cell-actions");
      var detailLink = element("a", "查看详情 →", "table-action-link");
      detailLink.href = machineHref;
      detailLink.setAttribute("aria-label", "查看机器 " + (machine.machine_id || "") + " 详情");
      bindDetailNavigation(detailLink, machineHref);
      actionCell.appendChild(detailLink);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  function renderOverview(data) {
    state.overview = data;
    var health = data.health || {};
    var incidents = health.incidents || {};
    var approvals = health.approvals || {};
    var machines = health.machines || {};
    var jobs = health.jobs || {};
    var performance = data.performance || {};
    var latency = performance.latency || {};
    var resources = performance.resources || {};
    var agents = data.agents || {};
    var machineAgents = agents.machines || {};
    var ai = agents.ai || {};

    var stateValue = health.state === "healthy" ? "healthy" : "attention";
    var banner = byId("overview-health-banner");
    if (banner) banner.dataset.state = stateValue;
    byId("overview-health-title").textContent = stateValue === "healthy" ? "健康" : "需关注";
    var reasons = Array.isArray(health.reasons) ? health.reasons : [];
    byId("overview-health-reasons").textContent = reasons.length
      ? reasons.join(" · ")
      : "未检测到离线机器、过期审批、升级故障或近期失败任务。";

    setOverviewMetric(
      "overview-kpi-machines",
      String(machines.online || 0) + " / " + String(machines.enabled || 0),
      "在线 / 启用 · 离线 " + String(machines.offline || 0) + " · 已登记 " + String(machines.registered || 0)
    );
    setOverviewMetric(
      "overview-kpi-incidents",
      String(incidents.active || 0),
      "待人工 " + String(incidents.awaiting_human || 0) + " · 升级 " + String(incidents.escalated || 0) + " · 失败 " + String(incidents.failed || 0)
    );
    var decisions = approvals.decisions || {};
    setOverviewMetric(
      "overview-kpi-approvals",
      String(approvals.pending || 0),
      "已过期 " + String(approvals.expired_pending || 0) + " · 批准 " + String(decisions.approved || 0) + " · 拒绝 " + String(decisions.rejected || 0)
    );
    var recentJobs = jobs.last_24h || {};
    setOverviewMetric(
      "overview-kpi-jobs",
      String(jobs.active || 0),
      "活跃队列 · 近24h 成功 " + String(recentJobs.succeeded || 0) + " · 失败 " + String(recentJobs.failed || 0) + " · 成功率 " + formatRate(recentJobs.success_rate)
    );

    var statusOrder = ["RECEIVED", "REMEDIATING", "VERIFYING", "AI_ANALYZING", "AWAITING_HUMAN", "ESCALATED", "FAILED", "CLOSED", "SUPPRESSED"];
    var byStatus = incidents.by_status || {};
    renderOverviewBars("overview-status-rows", statusOrder.map(function (status) {
      return { label: status, count: Number(byStatus[status] || 0), tone: overviewTone(status) };
    }));
    renderOverviewTrend(incidents.trend || []);

    setOverviewLatency("perf-ai-diagnosis", latency.ai_diagnosis);
    setOverviewLatency("perf-job-execution", latency.job_execution);
    setOverviewLatency("perf-approval-wait", latency.approval_wait);
    setOverviewLatency("perf-detection", latency.alert_detection);
    setOverviewLatency("perf-incident-close", latency.incident_close);
    setOverviewLatency("perf-queue-wait", latency.job_queue_wait);
    setOverviewMetric(
      "perf-memory",
      resources.process_memory_mb === null || resources.process_memory_mb === undefined
        ? "-"
        : Number(resources.process_memory_mb).toFixed(1) + " MB",
      "当前 API 进程 RSS"
    );
    setOverviewMetric(
      "perf-cpu",
      resources.process_cpu_seconds === null || resources.process_cpu_seconds === undefined
        ? "-"
        : Number(resources.process_cpu_seconds).toFixed(1) + " s",
      "自进程启动累计"
    );
    setOverviewMetric("perf-uptime", formatUptime(resources.process_uptime_seconds), "自 API 启动");
    setOverviewMetric("perf-db", resources.database_status === "ok" ? "正常" : "异常", "SELECT 1 检查");

    var jobStatusOrder = ["QUEUED", "CLAIMED", "RUNNING", "SUCCEEDED", "FAILED", "CANCELED", "EXPIRED"];
    var jobByStatus = jobs.by_status || {};
    renderOverviewBars("overview-job-status-rows", jobStatusOrder.map(function (status) {
      return { label: status, count: Number(jobByStatus[status] || 0), tone: overviewTone(status) };
    }));
    var sourceEntries = Object.keys(jobs.by_source || {}).map(function (source) {
      var group = jobs.by_source[source] || {};
      return { label: source, count: Number(group.total || 0), tone: source === "ai" ? "" : "muted" };
    }).sort(function (left, right) { return right.count - left.count; });
    renderOverviewBars("overview-job-source-rows", sourceEntries);

    byId("agent-machine-summary").textContent =
      "共 " + String(machineAgents.total || 0) + " 台 · 在线 " + String(machineAgents.online || 0) +
      " · 离线 " + String(machineAgents.offline || 0) +
      " · 盘点正常 " + String(machineAgents.inventory_ok || 0) +
      " · runtime 正常 " + String(machineAgents.runtime_ok || 0) +
      " · 凭据发现 " + String(machineAgents.secret_findings_total || 0);
    renderOverviewMachineRows(machineAgents);

    setOverviewMetric("ai-agent-diagnoses", String(ai.diagnoses_total || 0), "历史累计");
    setOverviewMetric("ai-agent-recent", String(ai.diagnosis_events_30d || 0), "近 30 天诊断事件");
    setOverviewMetric("ai-agent-human", String(ai.require_human || 0), "require_human 建议");
    var aiJobs = ai.jobs || {};
    setOverviewMetric(
      "ai-agent-jobs",
      String(aiJobs.total || 0),
      "AI 来源任务 · 活跃 " + String(aiJobs.active || 0)
    );
    renderOverviewBars("ai-agent-providers", (Array.isArray(ai.providers) ? ai.providers : []).map(function (item) {
      return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
    }));
    renderOverviewBars("ai-agent-actions", (Array.isArray(ai.actions) ? ai.actions : []).map(function (item) {
      return { label: item.action || "-", count: Number(item.count || 0), tone: "" };
    }));
    renderOverviewBars("ai-agent-risks", keyCountEntries(ai.risk_levels || {}, {
      low: "low（低）",
      medium: "medium（中）",
      high: "high（高）",
      critical: "critical（严重）",
      unknown: "unknown"
    }));
    renderOverviewBars("ai-agent-approvals", keyCountEntries(ai.approval_decisions || {}, {
      pending: "pending（待审批）",
      approved: "approved（已批准）",
      rejected: "rejected（已拒绝）",
      superseded: "superseded（被替代）"
    }));

    setMessage("已更新 · " + formatTime(data.generated_at), "overview-status-message");
  }

  function loadOverview() {
    setMessage("加载中...", "overview-status-message");
    return apiRequest("/api/v1/dashboard/overview").then(function (data) {
      renderOverview(data);
    }).catch(function (error) {
      var banner = byId("overview-health-banner");
      if (banner) banner.dataset.state = "error";
      var bannerTitle = byId("overview-health-title");
      if (bannerTitle) bannerTitle.textContent = "加载失败";
      var bannerReasons = byId("overview-health-reasons");
      if (bannerReasons) {
        bannerReasons.textContent = "数据面板加载失败: " + error.message + "；请点击刷新概览重试。";
      }
      setMessage("数据面板加载失败: " + error.message, "overview-status-message");
    });
  }

  function initOverviewPage() {
    var refresh = byId("refresh-overview");
    if (refresh) refresh.addEventListener("click", loadOverview);
    window.AIOPS_PAGE_REFRESH = loadOverview;
    return loadOverview();
  }

  // ---------------------------------------------------------------- users

  function restoreUsersStateFromLocation() {
    pagerFor("users", 20).offset = queryOffset();
    pagerFor("platformAudit", 20).offset = queryOffset("audit_offset");
  }

  function syncUsersUrl() {
    var values = {};
    var userOffset = pagerFor("users", 20).offset;
    var auditOffset = pagerFor("platformAudit", 20).offset;
    if (userOffset > 0) values.offset = String(userOffset);
    if (auditOffset > 0) values.audit_offset = String(auditOffset);
    syncQueryState(values);
  }

  function setUserMessage(message) {
    setNodeMessage(byId("user-admin-message"), message);
  }

  function splitCommaList(value) {
    return String(value || "").split(",")
      .map(function (item) { return item.trim(); })
      .filter(function (item) { return item; });
  }

  function rememberUserDraft(user, displayInput, roleSelect, activeInput, scopeInput) {
    if (!user || !user.user_id) return;
    state.userDrafts[user.user_id] = {
      display_name: displayInput.value,
      role: roleSelect.value,
      machine_scope: scopeInput.value,
      active: activeInput.checked
    };
  }

  function renderUsers() {
    var tbody = byId("user-rows");
    clearChildren(tbody);
    var pager = pagerFor("users", 20);
    var activeCount = state.users.filter(function (user) { return user.active; }).length;
    var adminCount = state.users.filter(function (user) { return user.role === "admin"; }).length;
    byId("user-admin-summary").textContent =
      "共 " + pager.total + " 个用户 · 本页启用 " + activeCount + " · 本页 admin " + adminCount;
    if (state.users.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无用户", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
    }
    state.users.forEach(function (user) {
      var draft = state.userDrafts[user.user_id] || null;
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
      displayInput.value = draft ? draft.display_name : (user.display_name || "");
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
      roleSelect.value = draft ? draft.role : user.role;
      roleCell.appendChild(roleSelect);
      row.appendChild(roleCell);
      var scopeCell = element("td", undefined, "cell-scope");
      var scopeInput = document.createElement("input");
      scopeInput.type = "text";
      scopeInput.className = "user-scope";
      scopeInput.value = draft ? draft.machine_scope : (user.machine_scope || []).join(", ");
      scopeCell.appendChild(scopeInput);
      row.appendChild(scopeCell);
      var activeCell = element("td", undefined, "cell-active");
      var activeInput = document.createElement("input");
      activeInput.type = "checkbox";
      activeInput.className = "user-active";
      activeInput.checked = draft ? Boolean(draft.active) : Boolean(user.active);
      var remember = function () {
        rememberUserDraft(user, displayInput, roleSelect, activeInput, scopeInput);
      };
      displayInput.addEventListener("input", remember);
      roleSelect.addEventListener("change", remember);
      scopeInput.addEventListener("input", remember);
      activeInput.addEventListener("change", remember);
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
    var pager = pagerFor("users", 20);
    return apiRequest(
      "/api/v1/users?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      state.users = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.users.length);
      renderUsers();
      renderPager("user-pagination", pager, loadUsers);
      syncUsersUrl();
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
      var pager = pagerFor("users", 20);
      pager.offset = Math.max(0, Math.floor(pager.total / pager.limit) * pager.limit);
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
      delete state.userDrafts[user.user_id];
      setUserMessage("用户已更新: " + user.username);
      return loadUsers();
    }).catch(function (error) {
      setUserMessage("更新用户失败: " + error.message);
    });
  }

  function renderPlatformAudit() {
    var tbody = byId("platform-audit-rows");
    clearChildren(tbody);
    var pager = pagerFor("platformAudit", 20);
    byId("platform-audit-total").textContent = "共 " + pager.total + " 条平台管理审计";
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
    var pager = pagerFor("platformAudit", 20);
    return apiRequest(
      "/api/v1/audit/platform?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      state.platformAudit = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.platformAudit.length);
      renderPlatformAudit();
      renderPager("platform-audit-pagination", pager, loadPlatformAudit);
      syncUsersUrl();
    }).catch(function (error) {
      setUserMessage("平台审计加载失败: " + error.message);
    });
  }

  function loadUsersSummary() {
    if (!state.principal || state.principal.role !== "admin") return Promise.resolve();
    if (!byId("users-kpi-total-value")) return Promise.resolve();
    setNodeMessage(byId("users-summary-message"), "加载中...");
    return apiRequest("/api/v1/dashboard/users/summary").then(function (data) {
      var byRole = data.by_role || {};
      var credentials = data.credentials || {};
      setOverviewMetric(
        "users-kpi-total",
        stringValue(data.total),
        "启用 " + stringValue(data.active) + " · 停用 " + stringValue(data.inactive)
      );
      setOverviewMetric(
        "users-kpi-active",
        stringValue(data.active),
        "启用 / 总用户 " + stringValue(data.total)
      );
      setOverviewMetric(
        "users-kpi-admin",
        stringValue(byRole.admin),
        "operator " + stringValue(byRole.operator) + " · viewer " + stringValue(byRole.viewer)
      );
      setOverviewMetric(
        "users-kpi-credential",
        stringValue(credentials.active),
        "总数 " + stringValue(credentials.total) +
          " · 过期 " + stringValue(credentials.expired) +
          " · 吊销 " + stringValue(credentials.revoked)
      );
      renderOverviewBars("users-chart-roles", [
        { label: "admin", count: Number(byRole.admin || 0), tone: "" },
        { label: "operator", count: Number(byRole.operator || 0), tone: "muted" },
        { label: "viewer", count: Number(byRole.viewer || 0), tone: "muted" }
      ]);
      renderOverviewBars("users-chart-active", [
        { label: "已启用用户", count: Number(data.active || 0), tone: "success" },
        { label: "已停用用户", count: Number(data.inactive || 0), tone: "muted" },
        { label: "配置机器范围", count: Number(data.scoped || 0), tone: "" },
        { label: "全机器范围", count: Number(data.unscoped || 0), tone: "muted" }
      ]);
      renderOverviewBars("users-chart-credentials", [
        { label: "有效凭据", count: Number(credentials.active || 0), tone: "success" },
        { label: "已过期凭据", count: Number(credentials.expired || 0), tone: "warning" },
        { label: "已吊销凭据", count: Number(credentials.revoked || 0), tone: "muted" }
      ]);
      setNodeMessage(byId("users-summary-message"), "已更新 · " + formatTime(data.generated_at));
    }).catch(function (error) {
      setNodeMessage(byId("users-summary-message"), "用户概览加载失败: " + error.message);
    });
  }

  function initUsersEntryPage() {
    if (!state.principal || state.principal.role !== "admin") {
      byId("user-entry-panel").classList.add("hidden");
      byId("forbidden-panel").classList.remove("hidden");
      return Promise.resolve();
    }
    var refresh = byId("refresh-users-summary");
    if (refresh) refresh.addEventListener("click", loadUsersSummary);
    window.AIOPS_PAGE_REFRESH = loadUsersSummary;
    return loadUsersSummary();
  }

  function initUsersPage() {
    restoreUsersStateFromLocation();
    if (state.principal.role !== "admin") {
      byId("user-admin-panel").classList.add("hidden");
      byId("forbidden-panel").classList.remove("hidden");
      return Promise.resolve();
    }
    byId("user-create-form").addEventListener("submit", createUser);
    byId("platform-audit-refresh").addEventListener("click", loadPlatformAudit);
    window.AIOPS_PAGE_REFRESH = loadUsers;
    return loadUsers();
  }

  // ---------------------------------------------------------------- audit

  function auditListFilterValues() {
    var values = {};
    var mapping = [
      ["incident_id", "audit-incident"],
      ["operator", "audit-operator"],
      ["event_type", "audit-event-type"],
      ["stage", "audit-stage"]
    ];
    mapping.forEach(function (pair) {
      var node = byId(pair[1]);
      if (!node) return;
      var value = trimmedValueOf(node);
      if (value) values[pair[0]] = value;
    });
    return values;
  }

  function restoreAuditListStateFromLocation() {
    var mapping = [
      ["incident_id", "audit-incident"],
      ["operator", "audit-operator"],
      ["event_type", "audit-event-type"],
      ["stage", "audit-stage"]
    ];
    mapping.forEach(function (pair) {
      var node = byId(pair[1]);
      if (node) node.value = queryText(pair[0]);
    });
    pagerFor("audit", 20).offset = queryOffset();
  }

  function syncAuditListUrl() {
    var values = auditListFilterValues();
    var offset = pagerFor("audit", 20).offset;
    if (offset > 0) values.offset = String(offset);
    syncQueryState(values);
  }

  function loadAudit() {
    if (!state.principal) return Promise.resolve();
    var pager = pagerFor("audit", 20);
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
    params.set("limit", String(pager.limit));
    params.set("offset", String(pager.offset));
    setMessage("查询中...", "audit-message");
    var auditTbody = byId("audit-rows");
    clearChildren(auditTbody);
    var auditLoadingRow = element("tr");
    var auditLoadingCell = element("td", "正在查询审计事件…", "empty-cell");
    auditLoadingCell.colSpan = 6;
    auditLoadingRow.appendChild(auditLoadingCell);
    auditTbody.appendChild(auditLoadingRow);
    return apiRequest("/api/v1/audit/events?" + params.toString()).then(function (data) {
      var tbody = byId("audit-rows");
      clearChildren(tbody);
      var items = data.items || [];
      pager.total = Number(data.total || items.length);
      syncAuditListUrl();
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
      renderPager("audit-pagination", pager, loadAudit);
      setMessage("共 " + pager.total + " 条审计事件", "audit-message");
    }).catch(function (error) {
      clearChildren(auditTbody);
      var auditErrorRow = element("tr");
      var auditErrorCell = element(
        "td",
        "审计查询失败: " + error.message + "，请调整筛选或重试",
        "empty-cell"
      );
      auditErrorCell.colSpan = 6;
      auditErrorRow.appendChild(auditErrorCell);
      auditTbody.appendChild(auditErrorRow);
      setMessage("审计查询失败: " + error.message, "audit-message");
    });
  }

  function initAuditPage() {
    restoreAuditListStateFromLocation();
    byId("audit-form").addEventListener("submit", function (event) {
      event.preventDefault();
      pagerFor("audit", 20).offset = 0;
      loadAudit();
    });
    window.AIOPS_PAGE_REFRESH = loadAudit;
    return loadAudit();
  }

  function loadAuditSummary() {
    if (!byId("audit-kpi-total-value")) return Promise.resolve();
    setMessage("加载中...", "audit-summary-message");
    return apiRequest("/api/v1/dashboard/audit/summary").then(function (data) {
      var byStage = data.by_stage || {};
      var byType = data.by_event_type || {};
      var byOperator = data.by_operator || {};
      setOverviewMetric(
        "audit-kpi-total",
        stringValue(data.total),
        "按当前机器范围统计"
      );
      setOverviewMetric(
        "audit-kpi-24h",
        stringValue(data.last_24h),
        "最近 24 小时事件"
      );
      setOverviewMetric(
        "audit-kpi-stages",
        String(Object.keys(byStage).length),
        "出现过的审计阶段数"
      );
      setOverviewMetric(
        "audit-kpi-operators",
        String(Object.keys(byOperator).length),
        "出现过的操作者数"
      );
      renderOverviewBars("audit-chart-stage", keyCountEntries(byStage));
      renderOverviewBars("audit-chart-event-type", keyCountEntries(byType));
      renderOverviewBars("audit-chart-operator", keyCountEntries(byOperator));
      renderSingleSeriesTrend("audit-chart-trend", data.trend || [], "事件数");
      setMessage("已更新 · " + formatTime(data.generated_at), "audit-summary-message");
    }).catch(function (error) {
      setMessage("审计概览加载失败: " + error.message, "audit-summary-message");
    });
  }

  function initAuditEntryPage() {
    var refresh = byId("refresh-audit-summary");
    if (refresh) refresh.addEventListener("click", loadAuditSummary);
    window.AIOPS_PAGE_REFRESH = loadAuditSummary;
    return loadAuditSummary();
  }

  // ---------------------------------------------------------------- network security

  var networkLoadErrors = [];
  var networkDriftRequestSeq = 0;
  var networkExposureDetailRequestSeq = 0;

  function setNetworkMessage(message) {
    setNodeMessage(byId("network-security-message"), message);
  }

  function networkQueryValue(id) {
    var node = byId(id);
    return node ? String(node.value || "").trim() : "";
  }

  function pushNetworkError(prefix, error) {
    networkLoadErrors.push(prefix + ": " + error.message);
    setNetworkMessage("部分数据加载失败: " + networkLoadErrors.join("；"));
  }

  function renderNetworkTableError(tbodyId, totalId, label, error, colSpan) {
    var tbody = byId(tbodyId);
    if (tbody) {
      clearChildren(tbody);
      var row = element("tr");
      var cell = element(
        "td",
        label + "加载失败: " + error.message + "，请稍后重试",
        "empty-cell"
      );
      cell.colSpan = colSpan;
      row.appendChild(cell);
      tbody.appendChild(row);
    }
    var total = byId(totalId);
    if (total) total.textContent = label + "加载失败";
  }

  function networkEventFilterValues() {
    var values = {};
    ["severity", "status", "sensor"].forEach(function (name) {
      var value = networkQueryValue("network-event-filter-" + name);
      if (value) values[name] = value;
    });
    return values;
  }

  function restoreNetworkEventStateFromLocation() {
    ["severity", "status", "sensor"].forEach(function (name) {
      var node = byId("network-event-filter-" + name);
      if (node) node.value = queryText(name);
    });
    pagerFor("networkEvents", 20).offset = queryOffset();
    pagerFor("networkAttackDaily", 20).offset = queryOffset("attack_offset");
  }

  function syncNetworkEventsUrl() {
    var values = networkEventFilterValues();
    var offset = pagerFor("networkEvents", 20).offset;
    if (offset > 0) values.offset = String(offset);
    var attackOffset = pagerFor("networkAttackDaily", 20).offset;
    if (attackOffset > 0) values.attack_offset = String(attackOffset);
    syncQueryState(values);
  }

  function restoreNetworkExposureStateFromLocation() {
    var severity = queryText("severity");
    var node = byId("network-finding-filter-severity");
    if (node) node.value = severity;
    pagerFor("networkFindings", 20).offset = queryOffset();
    pagerFor("networkExposure", 20).offset = queryOffset("exposure_offset");
    state.networkDriftMachine = queryText("drift_machine");
    state.networkExposureDetailMachine = queryText("detail_machine");
  }

  function syncNetworkExposureUrl() {
    var values = {};
    var severity = networkQueryValue("network-finding-filter-severity");
    if (severity) values.severity = severity;
    var findingOffset = pagerFor("networkFindings", 20).offset;
    var exposureOffset = pagerFor("networkExposure", 20).offset;
    if (findingOffset > 0) values.offset = String(findingOffset);
    if (exposureOffset > 0) values.exposure_offset = String(exposureOffset);
    if (state.networkDriftMachine) values.drift_machine = state.networkDriftMachine;
    if (state.networkExposureDetailMachine) {
      values.detail_machine = state.networkExposureDetailMachine;
    }
    syncQueryState(values);
  }

  function syncNetworkBlockUrl() {
    var offset = pagerFor("networkBlocks", 20).offset;
    syncQueryState(offset > 0 ? { offset: String(offset) } : {});
  }

  function renderNetworkOverview(data) {
    state.networkOverview = data || {};
    var events = state.networkOverview.events || {};
    var blocklist = state.networkOverview.blocklist || {};
    var exposure = state.networkOverview.exposure || {};
    var attacks = state.networkOverview.attacks || {};
    var today = attacks.today || {};
    var windowAttacks = attacks.window || {};
    if (!byId("network-kpi-status-value")) return;
    byId("network-kpi-status-value").textContent = stringValue(state.networkOverview.status);
    byId("network-kpi-status-sub").textContent = "综合攻击监控与暴露面";
    byId("network-kpi-events-value").textContent = stringValue(events.active);
    byId("network-kpi-events-sub").textContent =
      "共 " + stringValue(events.total) + " · 高危活跃 " + stringValue(events.high_risk_active);
    byId("network-kpi-high-value").textContent = stringValue(events.high_risk_active);
    byId("network-kpi-high-sub").textContent =
      "critical " + stringValue(events.active_critical) + " / high " + stringValue(events.active_high);
    byId("network-kpi-blocks-value").textContent = stringValue(blocklist.active);
    byId("network-kpi-blocks-sub").textContent =
      "待批准 " + stringValue(blocklist.proposed) + " · 已过期 " + stringValue(blocklist.expired);
    byId("network-kpi-findings-value").textContent = stringValue(exposure.high_risk_findings);
    byId("network-kpi-findings-sub").textContent =
      "全部 " + stringValue(exposure.findings_total) + " · 有盘点机器 " + stringValue(exposure.machines_with_inventory);
    byId("network-kpi-today-attacks-value").textContent = stringValue(today.attempts);
    byId("network-kpi-today-attacks-sub").textContent =
      "独立来源 " + stringValue(today.unique_sources) + " · 日期 " + stringValue(today.date);
    byId("network-kpi-today-blocked-value").textContent = stringValue(today.blocked);
    byId("network-kpi-today-blocked-sub").textContent =
      "UFW/sshd 拦截 · 已阻断来源 " + stringValue(today.unique_blocked_sources);
    byId("network-kpi-attacks-window-value").textContent = stringValue(windowAttacks.blocked);
    byId("network-kpi-attacks-window-sub").textContent =
      "7 天尝试 " + stringValue(windowAttacks.attempts) + " · 拦截 " + stringValue(windowAttacks.blocked);
    var attackTop = Array.isArray(attacks.top_sources) ? attacks.top_sources : [];
    byId("network-kpi-attack-sources-value").textContent =
      attackTop.length ? stringValue(attackTop[0].label) : "-";
    byId("network-kpi-attack-sources-sub").textContent =
      "Top 来源次数 " + (attackTop.length ? stringValue(attackTop[0].count) : "0") +
      " · 上报机器 " + stringValue(attacks.machines_reporting);
    var statusOrder = ["open", "acknowledged", "mitigated", "closed", "false_positive"];
    var eventByStatus = events.by_status || {};
    renderOverviewBars(
      "network-chart-event-status",
      statusOrder.map(function (status) {
        return { label: status, count: Number(eventByStatus[status] || 0), tone: overviewTone(status) };
      })
    );
    var severityOrder = ["critical", "high", "medium", "low", "info", "warning"];
    var eventBySeverity = events.by_severity || {};
    renderOverviewBars(
      "network-chart-event-severity",
      severityOrder.map(function (severity) {
        return { label: severity, count: Number(eventBySeverity[severity] || 0), tone: toneForSeverity(severity) };
      })
    );
    renderSingleSeriesTrend("network-chart-event-trend", events.trend || [], "事件数");
    renderAttackTrend("network-chart-attack-trend", attacks.trend || []);
    renderOverviewBars(
      "network-chart-attack-sources",
      attackTop.map(function (item) {
        return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
      })
    );
    renderOverviewBars(
      "network-chart-attack-types",
      (Array.isArray(attacks.top_event_types) ? attacks.top_event_types : []).map(function (item) {
        return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
      })
    );
    renderOverviewBars(
      "network-chart-finding-kind",
      keyCountEntries(exposure.findings_by_kind || {})
    );
    var findingBySeverity = exposure.findings_by_severity || {};
    renderOverviewBars(
      "network-chart-finding-severity",
      severityOrder.map(function (severity) {
        return { label: severity, count: Number(findingBySeverity[severity] || 0), tone: toneForSeverity(severity) };
      })
    );
    renderOverviewBars(
      "network-chart-top-sources",
      (Array.isArray(events.top_sources) ? events.top_sources : []).map(function (item) {
        return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
      })
    );
    renderOverviewBars(
      "network-chart-top-event-types",
      (Array.isArray(events.top_event_types) ? events.top_event_types : []).map(function (item) {
        return { label: item.label || "-", count: Number(item.count || 0), tone: "" };
      })
    );
    renderOverviewBars("network-chart-block-status", [
      { label: "active", count: Number(blocklist.active || 0), tone: "success" },
      { label: "proposed", count: Number(blocklist.proposed || 0), tone: "warning" },
      { label: "expired", count: Number(blocklist.expired || 0), tone: "muted" },
      { label: "revoked", count: Number(blocklist.revoked || 0), tone: "muted" }
    ]);
  }

  function loadNetworkOverview() {
    if (!byId("network-kpi-status-value")) return Promise.resolve();
    return apiRequest("/api/v1/network-security/overview").then(function (data) {
      renderNetworkOverview(data);
    }).catch(function (error) {
      pushNetworkError("总览", error);
    });
  }

  function renderNetworkEvents() {
    var tbody = byId("network-event-rows");
    clearChildren(tbody);
    var pager = pagerFor("networkEvents", 20);
    byId("network-event-total").textContent = "共 " + pager.total + " 条网络攻击监控事件";
    if (state.networkEvents.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无网络攻击监控事件", "empty-cell");
      emptyCell.colSpan = 11;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.networkEvents.forEach(function (event) {
      var row = element("tr");
      row.dataset.eventId = event.event_id;
      row.appendChild(element("td", event.event_id || "-", "cell-id"));
      var severityCell = element("td");
      severityCell.appendChild(badge(event.severity || "-", normalizeClass(event.severity)));
      row.appendChild(severityCell);
      row.appendChild(element("td", (event.sensor || "-") + " / " + (event.event_type || "-"), "cell-resource"));
      var traffic = (event.src_ip || "-") + " → " + (event.dst_ip || "-");
      if (event.dst_port !== null && event.dst_port !== undefined) traffic += ":" + event.dst_port;
      if (event.protocol) traffic += " / " + event.protocol;
      row.appendChild(element("td", traffic, "cell-code"));
      row.appendChild(element("td", event.action || "-", "cell-muted"));
      var statusCell = element("td");
      statusCell.appendChild(badge(event.status || "-", normalizeClass(event.status)));
      row.appendChild(statusCell);
      row.appendChild(element("td", stringValue(event.occurrences), "cell-num"));
      var machineCell = element("td");
      if (event.machine_id) {
        var machineHref = detailHrefWithContext(
          "/dashboard/machines/" + encodeURIComponent(event.machine_id)
        );
        var machineLink = rowLink(event.machine_id, machineHref);
        bindDetailNavigation(machineLink, machineHref);
        machineCell.appendChild(machineLink);
      } else {
        machineCell.textContent = "-";
      }
      row.appendChild(machineCell);
      var incidentCell = element("td");
      if (event.incident_id) {
        var incidentHref = detailHrefWithContext(
          "/dashboard/incidents/" + encodeURIComponent(event.incident_id)
        );
        var incidentLink = rowLink(event.incident_id, incidentHref);
        bindDetailNavigation(incidentLink, incidentHref);
        incidentCell.appendChild(incidentLink);
      } else {
        incidentCell.textContent = "-";
      }
      row.appendChild(incidentCell);
      row.appendChild(element("td", formatTime(event.occurred_at), "cell-nowrap"));
      var actionCell = element("td", undefined, "cell-actions");
      function addStatusButton(label, className, targetStatus) {
        var button = element("button", label, "secondary " + className);
        button.type = "button";
        button.addEventListener("click", function () {
          updateNetworkEventStatus(event.event_id, targetStatus);
        });
        actionCell.appendChild(button);
      }
      if (event.status === "open") addStatusButton("确认", "network-event-ack", "acknowledged");
      if (event.status === "open" || event.status === "acknowledged") {
        addStatusButton("处置", "network-event-mitigate", "mitigated");
      }
      if (event.status === "open" || event.status === "acknowledged" || event.status === "mitigated") {
        addStatusButton("关闭", "network-event-close", "closed");
      }
      if (event.status === "open" || event.status === "acknowledged") {
        addStatusButton("误报", "network-event-false-positive", "false_positive");
      }
      if (!actionCell.firstChild) actionCell.appendChild(element("span", "-", "cell-muted"));
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  function loadNetworkEvents() {
    if (!byId("network-event-rows")) return Promise.resolve();
    var pager = pagerFor("networkEvents", 20);
    var params = new URLSearchParams();
    var severity = networkQueryValue("network-event-filter-severity");
    var status = networkQueryValue("network-event-filter-status");
    var sensor = networkQueryValue("network-event-filter-sensor");
    if (severity) params.set("severity", severity);
    if (status) params.set("status", status);
    if (sensor) params.set("sensor", sensor);
    params.set("limit", String(pager.limit));
    params.set("offset", String(pager.offset));
    return apiRequest("/api/v1/network-security/events?" + params.toString()).then(function (data) {
      state.networkEvents = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.networkEvents.length);
      syncNetworkEventsUrl();
      renderNetworkEvents();
      renderPager("network-event-pagination", pager, loadNetworkEvents);
    }).catch(function (error) {
      renderNetworkTableError("network-event-rows", "network-event-total", "网络攻击事件", error, 11);
      pushNetworkError("网络事件", error);
    });
  }

  function renderNetworkAttackDaily() {
    var tbody = byId("network-attack-daily-rows");
    if (!tbody) return;
    clearChildren(tbody);
    var pager = pagerFor("networkAttackDaily", 20);
    byId("network-attack-daily-total").textContent = "共 " + pager.total + " 条每日攻击统计";
    var items = state.networkAttackDaily || [];
    if (!items.length) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无每日攻击拦截统计，请检查采集器与日志权限", "empty-cell");
      emptyCell.colSpan = 8;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    items.forEach(function (item) {
      var row = element("tr");
      row.appendChild(element("td", item.day || "-", "cell-nowrap"));
      var machineCell = element("td");
      var machineHref = detailHrefWithContext(
        "/dashboard/machines/" + encodeURIComponent(item.machine_id || "")
      );
      var machineLink = rowLink(item.machine_id || "-", machineHref);
      bindDetailNavigation(machineLink, machineHref);
      machineCell.appendChild(machineLink);
      row.appendChild(machineCell);
      row.appendChild(element("td", stringValue(item.attempts), "cell-num"));
      row.appendChild(element("td", stringValue(item.blocked), "cell-num"));
      row.appendChild(element("td", stringValue(item.unique_sources), "cell-num"));
      var typeParts = [];
      var byType = item.by_type || {};
      Object.keys(byType).forEach(function (key) {
        typeParts.push(key + " " + byType[key]);
      });
      row.appendChild(element("td", typeParts.length ? typeParts.join(" · ") : "-", "cell-resource"));
      var topParts = [];
      var topSources = Array.isArray(item.top_sources) ? item.top_sources : [];
      topSources.slice(0, 3).forEach(function (source) {
        topParts.push((source.ip || "-") + " x" + stringValue(source.count));
      });
      row.appendChild(element("td", topParts.length ? topParts.join(", ") : "-", "cell-code"));
      row.appendChild(element("td", formatTime(item.collected_at), "cell-nowrap"));
      tbody.appendChild(row);
    });
  }

  function loadNetworkAttackDaily() {
    if (!byId("network-attack-daily-rows")) return Promise.resolve();
    var pager = pagerFor("networkAttackDaily", 20);
    return apiRequest(
      "/api/v1/network-security/attacks?days=7&limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      state.networkAttackDaily = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.networkAttackDaily.length);
      renderNetworkAttackDaily();
      renderPager("network-attack-daily-pagination", pager, loadNetworkAttackDaily);
      syncNetworkEventsUrl();
    }).catch(function (error) {
      renderNetworkTableError(
        "network-attack-daily-rows",
        "network-attack-daily-total",
        "每日攻击统计",
        error,
        8
      );
      pushNetworkError("每日攻击统计", error);
    });
  }

  function createNetworkEvent(event) {
    event.preventDefault();
    var payload = {
      sensor: networkQueryValue("network-event-sensor"),
      event_type: networkQueryValue("network-event-type"),
      severity: byId("network-event-severity").value,
      action: byId("network-event-action").value,
      create_incident: byId("network-event-create-incident").checked
    };
    var srcIp = networkQueryValue("network-event-src-ip");
    var dstIp = networkQueryValue("network-event-dst-ip");
    var dstPort = networkQueryValue("network-event-dst-port");
    var protocol = networkQueryValue("network-event-protocol");
    var machineId = networkQueryValue("network-event-machine");
    if (srcIp) payload.src_ip = srcIp;
    if (dstIp) payload.dst_ip = dstIp;
    if (dstPort) payload.dst_port = Number(dstPort);
    if (protocol) payload.protocol = protocol;
    if (machineId) payload.machine_id = machineId;
    setNetworkMessage("正在记录网络事件...");
    apiRequest("/api/v1/network-security/events", { method: "POST", body: payload }).then(function (data) {
      var linked = data.incident_id ? "，Incident " + data.incident_id : "";
      var duplicate = data.duplicate ? "（重复事件，已累计次数）" : "";
      setNetworkMessage("事件已记录: " + data.event_id + linked + duplicate);
      byId("network-event-form").reset();
      byId("network-event-create-incident").checked = true;
      return Promise.all([loadNetworkEvents(), loadNetworkOverview()]);
    }).catch(function (error) {
      setNetworkMessage("记录网络事件失败: " + error.message);
    });
  }

  function updateNetworkEventStatus(eventId, targetStatus) {
    setNetworkMessage("正在更新事件状态...");
    apiRequest(
      "/api/v1/network-security/events/" + encodeURIComponent(eventId) + "/status",
      { method: "POST", body: { status: targetStatus } }
    ).then(function () {
      setNetworkMessage("事件状态已更新: " + eventId + " -> " + targetStatus);
      return Promise.all([loadNetworkEvents(), loadNetworkOverview()]);
    }).catch(function (error) {
      setNetworkMessage("更新事件状态失败: " + error.message);
    });
  }

  function renderNetworkBlocks() {
    var tbody = byId("network-block-rows");
    clearChildren(tbody);
    var pager = pagerFor("networkBlocks", 20);
    byId("network-block-total").textContent = "共 " + pager.total + " 条预防封禁记录";
    var isAdmin = state.principal && state.principal.role === "admin";
    if (state.networkBlocks.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无预防封禁记录", "empty-cell");
      emptyCell.colSpan = 9;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.networkBlocks.forEach(function (rule) {
      var row = element("tr");
      row.dataset.ruleId = rule.rule_id;
      var effective = rule.effective_status || rule.status || "-";
      row.appendChild(element("td", rule.rule_id || "-", "cell-id"));
      row.appendChild(element("td", (rule.indicator || "-") + " (" + (rule.indicator_type || "-") + ")", "cell-code"));
      row.appendChild(element("td", rule.reason || "-", "cell-resource"));
      var statusCell = element("td");
      statusCell.appendChild(badge(effective, normalizeClass(effective)));
      row.appendChild(statusCell);
      row.appendChild(element("td", rule.expires_at ? formatTime(rule.expires_at) : "无", "cell-nowrap"));
      row.appendChild(element("td", rule.created_by || "-", "cell-operator"));
      row.appendChild(element("td", rule.approved_by || "-", "cell-operator"));
      row.appendChild(element(
        "td",
        rule.enforcement === "requires_registered_action_job"
          ? "需受控 Action/Job"
          : stringValue(rule.enforcement),
        "cell-muted"
      ));
      var actionCell = element("td", undefined, "cell-actions");
      if (isAdmin && effective === "proposed") {
        var approveButton = element("button", "批准", "secondary network-block-approve");
        approveButton.type = "button";
        approveButton.addEventListener("click", function () {
          decideNetworkBlock(rule.rule_id, "approve");
        });
        actionCell.appendChild(approveButton);
      }
      if (isAdmin && (effective === "proposed" || effective === "active")) {
        var revokeButton = element("button", "撤销", "danger network-block-revoke");
        revokeButton.type = "button";
        revokeButton.addEventListener("click", function () {
          decideNetworkBlock(rule.rule_id, "revoke");
        });
        actionCell.appendChild(revokeButton);
      }
      if (!actionCell.firstChild) actionCell.appendChild(element("span", isAdmin ? "-" : "仅管理员", "cell-muted"));
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  function loadNetworkBlocks() {
    if (!byId("network-block-rows")) return Promise.resolve();
    var pager = pagerFor("networkBlocks", 20);
    return apiRequest(
      "/api/v1/network-security/blocklist?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      state.networkBlocks = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.networkBlocks.length);
      syncNetworkBlockUrl();
      renderNetworkBlocks();
      renderPager("network-block-pagination", pager, loadNetworkBlocks);
    }).catch(function (error) {
      renderNetworkTableError("network-block-rows", "network-block-total", "预防封禁名单", error, 9);
      pushNetworkError("封禁名单", error);
    });
  }

  function createNetworkBlock(event) {
    event.preventDefault();
    var payload = {
      indicator: networkQueryValue("network-block-indicator"),
      reason: networkQueryValue("network-block-reason")
    };
    var expiresInput = networkQueryValue("network-block-expires");
    if (expiresInput) {
      var parsedDate = new Date(expiresInput);
      if (Number.isNaN(parsedDate.getTime())) {
        setNodeMessage(byId("network-block-message"), "到期时间格式无效");
        return;
      }
      payload.expires_at = parsedDate.toISOString();
    }
    setNodeMessage(byId("network-block-message"), "正在提交封禁提议...");
    apiRequest("/api/v1/network-security/blocklist", { method: "POST", body: payload }).then(function (data) {
      setNodeMessage(byId("network-block-message"), "封禁提议已创建: " + data.rule_id + "（等待管理员批准）");
      byId("network-block-form").reset();
      return Promise.all([loadNetworkBlocks(), loadNetworkOverview()]);
    }).catch(function (error) {
      setNodeMessage(byId("network-block-message"), "创建封禁提议失败: " + error.message);
    });
  }

  function decideNetworkBlock(ruleId, decision) {
    setNodeMessage(byId("network-block-message"), "正在更新封禁状态...");
    apiRequest(
      "/api/v1/network-security/blocklist/" + encodeURIComponent(ruleId) + "/" + decision,
      { method: "POST" }
    ).then(function (data) {
      setNodeMessage(byId("network-block-message"), "封禁状态已更新: " + ruleId + " -> " + data.effective_status);
      return Promise.all([loadNetworkBlocks(), loadNetworkOverview()]);
    }).catch(function (error) {
      setNodeMessage(byId("network-block-message"), "更新封禁状态失败: " + error.message);
    });
  }

  function renderNetworkFindings() {
    var tbody = byId("network-finding-rows");
    clearChildren(tbody);
    var pager = pagerFor("networkFindings", 20);
    byId("network-finding-total").textContent = "共 " + pager.total + " 条网络暴露风险发现";
    if (state.networkFindings.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无网络暴露风险发现", "empty-cell");
      emptyCell.colSpan = 6;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.networkFindings.forEach(function (finding) {
      var row = element("tr");
      row.dataset.findingId = finding.finding_id;
      var severityCell = element("td");
      severityCell.appendChild(badge(finding.severity || "-", normalizeClass(finding.severity)));
      row.appendChild(severityCell);
      row.appendChild(element("td", finding.kind || "-", "cell-code"));
      var machineCell = element("td");
      var machineHref = detailHrefWithContext(
        "/dashboard/machines/" + encodeURIComponent(finding.machine_id || "")
      );
      var machineLink = rowLink(finding.machine_id || "-", machineHref);
      bindDetailNavigation(machineLink, machineHref);
      machineCell.appendChild(machineLink);
      row.appendChild(machineCell);
      row.appendChild(element("td", finding.title || "-", "cell-resource"));
      row.appendChild(element("td", finding.recommendation || "-", "cell-resource"));
      row.appendChild(element("td", finding.key || "-", "cell-code"));
      tbody.appendChild(row);
    });
  }

  function loadNetworkFindings() {
    if (!byId("network-finding-rows")) return Promise.resolve();
    var pager = pagerFor("networkFindings", 20);
    var params = new URLSearchParams();
    var severity = networkQueryValue("network-finding-filter-severity");
    if (severity) params.set("severity", severity);
    params.set("limit", String(pager.limit));
    params.set("offset", String(pager.offset));
    return apiRequest("/api/v1/network-security/findings?" + params.toString()).then(function (data) {
      state.networkFindings = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.networkFindings.length);
      syncNetworkExposureUrl();
      renderNetworkFindings();
      renderPager("network-finding-pagination", pager, loadNetworkFindings);
    }).catch(function (error) {
      renderNetworkTableError("network-finding-rows", "network-finding-total", "暴露风险发现", error, 6);
      pushNetworkError("暴露发现", error);
    });
  }

  function renderNetworkExposure() {
    var tbody = byId("network-exposure-rows");
    clearChildren(tbody);
    var pager = pagerFor("networkExposure", 20);
    byId("network-exposure-total").textContent = "共 " + pager.total + " 台机器";
    if (state.networkExposure.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无机器网络暴露面", "empty-cell");
      emptyCell.colSpan = 9;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    state.networkExposure.forEach(function (item) {
      var row = element("tr");
      row.dataset.machineId = item.machine_id;
      var machineCell = element("td");
      var machineHref = detailHrefWithContext(
        "/dashboard/machines/" + encodeURIComponent(item.machine_id || "")
      );
      var machineLink = rowLink(item.machine_id || "-", machineHref);
      bindDetailNavigation(machineLink, machineHref);
      machineCell.appendChild(machineLink);
      row.appendChild(machineCell);
      row.appendChild(element("td", item.address || "-", "cell-muted"));
      row.appendChild(element("td", item.available ? formatTime(item.inventory_received_at) : "未上报盘点", "cell-nowrap"));
      var counts = item.counts || {};
      row.appendChild(element("td", stringValue(counts.listening_ports), "cell-num"));
      row.appendChild(element("td", stringValue(counts.services), "cell-num"));
      row.appendChild(element("td", stringValue(counts.certificates), "cell-num"));
      row.appendChild(element("td", stringValue(counts.firewall_rules), "cell-num"));
      var findingCounts = item.finding_counts || {};
      row.appendChild(element(
        "td",
        "高危 " + stringValue(findingCounts.high_risk) + " / 全部 " + stringValue(findingCounts.total),
        "cell-num"
      ));
      var actionCell = element("td", undefined, "cell-actions");
      var driftButton = element("button", "查看漂移", "secondary network-exposure-drift");
      driftButton.type = "button";
      driftButton.addEventListener("click", function () {
        loadNetworkDrift(item.machine_id);
      });
      actionCell.appendChild(driftButton);
      var detailButton = element("button", "暴露明细", "secondary network-exposure-detail");
      detailButton.type = "button";
      detailButton.addEventListener("click", function () {
        loadNetworkExposureDetail(item.machine_id);
      });
      actionCell.appendChild(detailButton);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  function loadNetworkExposure() {
    if (!byId("network-exposure-rows")) return Promise.resolve();
    var pager = pagerFor("networkExposure", 20);
    return apiRequest(
      "/api/v1/network-security/exposure?limit=" + encodeURIComponent(String(pager.limit)) +
      "&offset=" + encodeURIComponent(String(pager.offset))
    ).then(function (data) {
      state.networkExposure = Array.isArray(data.items) ? data.items : [];
      pager.total = Number(data.total || state.networkExposure.length);
      syncNetworkExposureUrl();
      renderNetworkExposure();
      renderPager("network-exposure-pagination", pager, loadNetworkExposure);
    }).catch(function (error) {
      renderNetworkTableError("network-exposure-rows", "network-exposure-total", "机器暴露面", error, 9);
      pushNetworkError("暴露面", error);
    });
  }

  function loadNetworkDrift(machineId) {
    if (!machineId) return Promise.resolve();
    state.networkDriftMachine = machineId;
    syncNetworkExposureUrl();
    var requestSeq = ++networkDriftRequestSeq;
    setNodeMessage(byId("network-drift-message"), "正在加载 " + machineId + " 网络漂移...");
    return apiRequest(
      "/api/v1/network-security/machines/" + encodeURIComponent(machineId) + "/drift"
    ).then(function (data) {
      if (requestSeq !== networkDriftRequestSeq) return;
      byId("network-drift").textContent = JSON.stringify(data, null, 2);
      setNodeMessage(
        byId("network-drift-message"),
        data.available === false
          ? "暂无前序快照，无法计算漂移"
          : (data.drift ? "检测到网络漂移" : "与上一快照无漂移")
      );
    }).catch(function (error) {
      if (requestSeq !== networkDriftRequestSeq) return;
      byId("network-drift").textContent = "-";
      setNodeMessage(byId("network-drift-message"), "漂移加载失败: " + error.message);
    });
  }

  function loadNetworkExposureDetail(machineId) {
    if (!machineId) return Promise.resolve();
    state.networkExposureDetailMachine = machineId;
    syncNetworkExposureUrl();
    var requestSeq = ++networkExposureDetailRequestSeq;
    setNodeMessage(byId("network-exposure-detail-message"), "正在加载 " + machineId + " 暴露明细...");
    return apiRequest(
      "/api/v1/network-security/exposure/" + encodeURIComponent(machineId)
    ).then(function (data) {
      if (requestSeq !== networkExposureDetailRequestSeq) return;
      byId("network-exposure-detail").textContent = JSON.stringify(data, null, 2);
      setNodeMessage(
        byId("network-exposure-detail-message"),
        data.available ? "暴露明细已加载: " + machineId : "机器尚无盘点数据: " + machineId
      );
    }).catch(function (error) {
      if (requestSeq !== networkExposureDetailRequestSeq) return;
      byId("network-exposure-detail").textContent = "-";
      setNodeMessage(byId("network-exposure-detail-message"), "暴露明细加载失败: " + error.message);
    });
  }

  function loadNetworkSecurityOverview() {
    networkLoadErrors = [];
    setNetworkMessage("加载中...");
    return loadNetworkOverview().then(function () {
      if (!networkLoadErrors.length) setNetworkMessage("网络安全数据已刷新");
    });
  }

  function initNetworkSecurityEntryPage() {
    var refresh = byId("refresh-network-overview");
    if (refresh) refresh.addEventListener("click", loadNetworkSecurityOverview);
    window.AIOPS_PAGE_REFRESH = loadNetworkSecurityOverview;
    return loadNetworkSecurityOverview();
  }

  function initNetworkSecurityEventsPage() {
    restoreNetworkEventStateFromLocation();
    var form = byId("network-event-form");
    if (form) form.addEventListener("submit", createNetworkEvent);
    var filters = byId("network-event-filters");
    if (filters) {
      filters.addEventListener("submit", function (event) {
        event.preventDefault();
        pagerFor("networkEvents", 20).offset = 0;
        loadNetworkEvents();
      });
    }
    var refresh = byId("refresh-network-events");
    var loadEventsPage = function () {
      networkLoadErrors = [];
      setNetworkMessage("加载中...");
      return Promise.all([loadNetworkEvents(), loadNetworkAttackDaily()]).then(function () {
        if (!networkLoadErrors.length) setNetworkMessage("网络攻击事件已刷新");
      });
    };
    if (refresh) refresh.addEventListener("click", loadEventsPage);
    window.AIOPS_PAGE_REFRESH = loadEventsPage;
    return loadEventsPage();
  }

  function initNetworkSecurityBlocklistPage() {
    pagerFor("networkBlocks", 20).offset = queryOffset();
    var form = byId("network-block-form");
    if (form) form.addEventListener("submit", createNetworkBlock);
    var refresh = byId("refresh-network-blocklist");
    var loadBlocksPage = function () {
      networkLoadErrors = [];
      setNetworkMessage("加载中...");
      return loadNetworkBlocks().then(function () {
        if (!networkLoadErrors.length) setNetworkMessage("预防封禁名单已刷新");
      });
    };
    if (refresh) refresh.addEventListener("click", loadBlocksPage);
    window.AIOPS_PAGE_REFRESH = loadBlocksPage;
    return loadBlocksPage();
  }

  function initNetworkSecurityExposurePage() {
    restoreNetworkExposureStateFromLocation();
    var filters = byId("network-finding-filters");
    if (filters) {
      filters.addEventListener("submit", function (event) {
        event.preventDefault();
        pagerFor("networkFindings", 20).offset = 0;
        loadNetworkFindings();
      });
    }
    var loadBoth = function () {
      networkLoadErrors = [];
      setNetworkMessage("加载中...");
      return Promise.all([loadNetworkFindings(), loadNetworkExposure()]).then(function () {
        if (!networkLoadErrors.length) setNetworkMessage("暴露面与风险发现已刷新");
        var restored = [];
        if (state.networkDriftMachine) {
          restored.push(loadNetworkDrift(state.networkDriftMachine));
        }
        if (state.networkExposureDetailMachine) {
          restored.push(loadNetworkExposureDetail(state.networkExposureDetailMachine));
        }
        return Promise.all(restored);
      });
    };
    var refresh = byId("refresh-network-exposure");
    if (refresh) refresh.addEventListener("click", loadBoth);
    window.AIOPS_PAGE_REFRESH = loadBoth;
    return loadBoth();
  }

  // ---------------------------------------------------------------- boot

  function initPage() {
    if (PAGE === "overview") return initOverviewPage();
    if (PAGE === "incidents") return initIncidentsEntryPage();
    if (PAGE === "incidents-list") return initIncidentsPage();
    if (PAGE === "incident") return initIncidentPage();
    if (PAGE === "machines") return initMachinesEntryPage();
    if (PAGE === "machines-list") return initMachinesPage();
    if (PAGE === "machine") return initMachinePage();
    if (PAGE === "network-security") return initNetworkSecurityEntryPage();
    if (PAGE === "network-security-events") return initNetworkSecurityEventsPage();
    if (PAGE === "network-security-blocklist") return initNetworkSecurityBlocklistPage();
    if (PAGE === "network-security-exposure") return initNetworkSecurityExposurePage();
    if (PAGE === "users") return initUsersEntryPage();
    if (PAGE === "users-manage") return initUsersPage();
    if (PAGE === "audit") return initAuditEntryPage();
    if (PAGE === "audit-events") return initAuditPage();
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
    state.pendingScrollRestore = listScrollParamFromLocation();
    return loadWhoami().then(function () {
      showAppScreen();
      connectRealtime();
      return initPage().then(function () {
        restoreRememberedScroll();
      });
    }).catch(function (error) {
      var message = error.message && error.message.indexOf("AUTH_NOT_CONFIGURED") >= 0
        ? "服务端尚未配置管理员登录凭据。"
        : "";
      showLoginView(message);
    });
  }

  window.AIOPS_DASHBOARD = {
    approvalActionable: approvalActionable,
    approvalBlockedReason: approvalBlockedReason,
    buildGuidanceImpact: buildGuidanceImpact,
    deriveIncidentView: deriveIncidentView,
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
