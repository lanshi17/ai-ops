(function () {
  "use strict";

  var state = {
    token: "",
    principal: null,
    machines: [],
    incidents: [],
    selectedIncidentId: null,
    selectedMachineId: null,
    users: [],
    selectedTokenUser: null,
    tokenCreateUser: null,
    platformAudit: [],
    offset: 0,
    limit: 50,
    total: 0
  };
  var STACKSTORM_UI_URL = typeof window.AIOPS_STACKSTORM_UI_URL === "string"
    ? window.AIOPS_STACKSTORM_UI_URL
    : "";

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
    if (/加载中|正在刷新|提交中/.test(text)) return "loading";
    if (/已保存|已清除|已创建|已更新|已吊销|已确认|已提交|已人工关闭|已注册|成功/.test(text)) {
      return "success";
    }
    return "";
  }

  function setNodeMessage(node, message) {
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

  function setMessage(message) {
    setNodeMessage(byId("status-message"), message);
  }

  function clearChildren(node) {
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

  function rowLink(text) {
    var button = element("button", text, "row-link");
    button.type = "button";
    return button;
  }

  function setIdentity(text, authenticated) {
    var identity = byId("current-user");
    identity.textContent = text;
    identity.classList.toggle("is-authenticated", Boolean(authenticated));
  }

  function formatTime(value) {
    if (!value) return "-";
    var date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString();
  }

  function apiHeaders() {
    var headers = { "Content-Type": "application/json" };
    if (state.token) headers.Authorization = "Bearer " + state.token;
    return headers;
  }

  async function apiRequest(path, options) {
    var opts = options || {};
    var response = await fetch(path, {
      method: opts.method || "GET",
      headers: apiHeaders(),
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    var body = null;
    try {
      body = await response.json();
    } catch (error) {
      body = null;
    }
    if (!response.ok) {
      var message = body && body.message ? body.message : ("HTTP " + response.status);
      if (body && body.code) message = body.code + ": " + message;
      throw new Error(message);
    }
    return body;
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
      var value = byId(pair[1]).value.trim();
      if (value) params.set(pair[0], value);
    });
    var fromValue = byId("filter-from").value;
    var toValue = byId("filter-to").value;
    if (fromValue) params.set("from", new Date(fromValue).toISOString());
    if (toValue) params.set("to", new Date(toValue).toISOString());
    params.set("limit", String(state.limit));
    params.set("offset", String(state.offset));
    return params.toString();
  }

  async function loadIncidents() {
    if (!state.token) {
      setMessage("请输入 Incident API Token。");
      return;
    }
    setMessage("加载中...");
    try {
      var data = await apiRequest("/api/v1/incidents?" + buildIncidentQuery());
      state.incidents = Array.isArray(data.items) ? data.items : [];
      state.total = Number(data.total || 0);
      renderIncidents();
      renderPagination();
      setMessage("共 " + state.total + " 条 Incident");
    } catch (error) {
      setMessage("加载失败: " + error.message);
    }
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
      var idCell = element("td", undefined, "cell-id");
      idCell.appendChild(rowLink(incident.incident_id));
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
      row.addEventListener("click", function () {
        openIncident(incident.incident_id);
      });
      tbody.appendChild(row);
    });
  }

  function renderPagination() {
    var container = byId("pagination");
    clearChildren(container);
    var previous = element("button", "上一页", "secondary");
    previous.disabled = state.offset <= 0;
    previous.addEventListener("click", function () {
      state.offset = Math.max(0, state.offset - state.limit);
      loadIncidents();
    });
    var next = element("button", "下一页", "secondary");
    next.disabled = state.offset + state.limit >= state.total;
    next.addEventListener("click", function () {
      state.offset += state.limit;
      loadIncidents();
    });
    container.appendChild(previous);
    container.appendChild(element("span", "第 " + (state.offset + 1) + " - " + Math.min(state.offset + state.limit, state.total) + " 条，共 " + state.total + " 条", "pagination-summary"));
    container.appendChild(next);
  }

  async function openIncident(incidentId) {
    state.selectedIncidentId = incidentId;
    byId("detail-panel").classList.remove("hidden");
    try {
      var results = await Promise.all([
        apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId)),
        apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/timeline"),
        apiRequest("/api/v1/incidents/" + encodeURIComponent(incidentId) + "/approvals")
      ]);
      renderDetail(results[0], results[1].events || [], results[2].approvals || []);
    } catch (error) {
      setMessage("读取 Incident 详情失败: " + error.message);
    }
  }

  function renderDetail(incident, events, approvals) {
    byId("detail-title").textContent = "Incident " + incident.incident_id + " · " + incident.status;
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

  function currentOperator() {
    if (state.principal && state.principal.auth_method === "user_token") {
      return state.principal.username;
    }
    var operator = window.prompt("请输入操作者身份（operator）");
    return operator && operator.trim() ? operator.trim() : null;
  }

  function newRequestId(prefix) {
    return prefix + "-" + String(Date.now()) + "-" + Math.random().toString(16).slice(2, 10);
  }

  function renderIncidentActions(incident) {
    var container = byId("incident-actions");
    clearChildren(container);
    if (incident.machine_id) {
      var machineButton = element("button", "查看机器详情", "secondary");
      machineButton.type = "button";
      machineButton.addEventListener("click", function () {
        openMachine(incident.machine_id);
      });
      container.appendChild(machineButton);
    }
    if (!incidentMutable(incident)) {
      container.appendChild(element("span", "Incident 已终态，无可用操作", "meta"));
      return;
    }
    var ackButton = element("button", "确认告警");
    ackButton.type = "button";
    ackButton.addEventListener("click", function () {
      submitAck(incident.incident_id);
    });
    var closeButton = element("button", "人工关闭", "danger");
    closeButton.type = "button";
    closeButton.addEventListener("click", function () {
      submitManualClose(incident.incident_id);
    });
    container.appendChild(ackButton);
    container.appendChild(closeButton);
  }

  async function submitAck(incidentId) {
    var operator = currentOperator();
    if (!operator) return;
    var note = window.prompt("确认备注（可选，将写入时间线）", "");
    if (note === null) return;
    try {
      await apiRequest(
        "/api/v1/incidents/" + encodeURIComponent(incidentId) + "/ack",
        {
          method: "POST",
          body: {
            request_id: newRequestId("dash-ack"),
            operator: operator,
            note: note.trim() ? note.trim() : null
          }
        }
      );
      setMessage("告警已确认，正在刷新...");
      await loadIncidents();
      await openIncident(incidentId);
    } catch (error) {
      setMessage("确认失败: " + error.message);
    }
  }

  async function submitManualClose(incidentId) {
    var operator = currentOperator();
    if (!operator) return;
    var note = window.prompt("请输入人工关闭说明（必填，将写入时间线与 resolution）");
    if (!note || !note.trim()) {
      setMessage("人工关闭需要填写说明。");
      return;
    }
    var text = note.trim();
    try {
      await apiRequest(
        "/api/v1/incidents/" + encodeURIComponent(incidentId) + "/resolve",
        {
          method: "POST",
          body: {
            request_id: newRequestId("dash-close"),
            operator: operator,
            manual_close: true,
            resolution: "manual disposition from Incident Dashboard: " + text,
            note: text
          }
        }
      );
      setMessage("Incident 已人工关闭，正在刷新...");
      await loadIncidents();
      await openIncident(incidentId);
    } catch (error) {
      setMessage("人工关闭失败: " + error.message);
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
    var rejectButton = element("button", "拒绝", "danger");
    approveButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "approve");
    });
    rejectButton.addEventListener("click", function () {
      submitDecision(incident.incident_id, approval, "reject");
    });
    actions.appendChild(approveButton);
    actions.appendChild(rejectButton);
    card.appendChild(actions);
    return card;
  }

  async function submitDecision(incidentId, approval, decision) {
    var operator = currentOperator();
    if (!operator) return;
    var payload = {
      approval_id: approval.approval_id,
      approved_action: approval.approved_action,
      approved_params_hash: approval.approved_params_hash,
      operator: operator
    };
    if (decision === "reject") {
      payload.reason = "rejected from Incident Dashboard";
    }
    try {
      await apiRequest(
        "/api/v1/incidents/" + encodeURIComponent(incidentId) + "/" + decision,
        { method: "POST", body: payload }
      );
      setMessage("审批已提交，正在刷新...");
      await loadIncidents();
      await openIncident(incidentId);
    } catch (error) {
      setMessage("审批提交失败: " + error.message);
    }
  }

  async function loadAudit() {
    if (!state.token) {
      setMessage("请输入 Incident API Token。");
      return;
    }
    var params = new URLSearchParams();
    var fields = [
      ["incident_id", "audit-incident"],
      ["operator", "audit-operator"],
      ["event_type", "audit-event-type"],
      ["stage", "audit-stage"]
    ];
    fields.forEach(function (pair) {
      var value = byId(pair[1]).value.trim();
      if (value) params.set(pair[0], value);
    });
    params.set("limit", "200");
    try {
      var data = await apiRequest("/api/v1/audit/events?" + params.toString());
      var tbody = byId("audit-rows");
      clearChildren(tbody);
      var auditItems = data.items || [];
      if (auditItems.length === 0) {
        var emptyRow = element("tr");
        var emptyCell = element("td", "没有匹配的审计事件", "empty-cell");
        emptyCell.colSpan = 6;
        emptyRow.appendChild(emptyCell);
        tbody.appendChild(emptyRow);
        return;
      }
      auditItems.forEach(function (event) {
        var row = element("tr");
        row.appendChild(element("td", formatTime(event.created_at), "cell-nowrap"));
        row.appendChild(element("td", event.incident_id, "cell-id"));
        row.appendChild(element("td", event.stage, "cell-muted"));
        row.appendChild(element("td", event.event_type, "cell-code"));
        row.appendChild(element("td", event.operator, "cell-operator"));
        row.appendChild(element("td", event.request_id || "-", "cell-code"));
        tbody.appendChild(row);
      });
    } catch (error) {
      setMessage("审计查询失败: " + error.message);
    }
  }

  function saveToken() {
    state.token = byId("api-token").value.trim();
    try {
      if (state.token) window.sessionStorage.setItem("aiops_api_token", state.token);
      else window.sessionStorage.removeItem("aiops_api_token");
    } catch (error) {
      // Session storage may be unavailable; keep the in-memory token only.
    }
    setMessage(state.token ? "Token 已保存到本标签页会话。" : "Token 已清空。");
  }

  async function loadWhoami() {
    if (!state.token) {
      state.principal = null;
      setIdentity("未认证", false);
      hideUserAdmin();
      return;
    }
    try {
      var data = await apiRequest("/api/v1/auth/whoami");
      state.principal = data;
      var scopeText = Array.isArray(data.machine_scope) && data.machine_scope.length
        ? " · 机器 " + data.machine_scope.join(", ")
        : "";
      setIdentity((data.display_name || data.username) + " · " + data.role + scopeText, true);
      if (data.role === "admin") {
        byId("user-admin-panel").classList.remove("hidden");
        byId("nav-user-admin").classList.remove("hidden");
        await loadUsers();
      } else {
        hideUserAdmin();
      }
    } catch (error) {
      state.principal = null;
      setIdentity("未认证", false);
      hideUserAdmin();
    }
  }

  function setUserMessage(message) {
    setNodeMessage(byId("user-admin-message"), message);
  }

  function hideUserAdmin() {
    byId("user-admin-panel").classList.add("hidden");
    byId("nav-user-admin").classList.add("hidden");
    byId("user-token-panel").classList.add("hidden");
    byId("user-token-list-panel").classList.add("hidden");
    byId("user-token-create-panel").classList.add("hidden");
    byId("user-token-value").textContent = "";
    byId("user-token-warning").textContent = "";
    byId("user-admin-summary").textContent = "";
    clearChildren(byId("user-rows"));
    clearChildren(byId("user-token-rows"));
    clearChildren(byId("platform-audit-rows"));
    state.users = [];
    state.selectedTokenUser = null;
    state.tokenCreateUser = null;
    state.platformAudit = [];
  }

  function splitCommaList(value) {
    return String(value || "").split(",")
      .map(function (item) { return item.trim(); })
      .filter(function (item) { return item; });
  }

  function showNewToken(tokenData) {
    var username = tokenData.user ? tokenData.user.username : tokenData.user_id;
    byId("user-token-warning").textContent =
      "用户 " + username + " · 标签 " + tokenData.label +
      " · 前缀 " + tokenData.token_prefix +
      " · 只显示一次，请立即存入密钥管理器。";
    byId("user-token-value").textContent = tokenData.token || "";
    byId("user-token-panel").classList.remove("hidden");
  }

  function dismissNewToken() {
    byId("user-token-value").textContent = "";
    byId("user-token-warning").textContent = "";
    byId("user-token-panel").classList.add("hidden");
  }

  function renderUsers() {
    var tbody = byId("user-rows");
    clearChildren(tbody);
    var activeCount = state.users.filter(function (user) { return user.active; }).length;
    var adminCount = state.users.filter(function (user) { return user.role === "admin"; }).length;
    byId("user-admin-summary").textContent =
      "共 " + state.users.length + " 个用户 · 启用 " + activeCount +
      " · admin " + adminCount;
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
      var tokenButton = element("button", "创建 Token", "secondary user-token-create");
      tokenButton.type = "button";
      tokenButton.addEventListener("click", function () {
        openTokenCreate(user);
      });
      actionCell.appendChild(tokenButton);
      var manageButton = element("button", "Token 列表", "secondary user-token-manage");
      manageButton.type = "button";
      manageButton.addEventListener("click", function () {
        loadTokens(user.user_id);
      });
      actionCell.appendChild(manageButton);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
    if (state.selectedTokenUser) {
      var selected = state.users.some(function (item) {
        return item.user_id === state.selectedTokenUser;
      });
      if (selected) loadTokens(state.selectedTokenUser);
      else {
        state.selectedTokenUser = null;
        byId("user-token-list-panel").classList.add("hidden");
      }
    }
  }

  async function loadUsers() {
    try {
      var data = await apiRequest("/api/v1/users");
      state.users = Array.isArray(data.items) ? data.items : [];
      renderUsers();
      loadPlatformAudit();
    } catch (error) {
      setUserMessage("用户加载失败: " + error.message);
    }
  }

  async function createUser(event) {
    event.preventDefault();
    var payload = {
      username: byId("user-username").value.trim(),
      display_name: byId("user-display-name").value.trim() || null,
      role: byId("user-role").value,
      active: byId("user-active").checked,
      machine_scope: splitCommaList(byId("user-machine-scope").value)
    };
    try {
      var data = await apiRequest("/api/v1/users", { method: "POST", body: payload });
      setUserMessage("用户已创建: " + data.username);
      byId("user-create-form").reset();
      byId("user-active").checked = true;
      await loadUsers();
    } catch (error) {
      setUserMessage("创建用户失败: " + error.message);
    }
  }

  async function saveUser(user, displayInput, roleSelect, activeInput, scopeInput) {
    try {
      await apiRequest("/api/v1/users/" + encodeURIComponent(user.user_id), {
        method: "PATCH",
        body: {
          display_name: displayInput.value.trim() || null,
          role: roleSelect.value,
          active: activeInput.checked,
          machine_scope: splitCommaList(scopeInput.value)
        }
      });
      setUserMessage("用户已更新: " + user.username);
      await loadUsers();
      await loadPlatformAudit();
    } catch (error) {
      setUserMessage("更新用户失败: " + error.message);
    }
  }

  function openTokenCreate(user) {
    state.tokenCreateUser = user.user_id;
    byId("user-token-create-title").textContent =
      "为用户 " + user.username + " 创建 Token";
    byId("user-token-create-form").reset();
    byId("user-token-create-panel").classList.remove("hidden");
    byId("token-label").focus();
  }

  function closeTokenCreate() {
    state.tokenCreateUser = null;
    byId("user-token-create-form").reset();
    byId("user-token-create-panel").classList.add("hidden");
  }

  async function createUserToken(event) {
    event.preventDefault();
    if (!state.tokenCreateUser) {
      setUserMessage("请选择要创建 Token 的用户");
      return;
    }
    var userId = state.tokenCreateUser;
    var label = byId("token-label").value.trim() || "dashboard";
    var expiryRaw = byId("token-expires").value.trim();
    var payload = { label: label };
    if (expiryRaw) {
      var expiry = new Date(expiryRaw);
      if (isNaN(expiry.getTime())) {
        setUserMessage("过期时间无效");
        return;
      }
      payload.expires_at = expiry.toISOString();
    }
    try {
      var data = await apiRequest(
        "/api/v1/users/" + encodeURIComponent(userId) + "/tokens",
        { method: "POST", body: payload }
      );
      showNewToken(data);
      setUserMessage("Token 已创建: " + label);
      closeTokenCreate();
      await loadTokens(userId);
      await loadPlatformAudit();
    } catch (error) {
      setUserMessage("创建 Token 失败: " + error.message);
    }
  }

  function renderTokens(tokens) {
    var tbody = byId("user-token-rows");
    clearChildren(tbody);
    if (tokens.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无 Token", "empty-cell");
      emptyCell.colSpan = 8;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
      return;
    }
    tokens.forEach(function (token) {
      var row = element("tr");
      row.dataset.tokenId = token.token_id;
      row.appendChild(element("td", token.token_id, "cell-id"));
      row.appendChild(element("td", token.label));
      row.appendChild(element("td", token.token_prefix, "cell-code"));
      row.appendChild(element("td", formatTime(token.created_at), "cell-nowrap"));
      row.appendChild(element("td", formatTime(token.expires_at), "cell-nowrap"));
      row.appendChild(element("td", formatTime(token.last_used_at), "cell-nowrap"));
      var statusText = token.revoked ? "已吊销" : (token.expired ? "已过期" : "有效");
      var statusClass = token.revoked ? "revoked" : (token.expired ? "expired" : "valid");
      var statusCell = element("td", undefined, "cell-status");
      statusCell.appendChild(badge(statusText, statusClass));
      row.appendChild(statusCell);
      var actionCell = element("td", undefined, "cell-actions");
      var revokeButton = element("button", "吊销", "secondary token-revoke");
      revokeButton.type = "button";
      revokeButton.disabled = Boolean(token.revoked);
      revokeButton.addEventListener("click", function () {
        revokeToken(token.user_id, token.token_id, token.label);
      });
      actionCell.appendChild(revokeButton);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    });
  }

  async function loadTokens(userId) {
    state.selectedTokenUser = userId;
    try {
      var data = await apiRequest(
        "/api/v1/users/" + encodeURIComponent(userId) + "/tokens"
      );
      var user = state.users.find(function (item) {
        return item.user_id === userId;
      });
      byId("user-token-list-title").textContent =
        "用户 " + (user ? user.username : userId) + " 的 Token";
      renderTokens(Array.isArray(data.items) ? data.items : []);
      byId("user-token-list-panel").classList.remove("hidden");
    } catch (error) {
      setUserMessage("Token 列表加载失败: " + error.message);
    }
  }

  async function revokeToken(userId, tokenId, label) {
    if (!window.confirm("确认吊销 Token " + tokenId + "（" + label + "）？")) return;
    try {
      await apiRequest(
        "/api/v1/users/" + encodeURIComponent(userId) +
        "/tokens/" + encodeURIComponent(tokenId),
        { method: "DELETE" }
      );
      setUserMessage("Token 已吊销: " + tokenId);
      await loadTokens(userId);
      await loadPlatformAudit();
    } catch (error) {
      setUserMessage("吊销 Token 失败: " + error.message);
    }
  }

  function renderPlatformAudit() {
    var tbody = byId("platform-audit-rows");
    clearChildren(tbody);
    byId("platform-audit-total").textContent =
      "显示最近 " + state.platformAudit.length + " 条";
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
      row.appendChild(
        element("td", (event.resource_type || "-") + " " + (event.resource_id || ""), "cell-resource")
      );
      row.appendChild(element("td", event.request_id || "-", "cell-code"));
      tbody.appendChild(row);
    });
  }

  async function loadPlatformAudit() {
    if (!state.principal || state.principal.role !== "admin") return;
    try {
      var data = await apiRequest("/api/v1/audit/platform?limit=50");
      state.platformAudit = Array.isArray(data.items) ? data.items : [];
      renderPlatformAudit();
    } catch (error) {
      setUserMessage("平台审计加载失败: " + error.message);
    }
  }

  function renderMachines() {
    var tbody = byId("machine-rows");
    clearChildren(tbody);
    if (state.machines.length === 0) {
      var emptyRow = element("tr");
      var emptyCell = element("td", "暂无机器", "empty-cell");
      emptyCell.colSpan = 7;
      emptyRow.appendChild(emptyCell);
      tbody.appendChild(emptyRow);
    }
    state.machines.forEach(function (machine) {
      var row = element("tr");
      row.className = "clickable";
      row.addEventListener("click", function () {
        openMachine(machine.machine_id);
      });
      var machineIdCell = element("td", undefined, "cell-id");
      machineIdCell.appendChild(rowLink(machine.machine_id));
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
      tbody.appendChild(row);
    });
  }

  function populateMachineFilter() {
    var select = byId("filter-machine");
    var current = select.value;
    clearChildren(select);
    select.appendChild(element("option", "全部"));
    select.firstChild.value = "";
    state.machines.forEach(function (machine) {
      var option = element("option", machine.machine_id);
      option.value = machine.machine_id;
      select.appendChild(option);
    });
    if (current && state.machines.some(function (item) { return item.machine_id === current; })) {
      select.value = current;
    }
  }

  async function loadMachines() {
    if (!state.token) {
      return;
    }
    try {
      var data = await apiRequest("/api/v1/machines");
      state.machines = Array.isArray(data.items) ? data.items : [];
      renderMachines();
      populateMachineFilter();
    } catch (error) {
      setMessage("机器加载失败: " + error.message);
    }
  }

  async function registerMachine(event) {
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
    try {
      await apiRequest("/api/v1/machines", { method: "POST", body: payload });
      setMessage("机器已注册: " + payload.machine_id);
      await loadMachines();
    } catch (error) {
      setMessage("机器注册失败: " + error.message);
    }
  }

  function buildMachineScriptQuery() {
    var params = new URLSearchParams();
    var fields = [
      ["status", "machine-filter-status"],
      ["policy_category", "machine-filter-category"],
      ["q", "machine-filter-q"]
    ];
    fields.forEach(function (pair) {
      var value = byId(pair[1]).value.trim();
      if (value) params.set(pair[0], value);
    });
    params.set("limit", "200");
    return params.toString();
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

  function renderMachineHistory(data) {
    var tbody = byId("machine-history-rows");
    clearChildren(tbody);
    var items = Array.isArray(data.items)
      ? data.items
      : (Array.isArray(data.events) ? data.events : []);
    var total = Number(data.total || 0);
    byId("machine-history-total").textContent =
      "共 " + total + " 条盘点上报历史";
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
          loadMachineDiff(data.machine_id || state.selectedMachineId, snapshotId);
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

  async function loadMachineHistory(machineId) {
    try {
      var data = await apiRequest(
        "/api/v1/machines/" + encodeURIComponent(machineId) +
        "/inventory/history?limit=20"
      );
      renderMachineHistory(data);
    } catch (error) {
      clearChildren(byId("machine-history-rows"));
      byId("machine-history-total").textContent =
        "盘点历史加载失败: " + error.message;
    }
  }

  function renderMachineDiff(data) {
    byId("machine-diff").textContent = JSON.stringify(data, null, 2);
  }

  async function loadMachineDiff(machineId, toSnapshotId) {
    if (!machineId || !Number.isInteger(toSnapshotId) || toSnapshotId <= 0) {
      byId("machine-diff").textContent = "差异加载失败: invalid snapshot id";
      return;
    }
    try {
      var data = await apiRequest(
        "/api/v1/machines/" + encodeURIComponent(machineId) +
        "/inventory/diff?to_snapshot_id=" + encodeURIComponent(String(toSnapshotId))
      );
      renderMachineDiff(data);
    } catch (error) {
      byId("machine-diff").textContent = "差异加载失败: " + error.message;
    }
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

  async function loadMachineScripts() {
    if (!state.selectedMachineId) return;
    try {
      var data = await apiRequest(
        "/api/v1/machines/" + encodeURIComponent(state.selectedMachineId) +
        "/scripts?" + buildMachineScriptQuery()
      );
      renderMachineRuntime(data);
      renderMachineSecrets(data);
      renderMachineInventoryNotes(data);
      renderMachineScripts(data);
    } catch (error) {
      byId("machine-script-total").textContent = "脚本加载失败: " + error.message;
    }
  }

  async function loadMachineActions(machineId) {
    try {
      var data = await apiRequest(
        "/api/v1/machines/" + encodeURIComponent(machineId) + "/actions"
      );
      renderMachineActions(data);
    } catch (error) {
      renderMachineActions({ items: [], error: "Actions 加载失败: " + error.message });
    }
  }

  async function openMachine(machineId) {
    state.selectedMachineId = machineId;
    byId("machine-detail-panel").classList.remove("hidden");
    byId("machine-diff").textContent = "选择历史记录的“查看差异”显示快照对比";
    try {
      var results = await Promise.all([
        apiRequest("/api/v1/machines/" + encodeURIComponent(machineId)),
        apiRequest(
          "/api/v1/machines/" + encodeURIComponent(machineId) +
          "/scripts?" + buildMachineScriptQuery()
        )
      ]);
      renderMachineDetail(results[0], results[1]);
    } catch (error) {
      setMessage("读取机器详情失败: " + error.message);
    }
    loadMachineHistory(machineId);
    loadMachineActions(machineId);
  }

  function restoreToken() {
    try {
      var saved = window.sessionStorage.getItem("aiops_api_token");
      if (saved) {
        state.token = saved;
        byId("api-token").value = saved;
      }
    } catch (error) {
      // ignore storage errors
    }
  }

  function setMobileNav(open) {
    var sidebar = byId("sidebar");
    var scrim = byId("sidebar-scrim");
    var toggle = byId("menu-toggle");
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

  function activateNav(link) {
    var links = document.querySelectorAll(".nav-row[data-nav]");
    Array.prototype.forEach.call(links, function (item) {
      item.classList.toggle("is-active", item === link);
    });
    var label = link.querySelector(".nav-text");
    if (label) byId("topbar-current").textContent = label.textContent;
  }

  function setupSectionSpy() {
    var links = document.querySelectorAll(".nav-row[data-nav]");
    var sectionById = {};
    var ordered = [];
    Array.prototype.forEach.call(links, function (link) {
      var section = byId(link.dataset.nav);
      if (section) {
        sectionById[link.dataset.nav] = section;
        ordered.push(section);
      }
    });
    if (!ordered.length || typeof window.IntersectionObserver !== "function") return;
    var visible = {};
    var observer = new window.IntersectionObserver(function (entries) {
      entries.forEach(function (entry) {
        visible[entry.target.id] = entry.isIntersecting;
      });
      var activeSection = ordered.find(function (section) {
        return visible[section.id];
      });
      if (!activeSection) return;
      var activeLink = document.querySelector(
        '.nav-row[data-nav="' + activeSection.id + '"]'
      );
      if (activeLink && !activeLink.classList.contains("hidden")) activateNav(activeLink);
    }, { rootMargin: "-96px 0px -62% 0px", threshold: [0, 0.01] });
    ordered.forEach(function (section) {
      observer.observe(section);
    });
  }

  function bindEvents() {
    byId("save-token").addEventListener("click", function () {
      saveToken();
      loadWhoami();
      loadMachines();
      loadIncidents();
    });
    byId("refresh-all").addEventListener("click", function () {
      loadIncidents();
      loadMachines();
      if (state.selectedMachineId) openMachine(state.selectedMachineId);
      if (state.selectedIncidentId) openIncident(state.selectedIncidentId);
      if (state.principal && state.principal.role === "admin") loadUsers();
      loadAudit();
    });
    byId("refresh-machines").addEventListener("click", function () {
      loadMachines();
      if (state.selectedMachineId) openMachine(state.selectedMachineId);
    });
    byId("machine-form").addEventListener("submit", registerMachine);
    byId("user-create-form").addEventListener("submit", createUser);
    byId("user-token-create-form").addEventListener("submit", createUserToken);
    byId("token-create-cancel").addEventListener("click", closeTokenCreate);
    byId("platform-audit-refresh").addEventListener("click", loadPlatformAudit);
    byId("dismiss-token").addEventListener("click", dismissNewToken);
    byId("machine-script-filters").addEventListener("submit", function (event) {
      event.preventDefault();
      loadMachineScripts();
    });
    byId("close-machine-detail").addEventListener("click", function () {
      byId("machine-detail-panel").classList.add("hidden");
      state.selectedMachineId = null;
    });
    byId("filters").addEventListener("submit", function (event) {
      event.preventDefault();
      state.offset = 0;
      loadIncidents();
    });
    byId("audit-form").addEventListener("submit", function (event) {
      event.preventDefault();
      loadAudit();
    });
    byId("close-detail").addEventListener("click", function () {
      byId("detail-panel").classList.add("hidden");
      state.selectedIncidentId = null;
    });
    byId("menu-toggle").addEventListener("click", function () {
      setMobileNav(!byId("sidebar").classList.contains("is-open"));
    });
    byId("sidebar-scrim").addEventListener("click", function () {
      setMobileNav(false);
    });
    document.querySelectorAll(".nav-row[data-nav]").forEach(function (link) {
      link.addEventListener("click", function () {
        activateNav(link);
        setMobileNav(false);
      });
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && byId("sidebar").classList.contains("is-open")) {
        setMobileNav(false);
        byId("menu-toggle").focus();
      }
    });
    window.addEventListener("resize", function () {
      if (window.innerWidth > 1023) setMobileNav(false);
    });
  }

  window.AIOPS_DASHBOARD = {
    approvalActionable: approvalActionable,
    incidentMutable: incidentMutable,
    buildIncidentQuery: buildIncidentQuery,
    buildMachineScriptQuery: buildMachineScriptQuery
  };

  document.addEventListener("DOMContentLoaded", function () {
    restoreToken();
    bindEvents();
    setupSectionSpy();
    if (state.token) {
      loadWhoami();
      loadMachines().then(loadIncidents);
    } else {
      setMessage("请输入 Incident API Token。");
    }
  });
})();
