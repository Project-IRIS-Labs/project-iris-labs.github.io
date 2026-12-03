"use strict";

const state = { data: null, incidents: [], selected: null, view: "overview", pendingLogTarget: null, demo: null };
const REVIEW_STORAGE_KEY = "iris-analyst-reviews-v1";
const DEMO_INCIDENT_ID = "INC-05AE314BD6";
const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function escapeHtml(value) {
  return String(value ?? "").replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;").replaceAll('"', "&quot;").replaceAll("'", "&#039;");
}

function formatDate(value, withSeconds = false) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("ko-KR", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined, hour12: false }).format(date);
}

function formatUtc(value, withSeconds = true) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return new Intl.DateTimeFormat("en-CA", { timeZone: "UTC", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined, hour12: false }).format(date).replace(",", "");
}

function isoToUtcInput(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString().slice(0, 19);
}

function utcInputToDate(value) {
  const date = new Date(`${value}Z`);
  return Number.isNaN(date.getTime()) ? null : date;
}

const labels = {
  true_positive: "악성", false_positive: "정상", inconclusive: "판단 보류", pending: "분석 중",
  critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info",
  new: "신규", triage: "검토 중", escalated: "에스컬레이션", resolved: "처리 완료", unreviewed: "미검토",
};

function badge(value, fallback = "—") {
  const safe = String(value || "unreviewed").replace(/[^a-z_]/g, "");
  return `<span class="badge ${safe}">${escapeHtml(labels[value] || fallback)}</span>`;
}

function toast(message, error = false) {
  const element = $("#toast");
  element.textContent = message;
  element.classList.toggle("error", error);
  element.classList.remove("hidden");
  clearTimeout(element._timer);
  element._timer = setTimeout(() => element.classList.add("hidden"), 3000);
}

function storedReviews() {
  try { return JSON.parse(localStorage.getItem(REVIEW_STORAGE_KEY) || "{}"); } catch (_) { return {}; }
}

function reviewFor(id) {
  return { workflow_status: "new", analyst_verdict: "unreviewed", assignee: "", note: "", updated_at: "", ...(storedReviews()[id] || {}) };
}

function rawEventSummary(alert) {
  const event = alert?.event || {};
  const fields = event.fields || {};
  return { index: event.index, document_id: event.id, timestamp: event.timestamp, host: event.host, event_code: fields["event.code"], channel: fields["winlog.channel"], message: fields.message };
}

function normalizeIncident(item) {
  const review = reviewFor(item.id);
  const rawAlerts = (item.raw_alerts || []).map((alert) => ({
    ...alert,
    event: { ...(alert.event || {}), index: "iris-windows-events" },
  }));
  const primaryAlert = rawAlerts[0] || {};
  return {
    ...item,
    dataset: "set01",
    index: primaryAlert.event?.index || "iris-windows-events",
    ai_verdict: item.verdict,
    analysis_status: "complete",
    workflow_status: review.workflow_status,
    analyst_verdict: review.analyst_verdict,
    assignee: review.assignee,
    note: review.note,
    review_updated_at: review.updated_at,
    source: "Sigma",
    rules: (item.rules || []).map((title, index) => ({ id: `IRIS-RULE-${index + 1}`, title, level: item.severity })),
    event: rawEventSummary(primaryAlert),
    raw_alert: primaryAlert,
    raw_alerts: rawAlerts,
    evidence: (item.timeline || []).map((event, index) => ({ index: index + 1, timestamp: event.timestamp, event_code: String(event.event_code || ""), action: event.title, description: event.title, host: item.host, process: {}, file: {}, registry: {}, message: event.detail, detail: event.detail, title: event.title })),
    investigation: `Sigma Alert ${item.alert_count}개와 관련 로그를 바탕으로 구성된 조사 결과입니다.`,
  };
}

function demoNumber(params, name, fallback, minimum, maximum) {
  const raw = params.get(name);
  if (raw === null || raw === "") return fallback;
  const value = Number(raw);
  return Number.isFinite(value) ? Math.min(maximum, Math.max(minimum, value)) : fallback;
}

function parseDemoStart(value) {
  if (!value) return null;
  const date = new Date(value.replace(" ", "+"));
  return Number.isNaN(date.getTime()) ? null : date;
}

function shiftedDemoIncident(template, startAt) {
  const start = startAt.getTime();
  const evidence = template.evidence.map((item, index) => ({ ...item, timestamp: new Date(start + index * 1500).toISOString() }));
  const rawAlerts = template.raw_alerts.map((alert, index) => {
    const code = String(alert.event?.fields?.["event.code"] || "");
    const matchingEvidence = evidence.find((item) => item.event_code === code);
    return { ...alert, event: { ...(alert.event || {}), timestamp: matchingEvidence?.timestamp || new Date(start + index * 1500).toISOString() } };
  });
  const primaryAlert = rawAlerts[0] || template.raw_alert;
  return {
    ...template,
    timestamp: startAt.toISOString(),
    event: rawEventSummary(primaryAlert),
    raw_alert: primaryAlert,
    raw_alerts: rawAlerts,
    evidence,
    demo_new: true,
    demo_state: "complete",
  };
}

function pendingDemoIncident(finalIncident) {
  return {
    ...finalIncident,
    ai_verdict: "pending",
    analysis_status: "running",
    risk_score: 0,
    summary: "신규 Alert의 관련 로그를 분석하고 있습니다",
    investigation: "Elasticsearch에서 관련 프로세스, 파일 및 네트워크 이벤트를 조회하고 있습니다.",
    demo_state: "analyzing",
  };
}

function configureDemo(incidents) {
  const params = new URLSearchParams(window.location.search);
  if (params.get("demo") !== "1") {
    state.incidents = incidents;
    return;
  }
  const template = incidents.find((item) => item.id === DEMO_INCIDENT_ID) || incidents[0];
  const baseAt = parseDemoStart(params.get("start"));
  const delayMs = demoNumber(params, "delay", 15, 1, 120) * 1000;
  const analysisMs = demoNumber(params, "analysis", 15, 2, 60) * 1000;
  const startAt = baseAt ? new Date(baseAt.getTime() + delayMs) : null;
  state.demo = {
    template,
    baseAt,
    startAt,
    delayMs,
    analysisMs,
    stage: "waiting",
    timer: null,
  };
  state.incidents = incidents.filter((item) => item.id !== template.id);
  if (!startAt) return;
  const finalIncident = shiftedDemoIncident(template, startAt);
  state.demo.finalIncident = finalIncident;
  const elapsed = Date.now() - startAt.getTime();
  if (elapsed >= state.demo.analysisMs) {
    state.demo.stage = "complete";
    state.incidents.push(finalIncident);
  } else if (elapsed >= 0) {
    state.demo.stage = "analyzing";
    state.incidents.push(pendingDemoIncident(finalIncident));
  }
}

function populateDatasetSelectors() {
  const option = `<option value="set01">Windows 엔드포인트 · ${state.incidents.length}건</option>`;
  $("#overviewDataset").innerHTML = option;
  $("#incidentDatasetFilter").innerHTML = `<option value="all">전체 환경</option>${option}`;
  $("#logDataset").innerHTML = option;
}

function refreshDemoScreens() {
  populateDatasetSelectors();
  renderOverview();
  renderIncidentList();
  if (state.view === "logs") renderLogs();
  $("#lastUpdated").textContent = "방금 전 업데이트";
}

function completeDemoAnalysis(announce = true) {
  if (!state.demo || state.demo.stage === "complete") return;
  const current = state.incidents.find((item) => item.id === state.demo.template.id);
  if (current) Object.assign(current, state.demo.finalIncident, { demo_state: "complete" });
  else state.incidents.push(state.demo.finalIncident);
  state.demo.stage = "complete";
  refreshDemoScreens();
  if (state.selected?.id === state.demo.template.id) {
    state.selected = state.incidents.find((item) => item.id === state.demo.template.id);
    renderDrawer(state.selected);
  }
  if (announce) toast("AI 조사가 완료되어 사건 보고서가 생성되었습니다.");
}

function injectDemoAlert(announce = true) {
  if (!state.demo || state.demo.stage !== "waiting") return;
  if (!state.demo.finalIncident) state.demo.finalIncident = shiftedDemoIncident(state.demo.template, state.demo.startAt);
  state.incidents.push(pendingDemoIncident(state.demo.finalIncident));
  state.demo.stage = "analyzing";
  refreshDemoScreens();
  if (announce) toast("새로운 Sigma Alert가 탐지되었습니다.");
  clearTimeout(state.demo.timer);
  state.demo.timer = setTimeout(() => completeDemoAnalysis(true), state.demo.analysisMs);
}

function scheduleDemo() {
  if (!state.demo || !state.demo.startAt || state.demo.stage === "complete") return;
  clearTimeout(state.demo.timer);
  const elapsed = Date.now() - state.demo.startAt.getTime();
  if (elapsed >= state.demo.analysisMs) {
    completeDemoAnalysis(false);
  } else if (elapsed >= 0) {
    if (state.demo.stage === "waiting") injectDemoAlert(false);
    clearTimeout(state.demo.timer);
    state.demo.timer = setTimeout(() => completeDemoAnalysis(true), Math.max(0, state.demo.analysisMs - elapsed));
  } else {
    state.demo.timer = setTimeout(() => injectDemoAlert(true), Math.max(0, -elapsed));
  }
}

function armDemoFromAlertView() {
  if (!state.demo || state.demo.startAt) return;
  state.demo.baseAt = new Date();
  state.demo.startAt = new Date(state.demo.baseAt.getTime() + state.demo.delayMs);
  state.demo.finalIncident = shiftedDemoIncident(state.demo.template, state.demo.startAt);
  scheduleDemo();
}

function incidentWindow() {
  const mode = $("#trendMode").value;
  let start;
  let end;
  if (mode === "realtime") {
    end = new Date(state.data.meta.end);
    start = new Date(end.getTime() - 3600000);
  } else if (mode === "duration") {
    start = utcInputToDate($("#trendDurationStart").value) || new Date(state.data.meta.start);
    const amount = Math.max(1, Number($("#trendDurationAmount").value || 60));
    end = new Date(start.getTime() + amount * ($("#trendDurationUnit").value === "hours" ? 3600000 : 60000));
  } else {
    start = utcInputToDate($("#trendRangeStart").value) || new Date(state.data.meta.start);
    end = utcInputToDate($("#trendRangeEnd").value) || new Date(state.data.meta.end);
  }
  const incidents = state.incidents.filter((item) => { const timestamp = new Date(item.timestamp); return timestamp >= start && timestamp <= end; });
  return { start, end, incidents };
}

function renderTrend(items, start, end) {
  const container = $("#trendChart");
  if (!items.length) {
    container.innerHTML = `<div class="empty-state">선택한 시간대에 사건이 없습니다.</div>`;
    $("#trendRangeLabel").textContent = `${formatUtc(start, false)} ~ ${formatUtc(end, false)} · 사건 0건`;
    return;
  }
  const buckets = [...items].sort((left, right) => new Date(left.timestamp) - new Date(right.timestamp)).map((item) => ({ time: formatUtc(item.timestamp, false).slice(5), true_positive: item.ai_verdict === "true_positive" ? 1 : 0, inconclusive: item.ai_verdict === "inconclusive" ? 1 : 0 }));
  container.innerHTML = buckets.map((item) => `<div class="trend-column" title="${escapeHtml(item.time)} · 악성 ${item.true_positive}, 보류 ${item.inconclusive}"><div class="trend-bars"><i class="trend-bar malicious" style="height:${item.true_positive ? 150 : 0}px"></i><i class="trend-bar uncertain" style="height:${item.inconclusive ? 150 : 0}px"></i></div><span class="trend-label">${escapeHtml(item.time)}</span></div>`).join("");
  $("#trendRangeLabel").textContent = `${formatUtc(start, false)} ~ ${formatUtc(end, false)} · 사건 ${items.length}건`;
}

function renderSeverity(items) {
  const values = items.reduce((counts, item) => { counts[item.severity] = (counts[item.severity] || 0) + 1; return counts; }, {});
  const total = items.length;
  const order = ["critical", "high", "medium", "low"];
  const colors = { critical: "#bd3d46", high: "#d68635", medium: "#3970a3", low: "#83949b" };
  let cursor = 0;
  const stops = [];
  order.forEach((key) => { const ratio = total ? ((values[key] || 0) / total) * 100 : 0; stops.push(`${colors[key]} ${cursor}% ${cursor + ratio}%`); cursor += ratio; });
  const donut = $("#severityDonut");
  donut.style.background = total ? `conic-gradient(${stops.join(",")})` : "#e8edef";
  donut.querySelector("strong").textContent = total;
  $("#severityLegend").innerHTML = order.map((key) => `<div class="severity-item"><i style="background:${colors[key]}"></i><span>${labels[key]}</span><strong>${values[key] || 0}</strong></div>`).join("");
}

function incidentRow(item, compact = false) {
  const cells = compact
    ? `<td><div class="incident-name"><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.id)} · Alert ${item.alert_count}개</small></div></td><td class="host-cell">${escapeHtml(item.host)}</td><td>${formatDate(item.timestamp)}</td><td>${badge(item.severity)}</td><td>${badge(item.ai_verdict)}</td><td>${badge(item.workflow_status)}</td>`
    : `<td>${badge(item.severity)}</td><td><div class="incident-name"><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.id)} · ${escapeHtml(item.source)}</small></div></td><td class="host-cell">${escapeHtml(item.host)}</td><td>${formatDate(item.timestamp)}</td><td>${badge(item.ai_verdict)}</td><td>${badge(item.analyst_verdict)}</td><td>${badge(item.workflow_status)}</td>`;
  const rowClass = item.demo_new && item.demo_state === "analyzing" ? "demo-arrival" : "";
  return `<tr class="${rowClass}" data-incident-id="${escapeHtml(item.id)}">${cells}<td><button class="row-button" type="button" aria-label="사건 열기"><svg><use href="#i-chevron"/></svg></button></td></tr>`;
}

function bindRows(root) {
  $$('tr[data-incident-id]', root).forEach((row) => row.addEventListener("click", () => openIncident(row.dataset.incidentId)));
}

function renderOverview() {
  const { start, end, incidents } = incidentWindow();
  $("#metricTotal").textContent = incidents.length;
  $("#metricUnreviewed").textContent = `미검토 ${incidents.filter((item) => item.analyst_verdict === "unreviewed").length}건`;
  $("#metricMalicious").textContent = incidents.filter((item) => item.ai_verdict === "true_positive").length;
  $("#metricInconclusive").textContent = incidents.filter((item) => item.ai_verdict === "inconclusive").length;
  $("#metricHosts").textContent = new Set(incidents.map((item) => item.host)).size;
  $("#metricAnalyzing").textContent = `분석 중 ${state.incidents.filter((item) => item.ai_verdict === "pending").length}건`;
  $("#navIncidentCount").textContent = state.incidents.length;
  renderTrend(incidents, start, end);
  renderSeverity(incidents);
  const recent = [...incidents].sort((left, right) => new Date(right.timestamp) - new Date(left.timestamp)).slice(0, 6);
  $("#recentTable").innerHTML = recent.length ? recent.map((item) => incidentRow(item, true)).join("") : `<tr><td colspan="7"><div class="empty-state">표시할 사건이 없습니다.</div></td></tr>`;
  bindRows($("#recentTable"));
}

function renderIncidentList() {
  const query = $("#incidentSearch").value.trim().toLowerCase();
  const verdict = $("#verdictFilter").value;
  const severity = $("#severityFilter").value;
  const workflow = $("#workflowFilter").value;
  const filtered = state.incidents.filter((item) => {
    const text = `${item.id} ${item.title} ${item.host} ${item.summary} ${item.rules.map((rule) => rule.title).join(" ")}`.toLowerCase();
    return (!query || text.includes(query)) && (verdict === "all" || item.ai_verdict === verdict) && (severity === "all" || item.severity === severity) && (workflow === "all" || item.workflow_status === workflow);
  });
  $("#incidentTotal").textContent = filtered.length;
  $("#incidentTable").innerHTML = filtered.map((item) => incidentRow(item)).join("");
  $("#listEmpty").classList.toggle("hidden", filtered.length > 0);
  bindRows($("#incidentTable"));
}

function timelineItems(incident) {
  return incident.evidence.map((item) => {
    const linked = state.incidents.find((candidate) => candidate.id !== incident.id && candidate.raw_alerts.some((alert) => alert.event?.timestamp === item.timestamp && alert.event?.host === incident.host && String(alert.event?.fields?.["event.code"] || "") === String(item.event_code || "")));
    return { ...item, code: item.event_code, linkedIncidentId: linked?.id, title: item.title || item.action || `Event ${item.event_code}`, detail: item.detail || item.message };
  });
}

function listSection(title, items) {
  if (!items?.length) return "";
  return `<section class="detail-section"><h3>${escapeHtml(title)}</h3><ul class="detail-list">${items.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul></section>`;
}

function alertField(label, value, monospace = false) {
  const display = value === null || value === undefined || value === "" ? "—" : value;
  return `<div class="alert-field"><span>${escapeHtml(label)}</span><strong class="${monospace ? "mono" : ""}">${escapeHtml(display)}</strong></div>`;
}

function option(value, label, selected) {
  return `<option value="${value}"${value === selected ? " selected" : ""}>${label}</option>`;
}

function reviewSection(incident) {
  const review = reviewFor(incident.id);
  const saved = review.updated_at ? `${formatUtc(review.updated_at, true)} UTC 저장` : "아직 저장된 검토 없음";
  return `<section class="detail-section review-section">
    <div class="section-title-row"><div><h3>담당자 검토</h3><p>입력 내용은 이 브라우저에 저장됩니다.</p></div><span id="reviewSavedAt">${escapeHtml(saved)}</span></div>
    <form id="reviewForm" class="review-form">
      <label><span>처리 상태</span><select name="workflow_status">${option("new", "신규", review.workflow_status)}${option("triage", "검토 중", review.workflow_status)}${option("escalated", "에스컬레이션", review.workflow_status)}${option("resolved", "처리 완료", review.workflow_status)}</select></label>
      <label><span>최종 판정</span><select name="analyst_verdict">${option("unreviewed", "미검토", review.analyst_verdict)}${option("true_positive", "악성", review.analyst_verdict)}${option("false_positive", "정상", review.analyst_verdict)}${option("inconclusive", "판단 보류", review.analyst_verdict)}</select></label>
      <label class="review-assignee"><span>담당자</span><input name="assignee" maxlength="100" value="${escapeHtml(review.assignee)}" placeholder="담당자 이름"></label>
      <label class="review-note"><span>분석 메모</span><textarea name="note" maxlength="5000" placeholder="조치 내용과 판단 근거를 기록하세요.">${escapeHtml(review.note)}</textarea></label>
      <div class="review-actions"><button class="save-review-button" type="submit">검토 저장</button></div>
    </form>
  </section>`;
}

function rawAlertSection(incident) {
  const alerts = incident.raw_alerts || [];
  const cards = alerts.map((alert, index) => {
    const event = alert.event || {};
    const fields = event.fields || {};
    const rule = alert.rule || {};
    return `<details class="raw-alert-card"${index === 0 ? " open" : ""}>
      <summary><span>Alert ${index + 1}</span><strong>${escapeHtml(rule.title || "Sigma Alert")}</strong><em>${escapeHtml(fields["event.code"] || "—")}</em></summary>
      <div class="raw-alert-body">
        <div class="alert-field-grid">
          ${alertField("발생 시각", `${formatUtc(event.timestamp, true)} UTC`)}
          ${alertField("호스트", event.host)}
          ${alertField("이벤트 ID", fields["event.code"], true)}
          ${alertField("채널", fields["winlog.channel"])}
          ${alertField("Elasticsearch 인덱스", event.index, true)}
          ${alertField("문서 ID", event.id, true)}
        </div>
        <div class="alert-message-block"><span>이벤트 메시지</span><pre>${escapeHtml(fields.message || "메시지 없음")}</pre></div>
        <div class="json-actions"><button class="copy-alert-button" type="button" data-copy-alert="${index}">JSON 복사</button></div>
        <details class="raw-json-details"><summary>전체 Alert JSON 보기</summary><pre>${escapeHtml(JSON.stringify(alert, null, 2))}</pre></details>
      </div>
    </details>`;
  }).join("");
  return `<section class="detail-section alert-source-section">
    <div class="section-title-row"><div><h3>원본 Alert 로그</h3><p>탐지를 발생시킨 Sigma Alert ${alerts.length}건의 원본 필드입니다.</p></div></div>
    <div class="raw-alert-list">${cards || `<div class="empty-state">표시할 원본 Alert가 없습니다.</div>`}</div>
  </section>`;
}

function renderDrawer(incident) {
  const timeline = timelineItems(incident);
  const tags = [...incident.rules.map((rule) => rule.title), ...(incident.techniques || [])];
  const timelineHtml = timeline.length ? `<div class="timeline">${timeline.map((item, index) => `<div class="timeline-item"><span class="timeline-dot"></span><div class="timeline-card-wrap"><button class="timeline-card timeline-log-link" type="button" data-evidence-index="${index}"><time>${escapeHtml(formatUtc(item.timestamp, true))} UTC · Event ${escapeHtml(item.code || "—")}</time><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.detail || "")}</small><span class="timeline-action">원본 로그 보기</span></button>${item.linkedIncidentId ? `<button class="timeline-alert-link" type="button" data-linked-incident="${escapeHtml(item.linkedIncidentId)}">연결 Alert 보기</button>` : ""}</div></div>`).join("")}</div>` : `<p>표시할 관련 로그가 없습니다.</p>`;
  $("#drawerId").textContent = incident.id;
  $("#drawerTitle").textContent = incident.title;
  const analyzing = incident.demo_state === "analyzing" || incident.ai_verdict === "pending";
  $("#downloadReport").classList.toggle("hidden", analyzing);
  if (analyzing) {
    $("#drawerContent").innerHTML = `
      <section class="incident-hero demo-analysis-hero">
        <div class="incident-hero-top"><div>${badge("pending")}<h3>${escapeHtml(incident.summary)}</h3><p>${escapeHtml(incident.investigation)}</p></div><div class="analysis-spinner" aria-label="AI 분석 중"></div></div>
        <div class="incident-meta"><div><span>호스트</span><strong>${escapeHtml(incident.host)}</strong></div><div><span>발생 시각</span><strong>${escapeHtml(formatUtc(incident.timestamp, true))} UTC</strong></div><div><span>원본 Alert</span><strong>${incident.alert_count}개</strong></div></div>
      </section>
      <section class="detail-section analysis-progress">
        <h3>AI 조사 진행 상황</h3>
        <div class="analysis-step done">Sigma Alert 수신</div>
        <div class="analysis-step active">관련 로그 조회 및 상관분석</div>
        <div class="analysis-step">사건 보고서 생성</div>
        <p>Elasticsearch에서 프로세스·파일·네트워크 이벤트를 확인하고 있습니다.</p>
      </section>
      ${rawAlertSection(incident)}`;
    $$('[data-copy-alert]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => copyJson(incident.raw_alerts[Number(button.dataset.copyAlert)])));
    return;
  }
  $("#downloadReport").classList.remove("hidden");
  $("#drawerContent").innerHTML = `
    <section class="incident-hero">
      <div class="incident-hero-top"><div>${badge(incident.ai_verdict)}<h3>${escapeHtml(incident.summary)}</h3><p>Sigma Alert ${incident.alert_count}개와 관련 로그 타임라인을 바탕으로 구성된 AI 조사 결과입니다.</p></div><div class="risk"><span><strong>${incident.risk_score}</strong><small>RISK SCORE</small></span></div></div>
      <div class="incident-meta"><div><span>호스트</span><strong>${escapeHtml(incident.host)}</strong></div><div><span>발생 시각</span><strong>${escapeHtml(formatUtc(incident.timestamp, true))} UTC</strong></div><div><span>원본 Alert</span><strong>${incident.alert_count}개</strong></div></div>
    </section>
    <section class="detail-section"><h3>탐지 정보</h3><div class="tag-list">${tags.map((value) => `<span class="tag">${escapeHtml(value)}</span>`).join("")}</div></section>
    <section class="detail-section"><h3>관련 로그 타임라인</h3><p class="timeline-notice">사건 분석에 사용된 증거 로그입니다. 각 항목이 별도의 악성 판정을 의미하지는 않습니다.</p>${timelineHtml}</section>
    ${listSection("확인된 근거", incident.findings)}
    ${listSection("분석 한계", incident.limitations)}
    ${listSection("권고 대응", incident.recommendations)}
    ${reviewSection(incident)}
    ${rawAlertSection(incident)}`;
  const form = $("#reviewForm");
  form.addEventListener("submit", saveReview);
  $("#downloadReport").onclick = () => downloadReport(incident);
  $$('[data-evidence-index]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => openEvidenceLog(incident, timeline[Number(button.dataset.evidenceIndex)])));
  $$('[data-linked-incident]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => openIncident(button.dataset.linkedIncident)));
  $$('[data-copy-alert]', $("#drawerContent")).forEach((button) => button.addEventListener("click", () => copyJson(incident.raw_alerts[Number(button.dataset.copyAlert)])));
}

function openIncident(id) {
  const incident = state.incidents.find((item) => item.id === id);
  if (!incident) return;
  state.selected = incident;
  renderDrawer(incident);
  $("#drawerBackdrop").classList.remove("hidden");
  $("#incidentDrawer").classList.add("open");
  $("#incidentDrawer").setAttribute("aria-hidden", "false");
}

function closeDrawer() {
  $("#incidentDrawer").classList.remove("open");
  $("#incidentDrawer").setAttribute("aria-hidden", "true");
  setTimeout(() => $("#drawerBackdrop").classList.add("hidden"), 260);
  state.selected = null;
}

function saveReview(event) {
  event.preventDefault();
  if (!state.selected) return;
  const values = Object.fromEntries(new FormData(event.currentTarget).entries());
  values.updated_at = new Date().toISOString();
  const reviews = storedReviews();
  reviews[state.selected.id] = values;
  localStorage.setItem(REVIEW_STORAGE_KEY, JSON.stringify(reviews));
  Object.assign(state.selected, reviewFor(state.selected.id));
  const savedAt = $("#reviewSavedAt");
  if (savedAt) savedAt.textContent = `${formatUtc(values.updated_at, true)} UTC 저장`;
  const button = $(".save-review-button", event.currentTarget);
  if (button) {
    button.textContent = "저장 완료";
    setTimeout(() => { button.textContent = "검토 저장"; }, 1400);
  }
  renderIncidentList();
  renderOverview();
  toast("담당자 검토 내용을 이 브라우저에 저장했습니다.");
}

async function copyJson(value) {
  try { await navigator.clipboard.writeText(JSON.stringify(value, null, 2)); toast("원본 Alert JSON을 복사했습니다."); }
  catch (_) { toast("브라우저에서 클립보드 접근을 허용해 주세요.", true); }
}

function evidenceLogs() {
  return state.incidents.flatMap((incident) => incident.evidence.map((event, index) => {
    const rawAlert = incident.raw_alerts.find((alert) => alert.event?.timestamp === event.timestamp && String(alert.event?.fields?.["event.code"] || "") === event.event_code);
    const fields = rawAlert?.event?.fields || {};
    return { id: rawAlert?.event?.id || `${incident.id}-${index + 1}`, index: rawAlert?.event?.index || incident.index, timestamp: event.timestamp, host: incident.host, event_code: event.event_code, channel: fields["winlog.channel"] || "Windows Event Log", action: event.title, process: { name: event.title, executable: "", command_line: event.detail }, message: fields.message || event.detail, raw: rawAlert?.event || { "@timestamp": event.timestamp, host: { name: incident.host }, event: { code: event.event_code, action: event.title }, message: event.detail } };
  })).sort((left, right) => new Date(right.timestamp) - new Date(left.timestamp));
}

function selectedTimeMode() { return $('input[name="time_mode"]:checked')?.value || "range"; }

function setTimeMode(mode) {
  $$(".time-mode").forEach((item) => item.classList.toggle("active", item.querySelector("input").value === mode));
  $$(".mode-fields").forEach((item) => item.classList.toggle("active", item.dataset.timeFields === mode));
  $("#liveState").classList.toggle("hidden", mode !== "realtime");
}

function logWindow() {
  const mode = selectedTimeMode();
  let start;
  let end;
  if (mode === "realtime") {
    end = new Date(state.data.meta.end);
    start = new Date(end.getTime() - 3600000);
  } else if (mode === "duration") {
    start = utcInputToDate($("#durationStart").value) || new Date(state.data.meta.start);
    const amount = Math.max(1, Number($("#durationAmount").value || 30));
    end = new Date(start.getTime() + amount * ($("#durationUnit").value === "hours" ? 3600000 : 60000));
  } else {
    start = utcInputToDate($("#rangeStart").value) || new Date(state.data.meta.start);
    end = utcInputToDate($("#rangeEnd").value) || new Date(state.data.meta.end);
  }
  return { start, end };
}

function renderLogs() {
  const { start, end } = logWindow();
  const host = $("#logHost").value;
  const eventCode = $("#logEventCode").value.trim();
  const keyword = $("#logKeyword").value.trim().toLowerCase();
  const size = Number($("#logSize").value || 100);
  const all = evidenceLogs().filter((item) => {
    const timestamp = new Date(item.timestamp);
    const text = `${item.action} ${item.message} ${item.process?.name} ${item.process?.command_line}`.toLowerCase();
    return timestamp >= start && timestamp <= end && (!host || item.host === host) && (!eventCode || String(item.event_code) === eventCode) && (!keyword || text.includes(keyword));
  });
  const events = all.slice(0, size);
  $("#logTotal").textContent = all.length.toLocaleString("ko-KR");
  $("#logReturned").textContent = events.length.toLocaleString("ko-KR");
  $("#logTook").textContent = "0";
  $("#logQueryRange").textContent = `Windows 엔드포인트 · ${formatUtc(start)} ~ ${formatUtc(end)} · UTC`;
  const body = $("#logTable");
  if (!events.length) { body.innerHTML = `<tr><td colspan="7"><div class="empty-state">선택한 시간과 조건에 맞는 로그가 없습니다.</div></td></tr>`; state.pendingLogTarget = null; return; }
  let targetIndex = -1;
  if (state.pendingLogTarget) targetIndex = events.findIndex((item) => item.host === state.pendingLogTarget.host && String(item.event_code) === String(state.pendingLogTarget.eventCode) && item.timestamp === state.pendingLogTarget.timestamp);
  body.innerHTML = events.map((item, index) => `<tr class="log-row${index === targetIndex ? " evidence-target" : ""}" data-log-row="${index}"><td class="log-time">${escapeHtml(formatUtc(item.timestamp))}</td><td class="host-cell">${escapeHtml(item.host)}</td><td><span class="event-code">${escapeHtml(item.event_code)}</span></td><td class="log-channel">${escapeHtml(item.channel)}</td><td><div class="log-event"><strong>${escapeHtml(item.process.name)}</strong><small>${escapeHtml(item.action)}</small></div></td><td><p class="log-message">${escapeHtml(item.process.command_line || item.message)}</p></td><td><button class="row-button" type="button" aria-label="원본 로그 보기"><svg><use href="#i-chevron"/></svg></button></td></tr><tr class="log-raw-row hidden" data-log-detail="${index}"><td colspan="7"><div class="log-raw-head"><span>${escapeHtml(item.index)} · ${escapeHtml(item.id)}</span><button type="button" class="small-action copy-log" data-copy-log="${index}">JSON 복사</button></div><pre class="raw-event">${escapeHtml(JSON.stringify(item.raw, null, 2))}</pre></td></tr>`).join("");
  $$('tr[data-log-row]', body).forEach((row) => row.addEventListener("click", () => { const detail = $(`tr[data-log-detail="${row.dataset.logRow}"]`, body); detail.classList.toggle("hidden"); row.classList.toggle("expanded", !detail.classList.contains("hidden")); }));
  $$(".copy-log", body).forEach((button) => button.addEventListener("click", (event) => { event.stopPropagation(); copyJson(events[Number(button.dataset.copyLog)].raw); }));
  if (targetIndex >= 0) {
    const row = $(`tr[data-log-row="${targetIndex}"]`, body);
    const detail = $(`tr[data-log-detail="${targetIndex}"]`, body);
    row.classList.add("expanded");
    detail.classList.remove("hidden");
    requestAnimationFrame(() => row.scrollIntoView({ behavior: "smooth", block: "center" }));
    toast("선택한 증거 로그의 원본 이벤트로 이동했습니다.");
  }
  state.pendingLogTarget = null;
}

function openEvidenceLog(incident, item) {
  closeDrawer();
  showView("logs");
  const timestamp = new Date(item.timestamp);
  $('input[name="time_mode"][value="range"]').checked = true;
  setTimeMode("range");
  $("#rangeStart").value = isoToUtcInput(new Date(timestamp.getTime() - 1000));
  $("#rangeEnd").value = isoToUtcInput(new Date(timestamp.getTime() + 2000));
  $("#logHost").value = incident.host;
  $("#logEventCode").value = item.code;
  $("#logKeyword").value = "";
  state.pendingLogTarget = { timestamp: item.timestamp, host: incident.host, eventCode: item.code };
  renderLogs();
}

function updateTrendTimeFields() {
  const mode = $("#trendMode").value;
  const needsForm = mode === "range" || mode === "duration";
  $("#trendTimeForm").classList.toggle("hidden", !needsForm);
  $$(".trend-mode-fields").forEach((item) => item.classList.toggle("active", item.dataset.trendFields === mode));
  if (!needsForm) renderOverview();
}

function showView(name) {
  state.view = name;
  $$(".view").forEach((view) => view.classList.toggle("active", view.id === `${name}View`));
  $$(".nav-item").forEach((item) => item.classList.toggle("active", item.dataset.view === name));
  if (name === "incidents") {
    armDemoFromAlertView();
    renderIncidentList();
  }
  if (name === "logs") renderLogs();
  if (window.innerWidth <= 820) $(".sidebar").classList.remove("open");
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function reportList(title, values) {
  return `<section><h2>${escapeHtml(title)}</h2><ul>${(values || []).map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul></section>`;
}

function reportHtml(item) {
  const timeline = item.evidence.map((event) => `<li><time>${escapeHtml(formatUtc(event.timestamp, true))} UTC · Event ${escapeHtml(event.event_code)}</time><strong>${escapeHtml(event.title)}</strong><p>${escapeHtml(event.detail)}</p></li>`).join("");
  const review = reviewFor(item.id);
  const reviewHtml = review.updated_at ? `<section><h2>담당자 검토</h2><dl><dt>처리 상태</dt><dd>${escapeHtml(review.workflow_status)}</dd><dt>최종 판정</dt><dd>${escapeHtml(review.analyst_verdict)}</dd><dt>담당자</dt><dd>${escapeHtml(review.assignee || "미지정")}</dd><dt>분석 메모</dt><dd>${escapeHtml(review.note || "없음")}</dd></dl></section>` : "";
  return `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(item.id)} IRIS 보고서</title><style>body{margin:0;background:#eef2f2;color:#182328;font-family:Arial,sans-serif;line-height:1.7}main{width:min(980px,calc(100% - 32px));margin:30px auto;padding:42px;background:white;border:1px solid #d9e2e3}header{padding-bottom:22px;border-bottom:2px solid #173e42}h1{margin:0 0 12px;font-size:28px}h2{margin:36px 0 14px;padding-bottom:8px;border-bottom:1px solid #dde4e5;font-size:18px}.meta{color:#63747b;font-size:13px}.verdict{display:inline-block;margin-top:14px;padding:5px 10px;color:#9f2f39;background:#f7e8ea;border-radius:99px;font-weight:bold}ul{padding-left:22px}.timeline{display:grid;gap:10px;list-style:none;padding:0}.timeline li{padding:14px;background:#f6f8f8;border:1px solid #e0e7e8}.timeline time,.timeline strong{display:block}.timeline time{color:#718087;font-family:Consolas,monospace;font-size:12px}.timeline strong{margin-top:5px}.timeline p{margin:5px 0 0;color:#52636a}dl{display:grid;grid-template-columns:130px 1fr;gap:8px 14px}dt{color:#718087}dd{margin:0}footer{margin-top:36px;padding-top:14px;border-top:1px solid #dde4e5;color:#718087;font-size:12px}@media(max-width:650px){main{width:100%;margin:0;padding:26px 18px;border:0}}</style></head><body><main><header><h1>${escapeHtml(item.title)}</h1><div class="meta">${escapeHtml(item.id)} · ${escapeHtml(item.host)} · ${escapeHtml(formatUtc(item.timestamp, true))} UTC</div><span class="verdict">AI 악성 판정 · Risk ${item.risk_score}</span></header><section><h2>요약</h2><p>${escapeHtml(item.summary)}</p></section><section><h2>관련 로그 타임라인</h2><ol class="timeline">${timeline}</ol></section>${reportList("확인된 근거", item.findings)}${reportList("분석 한계", item.limitations)}${reportList("권고 대응", item.recommendations)}${reviewHtml}<footer>IRIS Security Operations · Incident Report</footer></main></body></html>`;
}

function downloadReport(item) {
  const blob = new Blob([reportHtml(item)], { type: "text/html;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `${item.id}.html`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
  toast("HTML 보고서를 생성했습니다.");
}

function initializeInputs() {
  const start = state.data.meta.start;
  const end = state.data.meta.end;
  ["#trendRangeStart", "#trendDurationStart", "#rangeStart", "#durationStart"].forEach((selector) => $(selector).value = isoToUtcInput(start));
  $("#trendRangeEnd").value = isoToUtcInput(end);
  $("#rangeEnd").value = isoToUtcInput(end);
  $("#logAvailableRange").textContent = `${formatUtc(start, false)} ~ ${formatUtc(end, false)}`;
  const hosts = [...new Set(state.incidents.map((item) => item.host))];
  $("#logHost").innerHTML = `<option value="">전체 호스트</option>${hosts.map((host) => `<option value="${escapeHtml(host)}">${escapeHtml(host)}</option>`).join("")}`;
  updateTrendTimeFields();
  setTimeMode("range");
}

function bindEvents() {
  $("#refreshButton").addEventListener("click", () => { renderOverview(); renderIncidentList(); if (state.view === "logs") renderLogs(); $("#lastUpdated").textContent = "방금 전 업데이트"; });
  $("#mobileMenu").addEventListener("click", () => $(".sidebar").classList.toggle("open"));
  $$("[data-view], [data-view-link]").forEach((element) => element.addEventListener("click", () => showView(element.dataset.view || element.dataset.viewLink)));
  ["#incidentSearch", "#incidentDatasetFilter", "#verdictFilter", "#severityFilter", "#workflowFilter"].forEach((selector) => $(selector).addEventListener(selector.includes("Search") ? "input" : "change", renderIncidentList));
  $("#globalSearch").addEventListener("input", (event) => { $("#incidentSearch").value = event.target.value; if (event.target.value) showView("incidents"); renderIncidentList(); });
  $$("input[name=time_mode]").forEach((input) => input.addEventListener("change", () => setTimeMode(input.value)));
  $("#trendMode").addEventListener("change", updateTrendTimeFields);
  $("#trendTimeForm").addEventListener("submit", (event) => { event.preventDefault(); renderOverview(); });
  $("#logSearchForm").addEventListener("submit", (event) => { event.preventDefault(); renderLogs(); });
  $("#closeDrawer").addEventListener("click", closeDrawer);
  $("#drawerBackdrop").addEventListener("click", closeDrawer);
  $("#userMenu").addEventListener("click", () => $("#logoutButton").classList.toggle("hidden"));
  $("#logoutButton").addEventListener("click", () => toast("공개 화면에서는 별도 로그아웃이 필요하지 않습니다."));
  document.addEventListener("visibilitychange", () => { if (!document.hidden) scheduleDemo(); });
  window.addEventListener("focus", scheduleDemo);
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDrawer(); if (event.key === "/" && !["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) { event.preventDefault(); $("#globalSearch").focus(); } });
}

async function initialize() {
  bindEvents();
  try {
    const response = await fetch("data/set01.json", { cache: "no-store" });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    state.data = await response.json();
    configureDemo(state.data.incidents.map(normalizeIncident));
    populateDatasetSelectors();
    initializeInputs();
    renderOverview();
    renderIncidentList();
    renderLogs();
    $("#lastUpdated").textContent = "방금 전 업데이트";
    scheduleDemo();
  } catch (error) {
    toast(`데이터를 불러오지 못했습니다: ${error.message}`, true);
  }
}

document.addEventListener("DOMContentLoaded", initialize);
