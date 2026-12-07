const TOKEN = document.querySelector('meta[name="app-token"]').content;

const state = {
  scope: "background",
  query: "",
  sort: { key: "memory", dir: -1 },
  pause: false,
  selected: new Set(),
  detailKey: "",
  programs: [],
  proc: null,
  procFlight: false,
  procError: false,
  scan: null,
  clean: { state: "idle" },
  groups: [],
  seen: new Set(),
  checked: new Set(),
  scanPolling: false,
  cleanPolling: false,
};

const $ = (id) => document.getElementById(id);
const modal = $("modal");
let modalResolver = null;
let toastTimer = 0;

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[ch]));
}

function human(n) {
  let value = Number(n) || 0;
  const units = ["B", "KB", "MB", "GB", "TB"];
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  if (index === 0) return `${Math.round(value)} B`;
  const digits = value >= 100 ? 0 : value >= 10 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[index]}`;
}

function formatTime(epoch) {
  if (!epoch) return "未知";
  const date = new Date(epoch * 1000);
  if (Number.isNaN(date.getTime())) return "未知";
  return date.toLocaleString("zh-CN", { hour12: false });
}

function toast(message) {
  const el = $("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.hidden = true; }, 3200);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    method: options.method || "GET",
    headers: {
      "X-App-Token": TOKEN,
      ...(options.body ? { "Content-Type": "application/json" } : {}),
    },
    body: options.body,
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(data.error || "请求失败");
  }
  return data;
}

function confirmDialog({ title, lines, ok, danger }) {
  return new Promise((resolve) => {
    modalResolver = resolve;
    $("modal-title").textContent = title;
    $("modal-body").innerHTML = lines.map((line) => `<p>${esc(line)}</p>`).join("");
    const okBtn = $("modal-ok");
    okBtn.textContent = ok || "确定";
    okBtn.className = danger ? "btn danger" : "btn primary";
    modal.hidden = false;
    okBtn.focus();
  });
}

function closeModal(value) {
  modal.hidden = true;
  const resolve = modalResolver;
  modalResolver = null;
  if (resolve) resolve(value);
}

function showView(name) {
  $("view-process").hidden = name !== "process";
  $("view-clean").hidden = name !== "clean";
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.classList.toggle("is-on", btn.dataset.view === name);
  });
  if (name === "process" && state.proc) renderProcesses();
  if (name === "clean") loadScan();
}

function visibleRows() {
  const rows = (state.proc && state.proc.rows) || [];
  const query = state.query.trim().toLowerCase();
  const filtered = rows.filter((row) => {
    if (state.scope !== "all" && row.category !== state.scope) return false;
    if (!query) return true;
    const hay = `${row.friendly} ${row.name} ${row.exe} ${row.window} ${row.pid} ${row.user}`.toLowerCase();
    return hay.includes(query);
  });
  const { key, dir } = state.sort;
  filtered.sort((a, b) => {
    const left = a[key];
    const right = b[key];
    let diff = 0;
    if (typeof left === "number" && typeof right === "number") diff = (left - right) * dir;
    else diff = String(left ?? "").localeCompare(String(right ?? ""), "zh-CN") * dir;
    return diff || a.pid - b.pid;
  });
  return filtered;
}

function programCount(rows) {
  return new Set(rows.map((row) => row.name.toLowerCase())).size;
}

function groupPrograms(rows) {
  const map = new Map();
  for (const row of rows) {
    const key = row.name.toLowerCase();
    let item = map.get(key);
    if (!item) {
      item = {
        key,
        name: row.name,
        friendly: row.friendly,
        rows: [],
        cpu: 0,
        memory: 0,
        canKill: 0,
        window: "",
        exe: "",
        user: row.user,
        lockReason: "",
      };
      map.set(key, item);
    }
    item.rows.push(row);
    item.cpu += row.cpu || 0;
    item.memory += row.memory || 0;
    if (row.can_kill) item.canKill += 1;
    else if (!item.lockReason) item.lockReason = row.lock_reason;
    if (row.window && row.window.length > (item.window || "").length) item.window = row.window;
    if (!item.exe && row.exe) item.exe = row.exe;
  }
  const { key, dir } = state.sort;
  const list = [...map.values()];
  list.sort((a, b) => {
    const field = key === "status_text" ? "friendly" : key;
    const left = a[field];
    const right = b[field];
    let diff = 0;
    if (typeof left === "number" && typeof right === "number") diff = (left - right) * dir;
    else diff = String(left ?? "").localeCompare(String(right ?? ""), "zh-CN") * dir;
    return diff || a.friendly.localeCompare(b.friendly, "zh-CN");
  });
  return list;
}

function renderProcesses() {
  const data = state.proc;
  if (!data || !data.ready) return;
  const rows = data.rows || [];
  const alive = new Set(rows.map((row) => row.pid));
  for (const pid of [...state.selected]) {
    if (!alive.has(pid)) state.selected.delete(pid);
  }
  const bgRows = rows.filter((row) => row.category === "background");
  const services = rows.filter((row) => row.category === "service").length;
  $("stat-cpu").textContent = `${data.cpu.toFixed(1)}%`;
  $("stat-mem").textContent = `${data.memory_percent.toFixed(0)}%`;
  $("stat-bg").textContent = String(programCount(bgRows));
  $("stat-all").textContent = String(rows.length);
  $("stat-bg-sub").textContent = `${bgRows.length} 个进程，已按程序合并`;
  $("stat-all-sub").textContent = `其中系统服务 ${services} 个`;
  $("bar-cpu").style.width = `${Math.min(100, data.cpu)}%`;
  $("bar-mem").style.width = `${Math.min(100, data.memory_percent)}%`;
  $("admin-banner").hidden = !!data.admin;
  $("perm-note").textContent = data.admin ? "当前是管理员，可以处理更多系统目录。" : "当前是标准权限。需要时用「管理员启动」。";
  const live = $("live-label");
  live.classList.toggle("is-paused", state.pause);
  const seconds = Math.max(0, Math.round(Date.now() / 1000 - data.generated));
  live.querySelector("span").textContent = state.pause ? "已暂停" : (seconds < 2 ? "刚刚更新" : `${seconds} 秒前更新`);
  document.querySelectorAll("#proc-tabs .tab").forEach((tab) => {
    const scope = tab.dataset.scope;
    const scoped = scope === "all" ? rows : rows.filter((row) => row.category === scope);
    const count = programCount(scoped);
    const label = { background: "后台程序", window: "正在使用", service: "系统服务", all: "全部进程" }[scope];
    tab.textContent = `${label} ${count}`;
    tab.classList.toggle("is-on", scope === state.scope);
  });
  const shown = groupPrograms(visibleRows());
  state.programs = shown;
  const wrap = $("table-wrap");
  const top = wrap.scrollTop;
  const body = $("proc-body");
  if (!shown.length) {
    const hint = state.scope === "background"
      ? "没有发现无窗口的后台程序。可以切换到「正在使用」或「全部进程」。"
      : "没有匹配的进程。";
    body.innerHTML = `<tr><td colspan="7" class="empty">${esc(hint)}</td></tr>`;
  } else {
    body.innerHTML = shown.map((item) => {
      const killPids = item.rows.filter((row) => row.can_kill).map((row) => row.pid);
      const picked = killPids.filter((pid) => state.selected.has(pid)).length;
      const sub = item.rows.length > 1
        ? `${item.rows.length} 个进程${item.window ? " · " + item.window : ""}`
        : (item.window || item.exe || item.name);
      const badge = item.canKill
        ? `<span class="tag">${item.rows.length > 1 ? item.rows.length + " 个进程" : "可结束"}</span>`
        : `<span class="tag lock">${esc(item.lockReason || "已锁定")}</span>`;
      const check = item.canKill
        ? `<input type="checkbox" data-pick="${esc(item.key)}" ${picked && picked === killPids.length ? "checked" : ""} aria-label="选择 ${esc(item.friendly)}" />`
        : "";
      return `<tr data-key="${esc(item.key)}" class="${state.detailKey === item.key ? "is-active" : ""}">
        <td class="check-col">${check}</td>
        <td><span class="name">${esc(item.friendly)}</span><span class="sub">${esc(sub)}</span></td>
        <td class="num">${item.cpu.toFixed(1)}%</td>
        <td class="num">${human(item.memory)}</td>
        <td>${item.rows.length > 1 ? "多个" : esc(item.rows[0].status_text)}</td>
        <td>${esc(item.user)}</td>
        <td>${badge}</td>
      </tr>`;
    }).join("");
    body.querySelectorAll("[data-pick]").forEach((box) => {
      const item = shown.find((entry) => entry.key === box.dataset.pick);
      if (!item) return;
      const killPids = item.rows.filter((row) => row.can_kill).map((row) => row.pid);
      const picked = killPids.filter((pid) => state.selected.has(pid)).length;
      box.indeterminate = picked > 0 && picked < killPids.length;
    });
  }
  wrap.scrollTop = top;
  const killable = [...state.selected].filter((pid) => {
    const row = rows.find((item) => item.pid === pid);
    return row && row.can_kill;
  });
  const killBtn = $("kill-btn");
  killBtn.disabled = killable.length === 0;
  killBtn.textContent = killable.length ? `结束选中 (${killable.length})` : "结束进程";
  renderDetail();
}

function renderDetail() {
  const el = $("detail");
  const item = state.programs.find((entry) => entry.key === state.detailKey);
  if (!item) {
    if (el.dataset.key !== "") {
      el.dataset.key = "";
      el.innerHTML = "<h2>进程详情</h2><p class=\"muted\">点一行可以查看路径和各个进程。</p>";
    }
    return;
  }
  const loadText = `${human(item.memory)} · ${item.cpu.toFixed(1)}% · ${item.rows.length} 个进程`;
  const signature = item.rows.map((row) => row.pid).sort((a, b) => a - b).join(",");
  if (el.dataset.key === item.key && el.dataset.sig === signature) {
    const load = $("detail-load");
    if (load) load.textContent = loadText;
    return;
  }
  el.dataset.key = item.key;
  el.dataset.sig = signature;
  const instances = item.rows
    .slice()
    .sort((a, b) => b.memory - a.memory)
    .slice(0, 6)
    .map((row) => `<div class="sample"><span>PID ${row.pid}${row.window ? " · " + esc(row.window) : ""}</span><b>${human(row.memory)}</b></div>`)
    .join("");
  el.innerHTML = `
    <h2>${esc(item.friendly)}</h2>
    <p class="muted">${esc(item.name)}</p>
    <dl>
      <div><dt>占用</dt><dd id="detail-load">${esc(loadText)}</dd></div>
      <div><dt>路径</dt><dd>${esc(item.exe || "读取不到路径")}</dd></div>
      <div><dt>进程</dt><dd>${instances || "无"}</dd></div>
    </dl>
    <div class="detail-actions">
      ${item.exe ? '<button class="btn ghost" type="button" id="copy-path">复制路径</button>' : ""}
      ${item.canKill ? '<button class="btn danger" type="button" id="kill-one">结束此程序</button>' : `<span class="tag lock">${esc(item.lockReason || "已锁定")}</span>`}
    </div>`;
}

async function killRows(rows) {
  const usable = rows.filter((row) => row && row.can_kill);
  if (!usable.length) {
    toast("这些进程已锁定，不能从这里结束");
    return;
  }
  const names = [...new Set(usable.map((row) => row.friendly))].slice(0, 6).join("、");
  const ok = await confirmDialog({
    title: usable.length > 1 ? `结束 ${usable.length} 个进程` : "结束进程",
    lines: [
      `确定结束「${names}」吗？这次会结束 ${usable.length} 个进程。`,
      "未保存的内容会丢失。系统关键进程和服务不会被结束。",
    ],
    ok: "结束进程",
    danger: true,
  });
  if (!ok) return;
  try {
    const result = await api("/api/processes/kill", {
      method: "POST",
      body: JSON.stringify({ pids: usable.map((row) => row.pid) }),
    });
    const failed = (result.results || []).filter((item) => !item.ok);
    if (failed.length) toast(failed[0].error || "有进程没有结束");
    else toast(`已结束 ${result.ended} 个进程`);
    state.selected.clear();
    const fresh = await api("/api/processes");
    state.proc = fresh;
    renderProcesses();
  } catch (error) {
    toast(error.message);
  }
}

function selectedProcs() {
  const rows = (state.proc && state.proc.rows) || [];
  return [...state.selected].map((pid) => rows.find((row) => row.pid === pid)).filter(Boolean);
}

function renderDisk(disk) {
  const el = $("disk-info");
  if (!disk) {
    el.textContent = "";
    return;
  }
  el.innerHTML = `<span>${esc(disk.drive)} 可用</span><strong>${human(disk.free)}</strong><small>共 ${human(disk.total)}</small>`;
}

function syncDefaults(groups) {
  for (const group of groups) {
    for (const item of group.items) {
      if (!state.seen.has(item.id)) {
        state.seen.add(item.id);
        if (item.default) state.checked.add(item.id);
      }
    }
  }
}

function selectedStats() {
  let bytes = 0;
  let files = 0;
  const caution = [];
  let recycle = false;
  let count = 0;
  for (const group of state.groups) {
    for (const item of group.items) {
      if (!state.checked.has(item.id)) continue;
      count += 1;
      bytes += item.bytes || 0;
      files += item.files || 0;
      if (item.kind === "recycle") recycle = true;
      if (item.risk === "caution") caution.push(item);
    }
  }
  return { bytes, files, caution, recycle, count };
}

function renderStage() {
  const data = state.scan || { state: "idle", groups: [] };
  const stage = $("clean-stage");
  renderDisk(data.disk);
  if (data.state === "running" || state.clean.state === "running") {
    const cleaning = state.clean.state === "running";
    const percent = cleaning ? (state.clean.percent || 0) : (data.percent || 0);
    const message = cleaning ? (state.clean.message || "正在清理") : (data.message || "正在扫描");
    const found = cleaning ? human(state.clean.freed || 0) : human(data.total_bytes || 0);
    stage.innerHTML = `
      <div class="hero">
        <div class="hero-main">
          <div class="orb is-busy" style="--p:${percent}"><strong>${Math.round(percent)}%</strong><small>${cleaning ? "清理中" : "扫描中"}</small></div>
          <div>
            <h2>${esc(message)}</h2>
            <p class="muted">${cleaning ? "已经释放 " + found : "目前发现 " + found}</p>
            <div class="progress"><i style="width:${percent}%"></i></div>
          </div>
        </div>
        ${renderGroups(data.groups || state.groups, false)}
      </div>`;
    return;
  }
  if (data.state === "error") {
    stage.innerHTML = `<div class="hero"><h2>扫描没有完成</h2><p class="muted">${esc(data.error || data.message || "请再试一次")}</p><button id="scan-btn" class="btn primary" type="button">重新扫描</button></div>`;
    return;
  }
  if (data.state !== "done") {
    stage.innerHTML = `
      <div class="hero">
        <div class="hero-main">
          <button id="scan-btn" class="orb" type="button"><strong>开始扫描</strong><small>检查缓存和临时文件</small></button>
          <div>
            <h2>先看有多少可以清理</h2>
            <p class="muted">扫描只读取文件大小，不会删除任何东西。确认清单之后才会清理。</p>
          </div>
        </div>
        <div class="principles">
          <article><strong>只动垃圾</strong><span class="muted">临时文件、缓存、错误报告、缩略图和更新残留。</span></article>
          <article><strong>不动个人文件</strong><span class="muted">桌面、文档、下载、图片、聊天记录和浏览器密码都不会删。</span></article>
          <article><strong>痕迹要勾选</strong><span class="muted">历史、Cookie、最近使用的文件默认不选。</span></article>
          <article><strong>关键进程锁定</strong><span class="muted">系统进程和服务不能从这里结束。</span></article>
        </div>
      </div>`;
    return;
  }
  const groups = data.groups || [];
  if (!groups.length) {
    stage.innerHTML = `
      <div class="hero">
        <h2>没有发现需要清理的垃圾</h2>
        <p class="muted">常见缓存和临时目录都检查过了。</p>
        <button id="rescan" class="btn ghost" type="button">重新扫描</button>
      </div>`;
    return;
  }
  const banner = state.clean.state === "done"
    ? `<div class="success">清理完成，释放 ${human(state.clean.freed || 0)}。${state.clean.failed ? `有 ${state.clean.failed} 个文件正在使用或没有权限，已跳过。` : ""}</div>`
    : "";
  stage.innerHTML = `
    ${banner}
    <div class="result-top">
      <div>
        <div class="eyebrow">发现可清理</div>
        <div class="giant">${human(data.total_bytes || 0)}</div>
      </div>
      <button id="rescan" class="btn ghost" type="button">重新扫描</button>
    </div>
    ${renderGroups(groups, true)}
    <div class="clean-bar">
      <div>
        <strong id="sel-text">已选 0 B</strong>
        <span id="sel-sub"></span>
      </div>
      <button id="clean-btn" class="btn primary" type="button">清理选中项</button>
    </div>`;
  updateCleanBar();
}

function renderGroups(groups, interactive) {
  if (!groups.length) return "";
  return `<div class="groups">${groups.map((group) => `
    <section class="group">
      <label class="group-head">
        ${interactive ? `<input type="checkbox" data-group="${esc(group.name)}" />` : ""}
        <strong>${esc(group.name)}</strong>
      </label>
      ${group.items.map((item) => `
        <article class="item">
          <div class="item-line">
            ${interactive ? `<input type="checkbox" data-item="${esc(item.id)}" ${state.checked.has(item.id) ? "checked" : ""} />` : ""}
            <div class="grow">
              <strong>${esc(item.name)} ${item.risk === "caution" ? '<span class="tag caution">手动</span>' : ""}</strong>
              <p>${esc(item.desc)}${item.truncated ? " 文件很多，本次先处理前 20 万个。" : ""}</p>
              ${item.samples && item.samples.length ? `<details class="samples"><summary>较大的文件</summary>${item.samples.map((sample) => `<div class="sample"><span>${esc(sample.name)}</span><b>${human(sample.bytes)}</b></div>`).join("")}</details>` : ""}
            </div>
            <div class="size">${human(item.bytes)}<small class="sub">${item.files} ${esc(item.unit || "个文件")}</small></div>
          </div>
        </article>`).join("")}
    </section>`).join("")}</div>`;
}

function updateCleanBar() {
  const text = $("sel-text");
  if (!text) return;
  const stats = selectedStats();
  text.textContent = `已选 ${human(stats.bytes)}`;
  $("sel-sub").textContent = `${stats.count} 项 · ${stats.files} 个文件`;
  const btn = $("clean-btn");
  if (btn) btn.disabled = stats.count === 0 || state.clean.state === "running";
  document.querySelectorAll("[data-group]").forEach((box) => {
    const group = state.groups.find((item) => item.name === box.dataset.group);
    if (!group) return;
    const picked = group.items.filter((item) => state.checked.has(item.id)).length;
    box.checked = picked === group.items.length && picked > 0;
    box.indeterminate = picked > 0 && picked < group.items.length;
  });
}

function applyScan(data) {
  state.scan = data;
  state.groups = data.groups || [];
  syncDefaults(state.groups);
  renderStage();
}

async function loadScan() {
  try {
    const data = await api("/api/scan");
    applyScan(data);
    if (data.state === "running") pollScan();
  } catch (error) {
    toast(error.message || "扫描状态获取失败");
  }
}

function pollScan() {
  if (state.scanPolling) return;
  state.scanPolling = true;
  const tick = async () => {
    try {
      const data = await api("/api/scan");
      applyScan(data);
      if (data.state === "running") setTimeout(tick, 500);
      else state.scanPolling = false;
    } catch (error) {
      state.scanPolling = false;
      toast("扫描进度中断了");
    }
  };
  setTimeout(tick, 500);
}

async function startScan() {
  try {
    const data = await api("/api/scan", { method: "POST", body: "{}" });
    state.seen.clear();
    state.checked.clear();
    state.clean = { state: "idle" };
    applyScan(data);
    if (data.state === "running") pollScan();
  } catch (error) {
    toast(error.message);
  }
}

function applyClean(data) {
  state.clean = data;
  if (data.groups) {
    state.groups = data.groups;
    if (state.scan) {
      state.scan.groups = data.groups;
      state.scan.total_bytes = data.total_bytes;
      if (data.disk) state.scan.disk = data.disk;
    }
  }
  renderStage();
}

function pollClean() {
  if (state.cleanPolling) return;
  state.cleanPolling = true;
  const tick = async () => {
    try {
      const data = await api("/api/clean");
      applyClean(data);
      if (data.state === "running") setTimeout(tick, 400);
      else state.cleanPolling = false;
    } catch (error) {
      state.cleanPolling = false;
      toast("清理进度中断了");
    }
  };
  setTimeout(tick, 400);
}

async function startClean() {
  const ids = [];
  for (const group of state.groups) {
    for (const item of group.items) {
      if (state.checked.has(item.id)) ids.push(item.id);
    }
  }
  if (!ids.length) {
    toast("请先勾选要清理的项目");
    return;
  }
  const stats = selectedStats();
  const lines = [
    `将清理 ${stats.count} 项，大约 ${human(stats.bytes)}，共 ${stats.files} 个文件。`,
    "清掉的缓存和临时文件不会进入回收站，不能恢复。",
  ];
  if (stats.recycle) lines.push("其中包括清空回收站，里面的文件会被永久删除。");
  if (stats.caution.length) lines.push("其中包含需要手动确认的项目：" + stats.caution.map((item) => item.name).join("、"));
  const ok = await confirmDialog({ title: "确认清理", lines, ok: "开始清理", danger: true });
  if (!ok) return;
  try {
    const data = await api("/api/clean", { method: "POST", body: JSON.stringify({ ids }) });
    applyClean(data);
    pollClean();
  } catch (error) {
    toast(error.message);
  }
}

function bindProcess() {
  $("proc-tabs").addEventListener("click", (event) => {
    const tab = event.target.closest(".tab");
    if (!tab) return;
    state.scope = tab.dataset.scope;
    renderProcesses();
  });
  $("proc-search").addEventListener("input", (event) => {
    state.query = event.target.value;
    renderProcesses();
  });
  $("pause-btn").addEventListener("click", () => {
    state.pause = !state.pause;
    $("pause-btn").textContent = state.pause ? "继续刷新" : "暂停刷新";
    renderProcesses();
  });
  $("kill-btn").addEventListener("click", () => killRows(selectedProcs()));
  document.querySelector("thead").addEventListener("click", (event) => {
    const btn = event.target.closest("[data-sort]");
    if (!btn) return;
    const key = btn.dataset.sort;
    if (state.sort.key === key) state.sort.dir *= -1;
    else state.sort = { key, dir: key === "friendly" || key === "status_text" || key === "user" ? 1 : -1 };
    renderProcesses();
  });
  $("proc-body").addEventListener("change", (event) => {
    const box = event.target.closest("[data-pick]");
    if (!box) return;
    const item = state.programs.find((entry) => entry.key === box.dataset.pick);
    if (!item) return;
    for (const row of item.rows) {
      if (!row.can_kill) continue;
      if (box.checked) state.selected.add(row.pid);
      else state.selected.delete(row.pid);
    }
    renderProcesses();
  });
  $("proc-body").addEventListener("click", (event) => {
    if (event.target.closest("input")) return;
    const row = event.target.closest("tr[data-key]");
    if (!row) return;
    state.detailKey = row.dataset.key;
    renderProcesses();
  });
  $("detail").addEventListener("click", (event) => {
    const item = state.programs.find((entry) => entry.key === state.detailKey);
    if (!item) return;
    if (event.target.id === "copy-path" && item.exe) {
      navigator.clipboard.writeText(item.exe).then(() => toast("已复制路径")).catch(() => toast("复制失败"));
    }
    if (event.target.id === "kill-one") killRows(item.rows);
  });
}

function bindClean() {
  $("clean-stage").addEventListener("click", (event) => {
    const btn = event.target.closest("button");
    if (!btn) return;
    if (btn.id === "scan-btn" || btn.id === "rescan") startScan();
    if (btn.id === "clean-btn") startClean();
  });
  $("clean-stage").addEventListener("change", (event) => {
    const item = event.target.closest("[data-item]");
    if (item) {
      if (item.checked) state.checked.add(item.dataset.item);
      else state.checked.delete(item.dataset.item);
      updateCleanBar();
    }
    const groupBox = event.target.closest("[data-group]");
    if (groupBox) {
      const group = state.groups.find((entry) => entry.name === groupBox.dataset.group);
      if (!group) return;
      for (const entry of group.items) {
        if (groupBox.checked) state.checked.add(entry.id);
        else state.checked.delete(entry.id);
      }
      renderStage();
    }
  });
}

async function pollProcesses() {
  const tick = async () => {
    if (state.pause || state.procFlight) return;
    state.procFlight = true;
    try {
      state.proc = await api("/api/processes");
      state.procError = false;
      if (!$("view-process").hidden) renderProcesses();
    } catch (error) {
      if (!state.procError) toast("连不上净程服务。请确认启动窗口还开着。");
      state.procError = true;
    } finally {
      state.procFlight = false;
    }
  };
  await tick();
  setInterval(tick, 1000);
}

$("modal-ok").addEventListener("click", () => closeModal(true));
$("modal-cancel").addEventListener("click", () => closeModal(false));
modal.addEventListener("click", (event) => {
  if (event.target === modal) closeModal(false);
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !modal.hidden) closeModal(false);
});
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => showView(btn.dataset.view));
});
$("exit-btn").addEventListener("click", async () => {
  const ok = await confirmDialog({
    title: "退出净程",
    lines: ["退出后，进程监控和清理都会停止。下次双击「启动净程」可以再打开。"],
    ok: "退出",
    danger: false,
  });
  if (!ok) return;
  try {
    await api("/api/shutdown", { method: "POST", body: "{}" });
    toast("净程已退出，可以关闭这个页面");
  } catch (error) {
    toast(error.message);
  }
});

bindProcess();
bindClean();
showView("process");
pollProcesses();
loadScan();
