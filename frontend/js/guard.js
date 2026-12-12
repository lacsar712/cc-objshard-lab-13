/* objshard-13 · 出站票据门闩三页共用渲染器。
 * 三个页面（出站签发详情 / 分片落盘队列 / 分片会话卡片）都只认
 * /api/rollback/board 返回的同一份规范页态，前端不自行推导票据有效性。
 */
(function () {
  "use strict";

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function chip(text, kind) {
    return '<span class="chip ' + (kind || "") + '">' + esc(text) + "</span>";
  }

  // 与后端 outbound_guard.NOTICE_ACTIVE 同源的内置口径：即使接口文案缺失，
  // 三个页面也必须挂出“已出站禁止回退”的完整说明。
  const NOTICE_ACTIVE_TEXT =
    "出站票仍在有效期内，已正式定档出站的对象禁止退回试分片；请先在出站签发详情正式作废注销票据。";
  const NOTICE_OPEN_TEXT =
    "出站票已失效（作废/注销或到期），允许退回试分片并重开字节流试写；影子试写记录不冒充现行分片。";

  function writable() {
    return !window.OS || !OS.me || OS.me.role === "dispatcher";
  }

  function ticketChip(st) {
    const label = st.identity.ticket_state || "未知";
    if (st.ticket_valid) return chip("出站票有效", "ok");
    if (label === "已作废" || label === "已注销") return chip("票据已作废注销", "warn");
    if (label === "已过期") return chip("票据已过期", "warn");
    return chip("票据" + label, "");
  }

  function violationHtml(st) {
    if (!st.violations || !st.violations.length) return "";
    return '<ul class="guard-violations">' + st.violations.map((v) =>
      "<li>" + chip(v.level === "critical" ? "账实冲突" : "提示", "warn") + " " + esc(v.text) + "</li>"
    ).join("") + "</ul>";
  }

  function actionsHtml(st, source, ref) {
    const locked = !!st.ticket_valid;
    const canWrite = writable();
    const backLabel = locked ? "已出站·禁止回退" : "退回试分片";
    const backDisabled = locked || !canWrite;
    let extra = "";
    if (source === "releases") {
      const voided = st.identity.ticket_state === "已作废" || st.identity.ticket_state === "已注销";
      extra =
        '<button type="button" class="guard-btn guard-btn-void" data-guard-act="void" data-ref="' + esc(ref) +
        '" ' + ((voided || !canWrite) ? "disabled" : "") + '>正式作废注销票据</button>' +
        '<button type="button" class="guard-btn guard-btn-issue" data-guard-act="issue" data-ref="' + esc(ref) +
        '" ' + (canWrite ? "" : "disabled") + '>签发/续期有效票</button>';
    }
    return (
      '<div class="guard-actions">' +
      '<button type="button" class="guard-btn guard-btn-back' + (locked ? " is-locked" : "") +
      '" data-guard-act="back" data-source="' + esc(source) + '" data-ref="' + esc(ref) +
      '" ' + (backDisabled ? "disabled" : "") + '>' + (locked ? "🔒 " : "") + esc(backLabel) + "</button>" +
      extra +
      (canWrite ? "" : '<span class="muted">只读账号不可执行写操作</span>') +
      "</div>"
    );
  }

  function noticeHtml(st) {
    const text = st.notice || (st.ticket_valid ? NOTICE_ACTIVE_TEXT : NOTICE_OPEN_TEXT);
    return '<p class="guard-notice' + (st.ticket_valid ? " is-locked" : " is-open") + '">' +
      (st.ticket_valid ? "⛔ " : "✅ ") + esc(text) + "</p>";
  }

  function identityGrid(st) {
    const i = st.identity;
    const statuses = Object.keys(i.part_statuses || {}).map((k) => chip(k + "×" + i.part_statuses[k], "")).join(" ");
    const rows = [
      ["出站票", i.ticket ? "<code>" + esc(i.ticket) + "</code>" : "—"],
      ["签发号", esc(i.sign_no || "—")],
      ["对象键", esc(i.object_key || "—")],
      ["会话号", esc(i.session_no || "—")],
      ["合并/链", esc((i.merge_no || "—") + " / " + (i.chain_no || "—"))],
      ["有效期", i.expires_at ? esc("至 " + i.expires_at) : (i.ticket ? "长期（未设到期）" : "—")],
      ["作废时间", esc(i.voided_at || "—")],
      ["落盘边", (i.part_count || 0) + " 片 " + (statuses || "")],
    ];
    return '<dl class="guard-grid">' + rows.map(([k, v]) =>
      "<dt>" + esc(k) + "</dt><dd>" + v + "</dd>").join("") + "</dl>";
  }

  function releaseCard(st) {
    const i = st.identity;
    if (!i.sign_id) return "";
    const ref = i.ticket || i.sign_no || i.session_no || "";
    return (
      '<div class="guard-item ' + (st.ticket_valid ? "is-locked" : "is-open") + '" data-guard-object="' + esc(ref) + '">' +
      '<div class="guard-item-head"><h3>' + esc(i.sign_no || ("签发 #" + i.sign_id)) + "</h3>" +
      ticketChip(st) + chip(st.marker, st.ticket_valid ? "warn" : "ok") + "</div>" +
      identityGrid(st) + noticeHtml(st) + violationHtml(st) +
      actionsHtml(st, "releases", ref) +
      "</div>"
    );
  }

  function queueRow(st) {
    const i = st.identity;
    const ref = i.session_no || i.object_key || i.ticket || "";
    const edgeChips = Object.keys(i.part_statuses || {}).map((k) => chip(k + "×" + i.part_statuses[k], k === "试分片" ? "warn" : "")).join(" ");
    return (
      '<div class="guard-item queue-row ' + (st.ticket_valid ? "is-locked" : "is-open") + '">' +
      '<div class="guard-item-head"><h3>' + esc(i.session_no || i.object_key || ref) + "</h3>" +
      ticketChip(st) + chip(st.marker, st.ticket_valid ? "warn" : "ok") + "</div>" +
      '<div class="guard-queue-meta"><span>对象键：<code>' + esc(i.object_key || "—") + "</code></span>" +
      "<span>落盘边：" + ((i.part_count || 0) ? i.part_count + " 片（" + (edgeChips || "无") + "）" : "无落盘行") + "</span>" +
      "<span>会话状态：" + esc(i.session_status || "—") + "</span></div>" +
      noticeHtml(st) + violationHtml(st) +
      actionsHtml(st, "parts", ref) +
      (st.ticket_valid ? '<p class="guard-hint">退回入口已在本队列收严；如需重写，请先到「出站」页作废注销票据。</p>' : "") +
      "</div>"
    );
  }

  function sessionCard(st) {
    const i = st.identity;
    const ref = i.session_no || i.object_key || i.ticket || "";
    // 唯一口径：试写入口只认服务端按票据有效期算出的 trial_writable（恒等于
    // !ticket_valid），绝不读取会话自身状态——违规回退对象也不会被误标可写。
    const locked = !st.trial_writable;
    const canWrite = writable();
    const entry = (
      '<div class="trial-entry ' + st.entry_mode + '">' +
      '<div class="trial-entry-head"><strong>十六进制字节流试写入口</strong>' +
      (locked ? chip("已关严", "warn") : chip("已放开", "ok")) + "</div>" +
      '<div class="row trial-input-row">' +
      '<label class="trial-hex-label">字节流 HEX<textarea data-trial-hex rows="2" placeholder="例如 6162636465663738（写入影子试分片台账）" ' +
      (locked || !canWrite ? "disabled" : "") + '></textarea></label>' +
      '<label class="trial-part-label">片号<input data-trial-part value="9" ' + (locked || !canWrite ? "disabled" : "") + " /></label>" +
      '<button type="button" class="guard-btn guard-btn-trial" data-guard-act="trial" data-ref="' + esc(ref) +
      '" ' + (locked || !canWrite ? "disabled" : "") + ">试写字节流</button>" +
      "</div>" +
      (locked
        ? '<p class="trial-locked-note">🔒 ' + esc(NOTICE_LOCKED) + "</p>"
        : '<p class="muted">试写块只进 <code>trial_shard_record</code> 影子台账（is_current=0），不会叠到正式对象键。</p>') +
      '<pre data-trial-out class="mono trial-out"></pre>' +
      "</div>"
    );
    return (
      '<div class="guard-item session-card ' + (locked ? "is-locked" : "is-open") + '" data-guard-object="' + esc(ref) + '">' +
      '<div class="guard-item-head"><h3>会话卡片 · ' + esc(i.session_no || ref) + "</h3>" +
      ticketChip(st) + chip(st.marker, locked ? "warn" : "ok") + "</div>" +
      '<div class="guard-queue-meta"><span>对象键：<code>' + esc(i.object_key || "—") + "</code></span>" +
      "<span>桶：" + esc(i.bucket_code || "—") + "</span><span>会话状态：" + esc(i.session_status || "—") + "</span></div>" +
      noticeHtml(st) + violationHtml(st) + entry +
      actionsHtml(st, "sessions", ref) +
      "</div>"
    );
  }

  const NOTICE_LOCKED = "有效出站票未作废前，会话卡片不得重跑字节流试写；票据正式作废注销后入口自动放开。";

  const OSGuard = {
    mode: null,
    board: null,
    onChanged: null,
    _bound: false,

    async reload() {
      const board = await OS.get("/api/rollback/board");
      this.board = board;
      this.render(board);
      return board;
    },

    render(board) {
      const banner = document.getElementById("guard-banner");
      if (banner) {
        const lockedCount = (board.states || []).filter((s) => s.ticket_valid).length;
        banner.className = "guard-banner " + (lockedCount ? "locked" : "open");
        banner.textContent = (lockedCount ? "⛔ 已出站禁止回退：当前 " + lockedCount + " 个对象持有有效出站票，三页回退与试写入口全部拦截收口。" : "✅ 当前无有效出站票锁定对象，票据失效对象可按策略退回试分片重写。") +
          " 原则：" + board.principle;
      }
      const rec = board.reconcile || {};
      const recBox = document.getElementById("guard-reconcile");
      if (recBox) {
        recBox.innerHTML = "对账结论：" + (rec.ok ? chip("账实对齐", "ok") : chip(rec.summary_zh || "存在冲突", "warn")) +
          " 票据主行 " + esc(rec.ticket_count) + " · 回退台账 拦截 " + (rec.rollback_records || {}).blocked +
          " / 成功 " + (rec.rollback_records || {}).rolled_back + " / 有效票下非法成功 " +
          ((rec.rollback_records || {}).illegal_success_under_valid_ticket) +
          " · 影子记录冒充现行 " + (rec.trial_records || {}).mis_current +
          " · SQLite " + esc(rec.integrity_check || "");
      }

      if (this.mode === "releases") {
        const box = document.getElementById("guard-release-list");
        if (box) box.innerHTML = (board.states || []).map(releaseCard).join("") || '<p class="muted">暂无出站签发</p>';
        const sel = document.getElementById("guard-strategy-select");
        if (sel) {
          const cur = (board.strategy && board.strategy.current) || "ticket_locked";
          sel.innerHTML = Object.keys(board.strategy.strategies || {}).map((k) =>
            '<option value="' + esc(k) + '"' + (k === cur ? " selected" : "") + ">" +
            esc(board.strategy.strategies[k].label + "（" + k + "）") + "</option>").join("");
        }
        const curBox = document.getElementById("guard-strategy-current");
        if (curBox && board.strategy) {
          const meta = (board.strategy.strategies || {})[board.strategy.current] || {};
          curBox.textContent = "当前：" + board.strategy.current + " · 票据硬门闩=" + (board.strategy.ticket_guard || "hard") +
            "（热修切换不会放松有效票拦截）" + (meta.desc ? " · " + meta.desc : "");
        }
        const recs = document.getElementById("guard-records");
        if (recs) recs.textContent = (board.records || []).slice(0, 15).map((r) =>
          [r.created_at, r.outcome, "ticket_valid=" + r.ticket_valid, r.source, r.rollback_no, r.ticket || "", r.reason || ""].join(" | ")
        ).join("\n") || "暂无回退台账";
      }
      if (this.mode === "parts") {
        const box = document.getElementById("guard-queue-list");
        if (box) box.innerHTML = (board.states || []).map(queueRow).join("") || '<p class="muted">暂无落盘队列对象</p>';
      }
      if (this.mode === "sessions") {
        const box = document.getElementById("guard-session-cards");
        if (box) box.innerHTML = (board.states || []).map(sessionCard).join("") || '<p class="muted">暂无分片会话卡片</p>';
      }
    },

    async act(btn) {
      const act = btn.dataset.guardAct;
      const ref = btn.dataset.ref || "";
      try {
        if (act === "back") {
          const source = btn.dataset.source || this.mode || "api";
          if (!window.confirm("确认把对象 " + ref + " 退回试分片？\n（若其出站票仍有效，服务端将硬拦截，不会写入回退。）")) return;
          const out = await OS.post("/api/rollback/back", { ref: ref, source: source, reason: "页面手动回退" });
          OS.flash("回退完成：" + (out.rollback_no || ""), false);
        } else if (act === "void") {
          if (!window.confirm("确认正式作废注销票据 " + ref + "？\n作废后出站三页才会放开试分片回退与字节流试写。")) return;
          await OS.post("/api/rollback/void", { ref: ref, reason: "出站签发详情页正式作废注销" });
          OS.flash("票据已正式作废注销，三页试分片入口放开", false);
        } else if (act === "issue") {
          await OS.post("/api/rollback/issue", { ref: ref, valid_days: 30 });
          OS.flash("已签发/续期有效出站票（30 天），回退入口重新收严", false);
        } else if (act === "trial") {
          const item = btn.closest(".guard-item");
          const hex = item ? item.querySelector("[data-trial-hex]").value.trim() : "";
          const partNo = item ? item.querySelector("[data-trial-part]").value.trim() : "";
          const outBox = item ? item.querySelector("[data-trial-out]") : null;
          const out = await OS.post("/api/rollback/trial-write", { ref: ref, hex: hex, part_number: partNo });
          if (outBox) outBox.textContent = JSON.stringify(out.trial, null, 2);
          OS.flash(out.message || "试写块已入影子台账", false);
        }
        await this.reload();
        if (typeof this.onChanged === "function") this.onChanged();
      } catch (ex) {
        OS.flash(ex, true);
        await this.reload().catch(() => {});
      }
    },

    bind() {
      if (this._bound) return;
      this._bound = true;
      document.addEventListener("click", (ev) => {
        const btn = ev.target.closest("[data-guard-act]");
        if (!btn || btn.disabled) return;
        if (!document.body.contains(btn)) return;
        this.act(btn).catch((err) => OS.flash(err, true));
      });
      document.addEventListener("submit", (ev) => {
        if (ev.target && ev.target.id === "guard-strategy-form") ev.preventDefault();
      });
      const apply = document.getElementById("guard-strategy-apply");
      if (apply) {
        apply.addEventListener("click", async () => {
          const sel = document.getElementById("guard-strategy-select");
          try {
            await OS.post("/api/rollback/strategy", { strategy: sel.value });
            OS.flash("状态回退策略已热修切换为 " + sel.value + "（有效票硬门闩不变）", false);
            await this.reload();
          } catch (ex) { OS.flash(ex, true); }
        });
      }
      const refresh = document.getElementById("guard-refresh");
      if (refresh) refresh.addEventListener("click", () => this.reload().catch((err) => OS.flash(err, true)));
    },

    mount(mode, onChanged) {
      this.mode = mode;
      this.onChanged = onChanged || null;
      this.bind();
      this.reload().catch((err) => OS.flash(err, true));
    },
  };

  window.OSGuard = OSGuard;
})();
