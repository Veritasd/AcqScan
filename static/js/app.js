// AcqScan 前端工具
// 跟原 Gathery 没关系, 全是我自己写的

window.AQ = {
  // 简易 toast
  toast: function (m, t) {
    var d = document.createElement("div");
    d.className = "toast " + (t || "success");
    d.textContent = m;
    document.body.appendChild(d);
    setTimeout(function () { d.style.opacity = "0"; d.style.transition = "opacity .3s"; }, 2200);
    setTimeout(function () { d.remove(); }, 2600);
  },

  // 通用 fetch, 401 跳登录
  api: async function (u, o) {
    o = o || {};
    o.credentials = "same-origin";
    var r = await fetch(u, o);
    if (r.status === 401) { location.href = "/login"; return null; }
    var d = await r.json().catch(function () { return {}; });
    if (!r.ok) throw new Error(d.error || ("请求挂了 " + r.status));
    return d;
  },

  // 提交任务 + 轮询
  submit: async function (url, payload, onProgress, onDone) {
    var r = await AQ.api(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    var tid = r.task_id;
    onProgress && onProgress({ status: "running", progress: "0%", partial: [] });
    AQ._showStrip("任务运行中", url);

    var stop = false;
    async function loop() {
      while (!stop) {
        await new Promise(function (r) { setTimeout(r, 1200); });
        try {
          var t = await AQ.api("/api/task/" + tid);
          onProgress && onProgress(t);
          if (t.status === "done") {
            stop = true;
            onDone && onDone(null, t.result);
            AQ._hideStrip();
            return;
          } else if (t.status === "error") {
            stop = true;
            onDone && onDone(new Error(t.error || "任务挂了"), null);
            AQ._hideStrip();
            return;
          }
        } catch (e) {
          stop = true;
          onDone && onDone(e, null);
          AQ._hideStrip();
        }
      }
    }
    loop();
    return tid;
  },

  _showStrip: function (name, url) {
    var s = document.getElementById("task-strip");
    if (!s) return;
    s.querySelector(".name").textContent = name;
    s.classList.add("show");
  },
  _hideStrip: function () {
    var s = document.getElementById("task-strip");
    if (s) s.classList.remove("show");
  },

  copy: function (t) {
    if (navigator.clipboard) {
      navigator.clipboard.writeText(t).then(function () { AQ.toast("已复制"); });
    } else {
      var ta = document.createElement("textarea");
      ta.value = t; document.body.appendChild(ta);
      ta.select(); document.execCommand("copy");
      document.body.removeChild(ta);
      AQ.toast("已复制");
    }
  },

  esc: function (s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  },

  setOut: function (el, text, opts) {
    if (!el) return;
    opts = opts || {};
    if (!text) { el.innerHTML = '<span class="placeholder">没结果, 先操作一下</span>'; return; }
    if (opts.format === "kv" && typeof text === "object") {
      el.innerHTML = Object.keys(text).map(function (k) {
        return '<div class="kv-line"><span class="kv-key">' + AQ.esc(k) + ":</span> "
          + '<span class="kv-val">' + AQ.esc(text[k]) + "</span></div>";
      }).join("");
    } else {
      el.textContent = typeof text === "string" ? text : JSON.stringify(text, null, 2);
    }
  },

  // 表格渲染 - 通用
  renderTable: function (el, rows, cols) {
    if (!el) return;
    if (!rows || !rows.length) {
      el.innerHTML = '<div class="empty-tip">没数据</div>';
      return;
    }
    var thead = cols.map(function (c) { return "<th>" + AQ.esc(c.title) + "</th>"; }).join("");
    var tbody = rows.map(function (r) {
      return "<tr>" + cols.map(function (c) {
        var v = c.render ? c.render(r) : (r[c.key] != null ? r[c.key] : "-");
        return "<td>" + (v == null ? "-" : AQ.esc(String(v))) + "</td>";
      }).join("") + "</tr>";
    }).join("");
    el.innerHTML = '<div class="table-wrap"><table class="table"><thead><tr>' + thead + "</tr></thead><tbody>" + tbody + "</tbody></table></div>";
  },

  download: function (name, text) {
    var b = new Blob([text], { type: "text/plain;charset=utf-8" });
    var u = URL.createObjectURL(b);
    var a = document.createElement("a");
    a.href = u; a.download = name;
    document.body.appendChild(a); a.click();
    document.body.removeChild(a); URL.revokeObjectURL(u);
  },
};

document.addEventListener("DOMContentLoaded", function () {
  // 退出
  document.querySelectorAll("[data-action=logout]").forEach(function (b) {
    b.addEventListener("click", async function () {
      await fetch("/api/logout", { method: "POST" });
      location.href = "/login";
    });
  });

  // tabs
  document.querySelectorAll(".tab").forEach(function (t) {
    t.addEventListener("click", function () {
      var p = t.parentElement;
      p.querySelectorAll(".tab").forEach(function (x) { x.classList.remove("active"); });
      t.classList.add("active");
      document.querySelectorAll(".tab-panel").forEach(function (x) { x.classList.remove("active"); });
      var panel = document.querySelector('.tab-panel[data-panel="' + t.dataset.tab + '"]');
      if (panel) panel.classList.add("active");
    });
  });
});
