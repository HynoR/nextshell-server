// The web terminal: xterm.js on one side, the panel's WebSocket relay to the SSH session on the other.
// Binary frames carry terminal bytes both ways; text frames carry JSON control messages.
(() => {
  const el = document.getElementById("term");
  const stateEl = document.getElementById("state");
  const again = document.getElementById("reconnect");
  const stop = document.getElementById("disconnect");
  // The page's own colours (panel.css), so that the terminal follows them.
  const css = getComputedStyle(document.body);
  const colour = (name) => css.getPropertyValue(name).trim();
  const term = new Terminal({
    fontFamily: '"SF Mono", "JetBrains Mono", Menlo, Consolas, "PingFang SC", monospace',
    fontSize: 14, lineHeight: 1.15, cursorBlink: true, scrollback: 5000, allowProposedApi: false,
    theme: { background: colour("--bg"), foreground: colour("--text"), cursor: colour("--accent"), selectionBackground: colour("--accent") + "55" },
  });
  const fit = new FitAddon.FitAddon();
  term.loadAddon(fit);
  term.open(el);
  fit.fit();
  term.focus();
  const enc = new TextEncoder();
  let ws = null;

  function state(s, text) {
    stateEl.dataset.s = s;
    stateEl.textContent = text;
    again.hidden = s === "open" || s === "connecting";
    stop.hidden = !(s === "open" || s === "connecting");
  }

  function connect() {
    state("connecting", "连接中…");
    const url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + el.dataset.ws;
    ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    ws.onopen = () => ws.send(JSON.stringify({ csrf: el.dataset.csrf, cols: term.cols, rows: term.rows }));
    ws.onmessage = (ev) => {
      if (typeof ev.data !== "string") {
        term.write(new Uint8Array(ev.data));
        return;
      }
      const m = JSON.parse(ev.data);
      if (m.type === "ready") {
        state("open", "已连接");
        term.focus();
      } else if (m.type === "hostkey") {
        state("closed", m.changed ? "指纹不一致" : "需要确认指纹");
        showHostKey(m);
      } else if (m.type === "error") {
        state("closed", "未连接");
        term.writeln("\r\n\x1b[31m" + m.message + "\x1b[0m");
      } else if (m.type === "closed") {
        state("closed", "已断开");
        term.writeln("\r\n\x1b[90m" + m.message + "\x1b[0m");
      }
    };
    ws.onclose = () => {
      if (stateEl.dataset.s === "open" || stateEl.dataset.s === "connecting") state("closed", "已断开");
    };
  }

  function showHostKey(m) {
    const box = document.getElementById("hostkey");
    document.getElementById("hk-fp").textContent = m.fingerprint;
    const form = document.getElementById("hk-form");
    if (m.changed) {
      document.getElementById("hk-title").textContent = "主机指纹和记录的不一致";
      document.getElementById("hk-text").textContent =
        "服务器出示的密钥和记录的指纹对不上，可能是主机重装了，也可能有人在中间冒充它。已拒绝连接。服务器现在出示的指纹：";
      if (form) form.hidden = true;
      document.getElementById("hk-nope").textContent =
        "如果确认是主机换了密钥，请管理员在主机设置里清除旧指纹，再重新连接确认。";
    } else if (form) {
      document.getElementById("hk-input").value = m.fingerprint;
    }
    box.hidden = false;
  }

  term.onData((d) => { if (ws && ws.readyState === 1) ws.send(enc.encode(d)); });
  term.onBinary((d) => {
    if (!ws || ws.readyState !== 1) return;
    const b = new Uint8Array(d.length);
    for (let i = 0; i < d.length; i++) b[i] = d.charCodeAt(i) & 255;
    ws.send(b);
  });
  term.onResize(({ cols, rows }) => {
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ type: "resize", cols, rows }));
  });
  addEventListener("resize", () => fit.fit());
  again.addEventListener("click", () => { term.reset(); connect(); });
  stop.addEventListener("click", () => { if (ws) ws.close(); state("closed", "已断开"); });
  addEventListener("beforeunload", (e) => {
    if (stateEl.dataset.s === "open") e.preventDefault();
  });
  connect();
})();
