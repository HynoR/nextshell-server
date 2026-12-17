// Small enhancements only: every page works without this script.
const root = document.documentElement;
root.classList.add("js");
if (navigator.clipboard) root.classList.add("can-copy"); // only over HTTPS or on loopback
const all = (sel, el = document) => Array.from(el.querySelectorAll(sel));

function toast(text) {
  all(".toast").forEach((t) => t.remove());
  const t = document.createElement("div");
  t.className = "toast brief";
  t.setAttribute("role", "status");
  t.textContent = text;
  document.body.append(t);
}

document.addEventListener("click", (e) => {
  const copy = e.target.closest("[data-copy]");
  if (copy) navigator.clipboard.writeText(copy.dataset.copy).then(() => toast("已复制"), () => toast("复制失败"));
  // A menu closes when something else is clicked.
  all("details.menu[open]").forEach((d) => { if (!d.contains(e.target)) d.open = false; });
  // Create forms that are already in the page open without a round trip.
  const a = e.target.closest("a[data-drawer]");
  const drawer = a && document.getElementById(a.dataset.drawer);
  if (drawer && !e.metaKey && !e.ctrlKey && !e.shiftKey) {
    e.preventDefault();
    all(".drawer").forEach((d) => { d.hidden = d !== drawer; });
    all("tr.on").forEach((r) => r.classList.remove("on"));
    history.pushState(null, "", a.href);
    drawer.querySelector("input:not([type=hidden])").focus();
  }
});
addEventListener("popstate", () => location.reload());

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.isComposing) return;
  const menu = document.querySelector("details.menu[open]");
  if (menu) {
    menu.open = false;
    menu.querySelector("summary").focus();
    return;
  }
  const close = document.querySelector(".drawer:not([hidden]) .drawer-head a");
  if (close) close.click();
});

document.addEventListener("submit", (e) => {
  const f = e.target.closest("[data-confirm]");
  if (f && !confirm(f.dataset.confirm)) e.preventDefault();
});

// Filters apply as soon as they are changed.
document.addEventListener("change", (e) => {
  if (e.target.matches("[data-auto]")) e.target.form.requestSubmit();
});

// Show only the fields the chosen authentication uses.
function syncAuth(sel) {
  all("[data-for]", sel.form).forEach((el) => {
    el.hidden = !el.dataset.for.split(" ").includes(sel.value);
  });
}
all("[data-auth]").forEach((sel) => {
  syncAuth(sel);
  sel.addEventListener("change", () => syncAuth(sel));
});

// Ticking hosts: count them, and let the header's box tick this page.
all("[data-picks]").forEach((form) => {
  const boxes = all("input[name=host]", form), head = form.querySelector("[data-all]");
  const count = form.querySelector("[data-count]"), rest = form.querySelector("[data-rest]");
  const bar = form.querySelector(".bar.selected"), scroll = form.querySelector(".scroll");
  let shown = 0;
  const sync = (row) => {
    const on = boxes.filter((b) => b.checked).length;
    if (head) {
      head.checked = on > 0 && on === boxes.length;
      head.indeterminate = on > 0 && on < boxes.length;
    }
    if (count) count.textContent = `已选 ${on + (rest && rest.checked ? Number(rest.dataset.rest) : 0)} 台`;
    // The bar takes room from the list: scroll by as much, so that the rows stay under the pointer.
    const h = bar ? bar.offsetHeight : 0;
    if (h !== shown && scroll.scrollHeight > scroll.clientHeight) {
      scroll.scrollTop += h - shown;
      if (row) row.scrollIntoView({ block: "nearest" }); // the one just ticked may now be under the header
    }
    shown = h;
  };
  form.addEventListener("change", (e) => {
    if (e.target === head) boxes.forEach((b) => { b.checked = head.checked; });
    sync(e.target.closest("tbody tr"));
  });
  form.addEventListener("reset", () => setTimeout(sync));
  addEventListener("pageshow", () => sync()); // a page come back to may have kept its ticks
  sync();
});

// Folders opened by hand stay open from page to page.
const openFolders = "nsp-folders";
let opened = {};
try { opened = JSON.parse(sessionStorage.getItem(openFolders)) || {}; } catch { /* nothing kept */ }
all("details[data-folder-id]").forEach((d) => {
  if (opened[d.dataset.folderId]) d.open = true;
  d.addEventListener("toggle", () => {
    if (d.open) opened[d.dataset.folderId] = 1;
    else delete opened[d.dataset.folderId];
    try { sessionStorage.setItem(openFolders, JSON.stringify(opened)); } catch { /* not kept, then */ }
  });
});

// With a drawer open, keep its row in sight and let the keyboard start in it.
const row = document.querySelector("tr.on");
if (row) row.scrollIntoView({ block: "nearest" });
const drawer = document.querySelector(".drawer:not([hidden]):not(.beside)");
if (drawer && !drawer.querySelector("[autofocus]")) {
  drawer.tabIndex = -1;
  drawer.focus({ preventScroll: true });
}

// A folder upload: some browsers send only each file's name, so send the paths beside the files, in order.
all("[data-folder]").forEach((input) => {
  input.addEventListener("change", () => {
    const out = input.form.querySelector("[data-paths]");
    if (out) out.value = Array.from(input.files, (f) => f.webkitRelativePath || f.name).join("\n");
  });
});

// The human check comes from Cloudflare; say so when it cannot be reached.
const widget = document.querySelector(".cf-turnstile");
if (widget) setTimeout(() => {
  if (!widget.childElementCount) document.querySelector("[data-turnstile-hint]").hidden = false;
}, 8000);

// Come back to from NextShell's address, the question whether to allow it may have been answered: a
// browser that kept the page as it was asks the server again.
if (document.querySelector("[data-fresh]")) addEventListener("pageshow", (e) => { if (e.persisted) location.reload(); });
