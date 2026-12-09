// Small enhancements only: every page works without this script.
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  navigator.clipboard.writeText(b.dataset.copy).then(() => {
    const t = b.textContent;
    b.textContent = "已复制";
    b.classList.add("done");
    setTimeout(() => { b.textContent = t; b.classList.remove("done"); }, 1400);
  });
});
document.addEventListener("submit", (e) => {
  const f = e.target.closest("[data-confirm]");
  if (f && !confirm(f.dataset.confirm)) e.preventDefault();
});
// Show only the fields the chosen authentication uses.
function syncAuth(sel) {
  const v = sel.value;
  sel.form.querySelectorAll("[data-for]").forEach((el) => {
    el.hidden = !el.dataset.for.split(" ").includes(v);
  });
}
document.querySelectorAll("[data-auth]").forEach((sel) => {
  syncAuth(sel);
  sel.addEventListener("change", () => syncAuth(sel));
});
// A folder upload: some browsers send only each file's name, so send the paths beside the files, in order.
document.querySelectorAll("[data-folder]").forEach((input) => {
  input.addEventListener("change", () => {
    const out = input.form.querySelector("[data-paths]");
    if (out) out.value = Array.from(input.files, (f) => f.webkitRelativePath || f.name).join("\n");
  });
});
