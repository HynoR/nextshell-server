// Passkey buttons: fetch a challenge, let the browser ask for the passkey, send its answer with the form.
const unbase64 = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const base64 = (b) => btoa(Array.from(new Uint8Array(b), (c) => String.fromCharCode(c)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function ask(button, form) {
  const body = new URLSearchParams();
  const csrf = form.elements.csrf;
  if (csrf) body.set("csrf", csrf.value);
  const res = await fetch(button.dataset.passkey, { method: "POST", body });
  if (!res.ok) throw new Error(await res.text());
  const o = (await res.json()).publicKey;
  o.challenge = unbase64(o.challenge);
  for (const c of o.allowCredentials || o.excludeCredentials || []) c.id = unbase64(c.id);
  if (o.user) o.user.id = unbase64(o.user.id);
  const make = "passkeyNew" in button.dataset;
  const c = make ? await navigator.credentials.create({ publicKey: o }) : await navigator.credentials.get({ publicKey: o });
  const r = c.response, response = { clientDataJSON: base64(r.clientDataJSON) };
  if (make) {
    response.attestationObject = base64(r.attestationObject);
    if (r.getTransports) response.transports = r.getTransports();
  } else {
    response.authenticatorData = base64(r.authenticatorData);
    response.signature = base64(r.signature);
    if (r.userHandle) response.userHandle = base64(r.userHandle);
  }
  return JSON.stringify({ id: c.id, rawId: base64(c.rawId), type: c.type, clientExtensionResults: {}, response });
}

function explain(e) {
  if (/certificate/i.test(e.message)) return "浏览器不信任这个面板的证书，不能用 passkey。";
  switch (e.name) {
    case "NotAllowedError": return "没有完成，可以再试一次。";
    case "InvalidStateError": return "这台设备已经添加过了。";
    case "SecurityError": return "这个地址不能用 passkey：要从面板配置的域名打开。";
  }
  return e.message || "没有完成，请再试一次。";
}

for (const b of document.querySelectorAll("[data-passkey]")) {
  const hint = b.form.querySelector("[data-passkey-hint]");
  const say = (text) => { hint.textContent = text; hint.hidden = !text; };
  if (!window.PublicKeyCredential) {
    b.disabled = true;
    say("这个浏览器不支持 passkey。");
    continue;
  }
  b.addEventListener("click", async (e) => {
    // Adding one needs its name filled in: then the browser's own check answers the click.
    if (b.type === "submit" && !b.form.checkValidity()) return;
    e.preventDefault();
    say("");
    b.disabled = true;
    try {
      b.form.elements.credential.value = await ask(b, b.form);
      b.form.submit();
    } catch (err) {
      say(explain(err));
      b.disabled = false;
    }
  });
}
