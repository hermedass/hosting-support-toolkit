"use strict";
const get = id => document.getElementById(id);
const form = get("wizard");
const steps = [...form.querySelectorAll("section")];
const field = name => form.elements.namedItem(name);
let page = 0;
async function api(path, body) {
  const options = body === undefined ? {} : {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body)};
  const response = await fetch(path, options);
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "ارتباط یا اعتبار نشست را بررسی کنید.");
  return data;
}
function render() {
  steps.forEach((s,i) => { s.hidden = i !== page; });
  get("trail").textContent = "مرحله " + (page + 1).toLocaleString("fa") + " از ۵";
  get("prev").hidden = !page;
  get("next").textContent = page === 4 ? "شروع نصب" : "ادامه";
  get("summary").textContent = "نشانی پنل: https://" + field("hostname").value + ":" + field("port").value
    + "  |  PostgreSQL: " + field("database").selectedOptions[0].textContent + "  |  مدیر: " + field("username").value;
  get("error").textContent = "";
}
async function status() {
  try {
    const state = await api("/status");
    if (state.phase === "ready") return;
    form.hidden = true;
    get("result").hidden = false;
    get("trail").textContent = "";
    get("log").replaceChildren(...state.steps.map(t => {
      const item = document.createElement("li"); item.textContent = t; return item;
    }));
    if (state.phase === "running") {
      get("result-title").textContent = "در حال نصب";
      setTimeout(status,900);
    } else if (state.phase === "error") {
      get("result-title").textContent = "نصب متوقف شد";
      get("error").textContent = state.error;
      get("retry").hidden = false;
    } else if (state.phase === "done") {
      get("result-title").textContent = "پنل آماده است";
      const link = document.createElement("a");
      link.href = state.url; link.textContent = state.url;
      get("finish").replaceChildren(link);
    }
  } catch(e) { get("error").textContent = e.message; }
}
async function openForm() {
  const info = await api("/info");
  get("auth").hidden = true; form.hidden = false;
  get("seed").textContent = info.totp;
  field("hostname").value = info.host;
  get("hostinfo").textContent = info.host + " · فضای آزاد دیسک " + info.free_gib + " GiB";
  render(); await status();
}
get("unlock").onclick = async () => {
  try { await api("/auth",{token:get("token").value.trim()}); get("token").value=""; await openForm(); }
  catch(e) { get("error").textContent=e.message; }
};
form.noValidate = true;
field("tls").onchange = () => {get("certfiles").hidden = field("tls").value !== "upload";};
field("database").onchange = () => {get("db").hidden = field("database").value !== "remote";};
get("prev").onclick = () => { page--; render(); };
get("retry").onclick = () => {
  page=1; get("result").hidden=true; get("retry").hidden=true; form.hidden=false; render();
};
form.onsubmit = async e => {
  e.preventDefault(); get("next").disabled = true;
  try {
    for (const input of steps[page].querySelectorAll("input")) {
      if (input.offsetWidth && !input.reportValidity()) return;
    }
    const data = Object.fromEntries(new FormData(form));
    if (page === 1) await api("/network", {hostname:data.hostname, port:data.port});
    if (page < steps.length-1) { page++; render(); return; }
    data.confirm = get("confirm").checked;
    if (data.tls === "upload") {
      if (!get("cert").files[0] || !get("key").files[0]) throw new Error("دو فایل گواهی و کلید را انتخاب کنید.");
      data.certificate = await get("cert").files[0].text();
      data.private_key = await get("key").files[0].text();
    }
    await api("/apply",data); await status();
  } catch(e) { get("error").textContent = e.message; }
  finally { get("next").disabled=false; }
};
openForm().catch(() => {});

