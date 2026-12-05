const $=s=>document.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const enc=encodeURIComponent;
let TOKEN="", ME=null, TENANTS=[], GRANTS=[], SELECTED="", timer=null;
try{TOKEN=sessionStorage.getItem("soc_token")||""}catch(e){TOKEN=""}

function readTheme(){try{return localStorage.getItem("soc_theme")||""}catch(e){return ""}}
function writeTheme(t){try{if(t)localStorage.setItem("soc_theme",t);else localStorage.removeItem("soc_theme")}catch(e){}}
function effectiveTheme(){
  const saved=readTheme();
  if(saved==="light"||saved==="dark")return saved;
  return window.matchMedia&&window.matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light";
}
function applyTheme(t){
  if(t==="light"||t==="dark")document.documentElement.dataset.theme=t;
  else delete document.documentElement.dataset.theme;
  const eff=effectiveTheme(), btn=$("#btn-theme");
  if(btn){
    btn.textContent=eff==="dark"?"Light theme":"Dark theme";
    btn.setAttribute("aria-label",eff==="dark"?"Switch to light theme":"Switch to dark theme");
  }
}
applyTheme(readTheme());
$("#btn-theme")?.addEventListener("click",()=>{
  const next=effectiveTheme()==="dark"?"light":"dark";
  writeTheme(next);
  applyTheme(next);
});

// Every call carries the session token. A 401 means the session ended: go back to the sign-in page.
async function api(u,opts={}){
  const h={"Content-Type":"application/json"};
  if(TOKEN)h.Authorization="Bearer "+TOKEN;
  const r=await fetch(u,{...opts,headers:h});
  if(r.status===401){try{sessionStorage.removeItem("soc_token")}catch(e){} location.replace("/");}
  return r;
}
async function failure(r){return (await r.json().catch(()=>({}))).error||("HTTP "+r.status)}
function notice(msg,kind){const n=$("#notice");n.textContent=msg||"";n.className=kind||"";}

async function start(){
  if(!TOKEN){location.replace("/");return}
  const r=await api("/api/me");
  if(!r.ok){location.replace("/");return}
  ME=await r.json();
  // Hospital users belong on the hospital console; only the vendor admin stays here.
  if(ME.role!=="vendor_admin"){location.replace("/");return}
  // A temporary password is replaced on the sign-in page first (its password screen). The control plane waits for that.
  if(ME.must_change_password){location.replace("/");return}
  $("#who").textContent=`${ME.username} · ${ME.tenant} · ${ME.role}`;
  if(ME.lab_endpoints)$("#lab-panel").classList.remove("hidden");
  await refreshAll();
  clearInterval(timer);timer=setInterval(()=>{if(!document.hidden)refreshAll()},10000);
}
document.addEventListener("visibilitychange",()=>{if(!document.hidden&&TOKEN&&ME)refreshAll()});

async function refreshAll(){
  await Promise.all([loadTenants(),loadGrants()]);
  renderOffboarding();
  renderViewer();
}

async function loadTenants(){
  const r=await api("/api/tenants");
  if(!r.ok){notice("Could not load hospitals: "+await failure(r),"bad");return}
  TENANTS=await r.json();
  if(SELECTED&&!TENANTS.some(t=>t.id===SELECTED))SELECTED="";
  // The table is rebuilt every refresh; keep keyboard focus on the same hospital's Select button afterwards.
  const ae=document.activeElement, focusTid=ae&&$("#tenants")?.contains(ae)?ae.dataset?.tid:null;
  $("#tenants").innerHTML=TENANTS.map(t=>{
    const sel=t.id===SELECTED;
    return `<tr class="${sel?"selected":""}" aria-selected="${sel?"true":"false"}">
      <td><code>${esc(t.id)}</code></td><td>${esc(t.name)}</td><td>${esc(t.lifecycle_state)}</td>
      <td>${esc(t.service_tier)}</td><td>${esc(t.retention_days)}</td><td><small>${esc(String(t.created||"").slice(0,16))}</small></td>
      <td><button type="button" data-act="select" data-tid="${esc(t.id)}">${sel?"Selected":"Select"}</button></td></tr>`;
  }).join("")||`<tr><td colspan="7"><small>No hospitals yet.</small></td></tr>`;
  if(focusTid){
    const btn=[...document.querySelectorAll("#tenants button[data-tid]")].find(b=>b.dataset.tid===focusTid);
    if(btn)btn.focus({preventScroll:true});
  }
}

async function loadGrants(){
  const r=await api("/api/break-glass/grants");
  if(!r.ok){notice("Could not load grants: "+await failure(r),"bad");return}
  GRANTS=(await r.json()).grants||[];
  $("#grants").innerHTML=GRANTS.map(g=>`<tr>
    <td><code>${esc(g.tenant_id)}</code></td><td>${esc(g.scope)}</td><td>${esc(g.ticket_id)}</td>
    <td><span class="state ${esc(g.state)}">${esc(g.state)}</span></td>
    <td><small>${esc(String(g.expires_at||"-").slice(0,16))}</small></td>
    <td><small>${esc(String(g.requested_at||"").slice(0,16))}</small></td></tr>`).join("")
    ||`<tr><td colspan="6"><small>No grants yet.</small></td></tr>`;
}

function renderOffboarding(){
  const t=TENANTS.find(x=>x.id===SELECTED);
  $("#sel-name").textContent=t?t.id:"no hospital selected";
  $("#off-state").textContent=t?t.lifecycle_state:"-";
  // Each step is enabled only in the state the server requires for it. The server still checks every step.
  const s=t?t.lifecycle_state:"";
  $("#btn-export").disabled=!(s==="offboarding"||s==="archived");
  $("#btn-archive").disabled=!(s==="offboarding");
  $("#btn-purge").disabled=!(s==="archived");
  const g=$("#grant-form").elements;
  if(SELECTED&&!g.tenant_id.value)g.tenant_id.value=SELECTED;
}

function renderViewer(){
  const active=GRANTS.filter(g=>g.state==="active");
  const panel=$("#viewer-panel");
  if(!active.length){panel.classList.add("hidden");$("#viewer-grant").innerHTML="";return}
  panel.classList.remove("hidden");
  const current=$("#viewer-grant").value;
  $("#viewer-grant").innerHTML=active.map(g=>
    `<option value="${esc(g.grant_id)}">${esc(g.tenant_id)} · ${esc(g.scope)} · ${esc(g.ticket_id)}</option>`).join("");
  if(active.some(g=>g.grant_id===current))$("#viewer-grant").value=current;
  syncAlertField();
}

function syncAlertField(){
  const grant=GRANTS.find(g=>g.grant_id===$("#viewer-grant").value);
  $("#viewer-alert-wrap").classList.toggle("hidden",!(grant&&grant.scope==="handoffs:read"));
}

// Diagnostic reads per scope. Each path names the hospital, and the server checks the grant on every call.
const SCOPE_PATH={
  "alerts:read":(t)=>`/api/alerts?tenant_id=${enc(t)}`,
  "events:read":(t)=>`/api/events?tenant_id=${enc(t)}&limit=50`,
  "metrics:read":(t)=>`/api/metrics?tenant_id=${enc(t)}`,
  "handoffs:read":(t,id)=>`/api/alerts/${enc(id)}/handoffs?tenant_id=${enc(t)}`,
};

async function loadViewer(){
  await loadGrants();
  const grantId=$("#viewer-grant").value;
  const grant=GRANTS.find(g=>g.grant_id===grantId&&g.state==="active");
  if(!grant){notice("That grant is no longer active.","bad");renderViewer();return}
  const alertId=$("#viewer-alert").value.trim();
  if(grant.scope==="handoffs:read"&&!/^[1-9][0-9]*$/.test(alertId)){notice("Enter the alert id to read its handoffs.","bad");return}
  const r=await api(SCOPE_PATH[grant.scope](grant.tenant_id,alertId));
  if(!r.ok){notice("Read refused: "+await failure(r),"bad");return}
  // Shown as plain text, never as HTML, so hospital data cannot run in this page.
  const pre=document.createElement("pre");pre.textContent=JSON.stringify(await r.json(),null,2);
  $("#viewer-out").replaceChildren(pre);
  notice(`Read ${grant.scope} for ${grant.tenant_id} under grant ${grant.ticket_id}.`,"ok");
}

async function offboardingStep(step){
  const t=TENANTS.find(x=>x.id===SELECTED);
  if(!t){notice("Select a hospital first.","bad");return}
  const tid=t.id;
  if(step==="purge"){
    const typed=prompt(`Purging deletes ${tid}'s operational data. Audit rows and the hospital record are kept. Type ${tid} to confirm.`);
    if(typed!==tid){notice("Purge cancelled: the hospital id did not match.","");return}
  }
  const urls={export:`/api/tenants/${enc(tid)}/offboarding/export`,archive:`/api/tenants/${enc(tid)}/offboarding/archive`,
    purge:`/api/tenants/${enc(tid)}/offboarding/purge`};
  const r=await api(urls[step],{method:"POST",body:"{}"});
  if(!r.ok){notice(`${step} refused: `+await failure(r),"bad");await refreshAll();return}
  const body=await r.json();
  if(step==="export"){
    const rows=Object.entries(body.record_counts||{}).map(([k,v])=>`<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join("");
    $("#off-result").innerHTML=`<h3>Export for ${esc(tid)}</h3>
      <div class="wrap"><table><thead><tr><th>Record type</th><th>Count</th></tr></thead><tbody>${rows}</tbody></table></div>
      <p><small>SHA-256 digest of the counts:</small><br><code>${esc(body.digest_sha256)}</code></p>`;
    notice(`Export ready for ${tid}. Check the digest before archiving.`,"ok");
  } else if(step==="archive"){
    $("#off-result").innerHTML="";notice(`${tid} archived.`,"ok");
  } else {
    $("#off-result").innerHTML="";notice(`${tid} purged. Removed rows: ${Object.values(body.removed||{}).reduce((a,b)=>a+b,0)}.`,"ok");
  }
  await refreshAll();
}

async function labAction(path,confirmText){
  if(confirmText&&!confirm(confirmText))return;
  const r=await api(path,{method:"POST",body:"{}"});
  notice(r.ok?"Lab action done.":"Lab action refused: "+await failure(r),r.ok?"ok":"bad");
  await refreshAll();
}

// One listener for every button: no ids are written into attributes, so nothing from the data can break out.
document.addEventListener("click",e=>{
  const b=e.target.closest("[data-act]");
  if(!b||b.disabled)return;
  const act=b.dataset.act;
  if(act==="select"){SELECTED=b.dataset.tid;$("#grant-form").elements.tenant_id.value=SELECTED;refreshAll();return}
  if(act==="export"||act==="archive"||act==="purge"){offboardingStep(act);return}
  if(act==="lab-demo")labAction("/api/demo");
  if(act==="lab-autolabel")labAction("/api/autolabel");
  if(act==="lab-reset")labAction("/api/reset","Delete all events and alerts in this lab database?");
});

// The temporary password is shown once, in this dialog. It is never kept in the page after the dialog closes.
function showTemporaryPassword(admin){
  $("#dlg-temp-text").textContent=`Hospital admin ${admin.username} (${admin.email}). Give this password to them yourself. At first sign-in they must set their own.`;
  $("#dlg-temp-value").textContent=admin.temporary_password;
  $("#dlg-temp").showModal();
}
$("#dlg-temp").addEventListener("cancel",e=>{e.preventDefault()});
$("#btn-close-temp").addEventListener("click",()=>$("#dlg-temp").close());
$("#btn-copy-temp").addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText($("#dlg-temp-value").textContent);notice("Temporary password copied.","ok")}
  catch(e){notice("Copy failed. Select the password and copy it yourself.","bad")}
});
$("#dlg-temp").addEventListener("close",()=>{$("#dlg-temp-value").textContent=""});

$("#create-form").addEventListener("submit",async e=>{
  e.preventDefault();
  const f=e.target.elements;
  const id=f.id.value.trim();
  const r=await api("/api/tenants",{method:"POST",body:JSON.stringify({
    id,name:f.name.value.trim(),admin_username:f.admin_username.value.trim(),admin_email:f.admin_email.value.trim()})});
  if(!r.ok){notice("Create refused: "+await failure(r),"bad");return}
  const created=await r.json();
  notice(`Created ${id}. Hospital admin ${created.admin.username} has a temporary password.`,"ok");
  f.id.value="";f.name.value="";f.admin_username.value="";f.admin_email.value="";
  await refreshAll();
  showTemporaryPassword(created.admin);
});

$("#grant-form").addEventListener("submit",async e=>{
  e.preventDefault();
  const f=e.target.elements;
  const body={tenant_id:f.tenant_id.value.trim(),ticket_id:f.ticket_id.value.trim(),reason:f.reason.value.trim(),
    scope:f.scope.value,ttl_minutes:Number(f.ttl_minutes.value)};
  const r=await api("/api/break-glass/grants",{method:"POST",body:JSON.stringify(body)});
  if(!r.ok){notice("Request refused: "+await failure(r),"bad");return}
  notice("Grant requested. The hospital's admin must approve it before it is active.","ok");
  f.reason.value="";
  await refreshAll();
});

$("#viewer-grant").addEventListener("change",syncAlertField);
$("#viewer-load").addEventListener("click",loadViewer);
$("#signout").addEventListener("click",async()=>{
  if(TOKEN){await fetch("/api/logout",{method:"POST",headers:{Authorization:"Bearer "+TOKEN}})}
  try{sessionStorage.removeItem("soc_token")}catch(e){}
  location.replace("/");
});

start();
