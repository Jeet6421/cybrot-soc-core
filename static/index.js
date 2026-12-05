const $=(s,r=document)=>r.querySelector(s);
const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=t=>t?String(t).replace("T"," ").slice(0,16):"-";
const pct=x=>x==null?"-":Math.round(x*100)+"%";
const MEDICAL=["mri","ct","x_ray","ultrasound","ventilator","patient_monitor","infusion_pump"];
const ASSET_CLASSES=[...MEDICAL,"workstation","server","network_device","other"];
const MODES=["edr_managed","agentless_medical","network_infra","unmanaged"];
const CRIT=["low","medium","high","critical"];
const SEV_RANK={critical:4,high:3,medium:2,low:1};
const KINDS=["wazuh","suricata_ids","ehr_his_audit","ad_iam","firewall_syslog","edr","custom"];
const VERDICTS=[["true_positive_malicious","Real attack"],["true_positive_benign","Accurate, but allowed or expected"],["false_positive","False positive"],["inconclusive","Inconclusive"]];
const RESPONSE={isolate_host:"host",disable_account:"account",block_ip:"ip address",revoke_sessions:"account",medical_device_block_egress:"host",collect_triage_snapshot:"host"};
const DISRUPTIVE_ACTIONS=new Set(["isolate_host","block_ip","disable_account","revoke_sessions","medical_device_block_egress"]);

// action -> true when this site has configured its approved module (GET /api/response-actions). Filled on first refresh.
let ACTION_STATE={};
const actionLabel=k=>k+(ACTION_STATE[k]===false?" (not configured)":"");
async function loadResponseActions(){
  const r=await get("/api/response-actions");
  if(r.ok)ACTION_STATE=Object.fromEntries(r.data.map(a=>[a.action,a.configured]));
}
function labelResponseActions(){
  const sel=$("#resp-action");if(!sel)return;
  [...sel.options].forEach(o=>{o.textContent=actionLabel(o.value)});
  syncTargetHint();
}

let TOKEN="", ME=null, TIMER=null, ACTIVE="", SEL=null, ALERTS={}, ALERT_LIST=[], ANALYSTS=[], APPROVALS={}, SOURCE_NAMES={}, CREDS={};
let SLA={overdue:[],due_soon:[]}, AUDIT_CURSOR=null, TRI_PAUSED=false, LAST_TRI_UPDATED="";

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
$("#btn-theme").addEventListener("click",()=>{
  const next=effectiveTheme()==="dark"?"light":"dark";
  writeTheme(next);
  applyTheme(next);
});

function readToken(){try{return sessionStorage.getItem("soc_token")||""}catch(e){return ""}}
function writeToken(t){try{if(t)sessionStorage.setItem("soc_token",t);else sessionStorage.removeItem("soc_token")}catch(e){}}
function say(msg,kind=""){const n=$("#notice");n.textContent=msg||"";n.className=kind;}

// One request helper for the page. A 401 on a live session ends it: timers stop, the token is dropped, and nothing
// from the last session stays on screen.
async function call(method,url,body){
  const h={"Content-Type":"application/json"};
  if(TOKEN)h.Authorization="Bearer "+TOKEN;
  let r;
  try{r=await fetch(url,{method,headers:h,body:body===undefined?undefined:JSON.stringify(body)})}
  catch(e){return {ok:false,status:0,data:{error:"The server could not be reached."}}}
  if(r.status===401&&TOKEN){endSession("Your session ended. Sign in again.");return {ok:false,status:401,data:{}}}
  const data=await r.json().catch(()=>({}));
  return {ok:r.ok,status:r.status,data};
}
const get=u=>call("GET",u), post=(u,b={})=>call("POST",u,b), patch=(u,b)=>call("PATCH",u,b);
const errOf=res=>res.data?.error||("Request refused (HTTP "+res.status+").");

function endSession(msg){
  clearInterval(TIMER);TIMER=null;
  TOKEN="";ME=null;SEL=null;ALERTS={};ALERT_LIST=[];ANALYSTS=[];APPROVALS={};SOURCE_NAMES={};CREDS={};
  SLA={overdue:[],due_soon:[]};ACTIVE="";AUDIT_CURSOR=null;TRI_PAUSED=false;LAST_TRI_UPDATED="";
  if(typeof CISO_STATE!=="undefined")CISO_STATE={view:"overview",lens:"ciso",days:30,selectedPillar:null,data:null};
  if($("#dlg-ciso-brief")?.open)$("#dlg-ciso-brief").close();
  if($("#dlg-ciso-body"))$("#dlg-ciso-body").innerHTML="";
  writeToken("");
  $("#app").classList.add("hidden");$("#pw-change").classList.add("hidden");$("#view").innerHTML="";$("#tabs").innerHTML="";say("");
  $("#who").textContent="";
  $("#login").classList.remove("hidden");$("#li-err").textContent=msg||"";$("#li-pass").value="";$("#li-code").value="";
}

// ---- Sign-in (with the optional MFA code, PR 14) ------------------------------------------------------------
$("#login-form").addEventListener("submit",async e=>{
  e.preventDefault();
  const body={tenant:$("#li-tenant").value.trim(),username:$("#li-user").value.trim(),password:$("#li-pass").value};
  const code=$("#li-code").value.trim();if(code)body.totp_code=code;
  const r=await call("POST","/api/login",body);
  if(!r.ok){
    if(r.data.mfa_required)$("#li-code-row").classList.remove("hidden");
    $("#li-err").textContent=r.data.error||"Sign-in failed. Check the hospital, username, password and code.";
    if(r.data.mfa_required)$("#li-code").focus();
    return;
  }
  TOKEN=r.data.token;writeToken(TOKEN);
  $("#li-pass").value="";$("#li-code").value="";$("#li-code-row").classList.add("hidden");$("#li-err").textContent="";
  await start();
});
$("#btn-signout").addEventListener("click",async()=>{
  if(TOKEN)await call("POST","/api/logout",{});
  endSession("Signed out.");
});
$("#btn-pw-signout").addEventListener("click",async()=>{
  if(TOKEN)await call("POST","/api/logout",{});
  endSession("Signed out.");
});

// A temporary password must be replaced before anything else. The server refuses every other route until then.
$("#pw-form").addEventListener("submit",async e=>{
  e.preventDefault();
  const err=$("#pw-err");err.textContent="";
  const next=$("#pw-new").value;
  if(next!==$("#pw-repeat").value){err.textContent="The two new passwords do not match.";return}
  const r=await call("POST","/api/me/password",{current_password:$("#pw-current").value,new_password:next});
  if(!r.ok){err.textContent=errOf(r);return}
  // The server ended the old sessions and issued a new token for this one.
  TOKEN=r.data.token;writeToken(TOKEN);
  $("#pw-current").value="";$("#pw-new").value="";$("#pw-repeat").value="";
  await start();
});

function showPasswordChange(){
  $("#login").classList.add("hidden");$("#app").classList.add("hidden");
  $("#pw-change").classList.remove("hidden");
  $("#pw-current").focus();
}

async function start(){
  const r=await get("/api/me");
  if(!r.ok){if(TOKEN)endSession(errOf(r));return}
  ME=r.data;
  // A temporary password is replaced first, for every role. Only then does the vendor go to the control plane.
  if(ME.must_change_password){showPasswordChange();return}
  $("#pw-change").classList.add("hidden");
  // The vendor admin works in the control plane, not the hospital console.
  if(ME.role==="vendor_admin"){location.replace("/vendor");return}
  $("#who").textContent=`${ME.username} · ${ME.tenant} · ${ME.role}`;
  $("#login").classList.add("hidden");$("#app").classList.remove("hidden");
  const tabs=visibleTabs();
  $("#tabs").innerHTML=tabs.map((t,idx)=>`<button role="tab" id="tab-${t.id}" aria-controls="panel-${t.id}" aria-selected="false" tabindex="${idx===0?0:-1}" data-tab="${t.id}">${esc(t.label)}</button>`).join("");
  await showTab(tabs[0].id);
}

// ---- Tabs: each one draws its layout once, then refreshes only its data, so typing is never lost. ---------------
const TABS=[
  {id:"triage",label:"Triage & response",roles:["l1","l2","hospital_admin"],mount:mountTriage,refresh:refreshTriage,poll:10000},
  {id:"ciso",label:"CISO Executive",roles:["viewer","hospital_admin"],mount:mountCiso,refresh:refreshCiso},
  {id:"admin",label:"Hospital admin",roles:["hospital_admin"],mount:mountAdmin,refresh:refreshAdmin},
  {id:"quality",label:"Quality & executive",roles:["viewer","hospital_admin","l2"],mount:mountQuality,refresh:refreshQuality},
];
function visibleTabs(){return TABS.filter(t=>ME&&t.roles.includes(ME.role))}
function isEditingDetail(){
  const d=$("#detail");
  if(!d||d.classList.contains("hidden"))return false;
  const ae=document.activeElement;
  if(ae&&d.contains(ae)&&["INPUT","TEXTAREA","SELECT"].includes(ae.tagName))return true;
  return ["#ho-note","#vd-note","#cert-ref","#resp-target","#resp-reason"].some(sel=>{
    const el=$(sel);return el&&el.value.trim().length>0;
  });
}
async function showTab(id){
  clearInterval(TIMER);TIMER=null;
  const tab=visibleTabs().find(t=>t.id===id)||visibleTabs()[0];
  ACTIVE=tab.id;
  document.querySelectorAll("#tabs button[role=tab]").forEach(b=>{
    const on=b.dataset.tab===tab.id;
    b.setAttribute("aria-selected",String(on));
    b.setAttribute("tabindex",on?"0":"-1");
  });
  tab.mount();
  await tab.refresh();
  if(tab.poll)TIMER=setInterval(()=>{
    if(ACTIVE!==tab.id||!TOKEN)return;
    // Keep the status line honest: it says "paused while you edit" when a half-typed note holds the refresh back.
    if(tab.id==="triage")updateRefreshStatus();
    if(!TRI_PAUSED&&!document.hidden&&!isEditingDetail())tab.refresh();
  },tab.poll);
}
$("#tabs").addEventListener("click",e=>{const b=e.target.closest("button[data-tab]");if(b)showTab(b.dataset.tab)});
$("#tabs").addEventListener("keydown",e=>{
  const tabs=[...document.querySelectorAll("#tabs button[role=tab]")];
  if(!tabs.length)return;
  const idx=tabs.indexOf(e.target);
  if(idx===-1)return;
  let next=-1;
  if(e.key==="ArrowRight")next=(idx+1)%tabs.length;
  else if(e.key==="ArrowLeft")next=(idx-1+tabs.length)%tabs.length;
  else if(e.key==="Home")next=0;
  else if(e.key==="End")next=tabs.length-1;
  if(next===-1)return;
  e.preventDefault();
  tabs[next].focus();
  showTab(tabs[next].dataset.tab);
});
document.addEventListener("visibilitychange",()=>{
  if(!document.hidden&&ACTIVE==="triage"&&TOKEN&&!TRI_PAUSED&&!isEditingDetail())refreshTriage();
});

// Every button in the views goes through this one listener. Values come from data-* attributes and are numbers or
// fixed words, never free text.
$("#view").addEventListener("click",async e=>{
  const navLink=e.target.closest(".admin-nav a[href^='#']");
  if(navLink){
    const target=$(navLink.getAttribute("href"));
    if(target&&target.tagName==="DETAILS")target.open=true;
    return;
  }
  const b=e.target.closest("[data-act]");
  if(b){
    if(b.disabled)return;
    const act=b.dataset.act, id=b.dataset.id;
    if(act==="open")return openAlert(Number(id));
    if(act==="close-detail")return closeDetail();
    if(act==="toggle-pause")return togglePause();
    if(act==="admin-expand")return toggleAllAdmin(true);
    if(act==="admin-collapse")return toggleAllAdmin(false);
    if(act==="ack")return alertAction(`/api/alerts/${Number(id)}/ack`,{},"Acknowledged.");
    if(act==="verdict-save")return alertAction(`/api/alerts/${Number(id)}/verdict`,{verdict:$("#vd-verdict").value,note:$("#vd-note").value.trim()},"Verdict saved.");
    if(act==="handoff-save")return alertAction(`/api/alerts/${Number(id)}/handoff`,{to_actor_id:Number($("#ho-to").value),note:$("#ho-note").value.trim()},"Handed off.");
    if(act==="cert-save")return certReport(Number(id));
    if(act==="decide")return decide(Number(id),b.dataset.decision);
    if(act==="user-role")return userRole(Number(id));
    if(act==="user-disable")return userDisable(Number(id));
    if(act==="src-disable")return srcDisable(Number(id));
    if(act==="cred-revoke")return credRevoke(Number(id));
    if(act==="cred-rotate")return credRotate(Number(id));
    if(act==="asset-save")return assetSave(Number(id));
    if(act==="grant-approve")return grantAction(id,"approve");
    if(act==="grant-revoke")return grantAction(id,"revoke");
    if(act==="grant-review")return grantAction(id,"review");
    if(act==="audit-more")return loadAudit(true);
    if(act==="offboard")return offboard();
    if(act==="exec-print"){const t=$("#exec-printed");if(t)t.textContent=new Date().toLocaleString();return window.print()}
    if(act==="refresh"){const tab=visibleTabs().find(t=>t.id===ACTIVE);if(tab)return tab.refresh();return}
  }
  const row=e.target.closest("tr[data-row-id]");
  if(row&&!e.target.closest("button,a,input,select,textarea")){
    openAlert(Number(row.dataset.rowId));
  }
});
$("#view").addEventListener("keydown",e=>{
  const row=e.target.closest("tr[data-row-id]");
  if(!row||e.target!==row)return;
  if(e.key==="Enter"||e.key===" "){
    e.preventDefault();
    openAlert(Number(row.dataset.rowId));
  }else if(e.key==="ArrowDown"&&row.nextElementSibling?.dataset?.rowId){
    e.preventDefault();row.nextElementSibling.focus();
  }else if(e.key==="ArrowUp"&&row.previousElementSibling?.dataset?.rowId){
    e.preventDefault();row.previousElementSibling.focus();
  }
});
// Forms inside the views.
$("#view").addEventListener("submit",async e=>{
  const f=e.target;
  if(f.id==="resp-form"){e.preventDefault();return requestResponse(Number(f.dataset.id))}
  if(f.id==="user-form"){e.preventDefault();return createUser()}
  if(f.id==="src-form"){e.preventDefault();return createSource()}
  if(f.id==="cred-form"){e.preventDefault();return createCredential()}
  if(f.id==="asset-form"){e.preventDefault();return createAsset()}
  if(f.id==="audit-form"){e.preventDefault();return loadAudit(false)}
});
$("#view").addEventListener("change",e=>{
  if(e.target.id==="resp-action")return syncTargetHint();
  if(e.target.id==="a-class")return syncMedicalMode();
  if(e.target.id==="st")return refreshTriage();
  if(["f-sev","f-sort","f-mine","f-cert-overdue"].includes(e.target.id))return renderAlertTable();
});

// ---- Shared dialogs ---------------------------------------------------------------------------------------------
function showKey(key,label){
  $("#dlg-key-title").textContent=label?`Copy ingest key for "${label}"`:"Copy this ingest key now";
  $("#dlg-key-value").textContent=key;
  $("#dlg-key").dataset.label=label||"";
  $("#chk-key-stored").checked=false;
  $("#btn-close-key").disabled=true;
  $("#dlg-key").showModal();
}
$("#dlg-key").addEventListener("cancel",e=>{e.preventDefault()});
$("#chk-key-stored").addEventListener("change",()=>{$("#btn-close-key").disabled=!$("#chk-key-stored").checked});
$("#btn-close-key").addEventListener("click",()=>{
  if(!$("#chk-key-stored").checked)return;
  $("#dlg-key-value").textContent="";$("#dlg-key").close();
});
$("#btn-copy-key").addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText($("#dlg-key-value").textContent);say("Key copied to the clipboard.","ok")}
  catch(err){say("Copy was blocked. Select the key and copy it by hand.","bad")}
});
$("#dlg-key").addEventListener("close",()=>{$("#dlg-key-value").textContent=""});

function askRotate(cred){
  return new Promise(resolve=>{
    const dlg=$("#dlg-rotate"), input=$("#dlg-rotate-overlap");
    const srcName=cred?(SOURCE_NAMES[cred.log_source_id]||`Source #${cred.log_source_id}`):"";
    $("#dlg-rotate-text").textContent=cred
      ?`Issue a new key for "${cred.label}" (${srcName}). The old key keeps working during the overlap window so collectors can switch over without a gap.`
      :"Issue a new key for this credential. The old key keeps working during the overlap window.";
    input.value="60";
    dlg.onclose=()=>{
      if(dlg.returnValue!=="ok"){resolve(null);dlg.onclose=null;return}
      const val=Number(input.value);
      resolve(Number.isInteger(val)&&val>=0&&val<=1440?val:NaN);
      dlg.onclose=null;
    };
    dlg.showModal();
    input.focus();
  });
}

function askConfirm(text,phrase){
  return new Promise(resolve=>{
    const dlg=$("#dlg-confirm");
    $("#dlg-confirm-text").textContent=text;
    const wrap=$("#dlg-confirm-phrase-wrap"), input=$("#dlg-confirm-input"), ok=$("#dlg-confirm-ok");
    $("#dlg-confirm-phrase").textContent=phrase||"";
    input.value="";
    if(phrase){
      wrap.classList.remove("hidden");
      ok.disabled=true;
      input.oninput=()=>{ok.disabled=input.value.trim()!==phrase};
    }else{
      wrap.classList.add("hidden");
      ok.disabled=false;
      input.oninput=null;
    }
    dlg.onclose=()=>{resolve(dlg.returnValue==="ok"&&(!phrase||input.value.trim()===phrase));dlg.onclose=null};
    dlg.showModal();
    if(phrase)input.focus(); else ok.focus();
  });
}

$("#btn-ciso-close")?.addEventListener("click",()=>{$("#dlg-ciso-brief").close()});
$("#btn-ciso-print")?.addEventListener("click",()=>{
  document.body.classList.add("printing-brief");
  window.print();
});
window.addEventListener("afterprint",()=>{document.body.classList.remove("printing-brief")});

function formatDuration(mins){
  const abs=Math.max(0,Math.abs(Math.round(mins)));
  const h=Math.floor(abs/60), m=abs%60;
  if(h>0&&m>0)return `${h} h ${m} m`;
  if(h>0)return `${h} h`;
  return `${m} m`;
}

function analystName(id){
  if(id==null)return "-";
  const found=ANALYSTS.find(x=>Number(x.user_id)===Number(id));
  return found?`${found.username} (#${id})`:`#${id}`;
}

// The help line is visible text, so it is not repeated in a title attribute: screen readers would read it twice.
function cardHtml(label,val,help="",cls=""){
  return `<div class="card${cls?" "+cls:""}"><b>${esc(val)}</b><span>${esc(label)}</span>${help?`<small class="card-help">${esc(help)}</small>`:""}</div>`;
}

// ---- Triage & response (l1, l2, hospital_admin) ----------------------------------------------------------------
function mountTriage(){
  const canDecide=["hospital_admin","l2"].includes(ME.role);
  $("#view").innerHTML=`<div id="panel-triage" role="tabpanel" aria-labelledby="tab-triage">
  <section class="panel">
    <div class="cards" id="tri-metrics"></div>
    <div class="cards" id="tri-gates"></div>
  </section>
  <div class="triage-split" id="triage-split">
    <section class="panel" id="queue-panel">
      <div class="row">
        <h2 class="grow m0">Alert queue</h2>
        <span id="tri-refresh-status" class="refresh-status">Updated --:--:-- · live</span>
        <button type="button" id="tri-pause" data-act="toggle-pause">Pause</button>
        <button type="button" data-act="refresh">Refresh</button>
      </div>
      <div class="row tri-filters">
        <label class="m0">Status <select id="st"><option value="">All</option><option>new</option><option>ack</option><option>closed</option></select></label>
        <label class="m0">Severity <select id="f-sev"><option value="">All</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
        <label class="m0">Sort <select id="f-sort">
          <option value="priority" selected>Priority (severity, then oldest)</option>
          <option value="newest">Newest first</option>
          <option value="oldest">Oldest first</option>
          <option value="sev_desc">Severity (high to low)</option>
          <option value="sev_asc">Severity (low to high)</option>
        </select></label>
        <label class="check-inline"><input type="checkbox" id="f-mine"> Assigned to me</label>
        <label class="check-inline"><input type="checkbox" id="f-cert-overdue"> CERT-In overdue</label>
      </div>
      <div class="wrap"><table>
        <thead><tr><th>#</th><th>Severity</th><th class="col-sm-hide">Rule</th><th>Summary</th><th class="col-sm-hide">Owner</th><th>Status</th><th>Verdict &amp; CERT-In</th><th><span class="sr-only">Actions</span></th></tr></thead>
        <tbody id="tri-alerts"></tbody></table></div>
    </section>
    <section class="panel hidden" id="detail" aria-label="Selected alert detail">
      <div class="row"><h2 class="grow m0">Alert <span id="d-id"></span></h2><button type="button" data-act="refresh" title="Refresh this view">Refresh</button><button type="button" data-act="close-detail">Close</button></div>
      <div id="d-info"></div>
      <div id="d-actions" class="row"></div>
      <div id="d-cert"></div>
      <h3>Response requests</h3>
      <div id="d-response"></div>
      <h3>Approvals</h3>
      <div class="wrap"><table><thead><tr><th>#</th><th>Action</th><th>Target</th><th>Status</th><th>Requested by</th><th>Decided by</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="resp-approvals"></tbody></table></div>
      <h3>Response jobs ${canDecide?"":"<small>(approvals are decided by a hospital admin or an L2 analyst)</small>"}</h3>
      <div class="wrap"><table><thead><tr><th>Job</th><th>Action</th><th>Status</th><th>Attempts</th><th>PLAY RECAP</th><th>Errors</th></tr></thead><tbody id="resp-jobs"></tbody></table></div>
    </section>
  </div></div>`;
  SEL=null;
  updateRefreshStatus();
}

// Not a live region: the text changes every refresh, and announcing it each time would be noise for screen readers.
function updateRefreshStatus(){
  const st=$("#tri-refresh-status"), btn=$("#tri-pause");
  const state=TRI_PAUSED?"paused":(isEditingDetail()?"paused while you edit":"live");
  if(st)st.textContent=`Updated ${LAST_TRI_UPDATED||"--:--:--"} · ${state}`;
  if(btn)btn.textContent=TRI_PAUSED?"Resume":"Pause";
}

function togglePause(){
  TRI_PAUSED=!TRI_PAUSED;
  updateRefreshStatus();
  if(!TRI_PAUSED)refreshTriage();
}

function closeDetail(){
  SEL=null;
  $("#detail")?.classList.add("hidden");
  $("#triage-split")?.classList.remove("has-detail");
  renderAlertTable();
}

async function refreshTriage(){
  if(!Object.keys(ACTION_STATE).length)loadResponseActions().then(labelResponseActions);
  const st=$("#st")?.value||"";
  const q=st?"?status="+encodeURIComponent(st):"";
  const [m,g,al,sla]=await Promise.all([get("/api/metrics"),get("/api/exit-criteria"),get("/api/alerts"+q),get("/api/cert-in/sla")]);
  if(!$("#tri-metrics"))return;
  if(m.ok){
    const cards=[
      ["Events",m.data.events,"Total accepted log events"],
      ["Open alerts",m.data.unacknowledged,"Alerts still in 'new' status"],
      ["Alerts",m.data.alerts,"Total alerts across all statuses"],
      ["False-positive rate",pct(m.data.false_positive_rate),"False-positive share of labeled alerts"],
      ["Attacks detected",m.data.detected_attacks+" / "+m.data.planted_attacks,"Planted lab attacks matched by detection rules"],
      ["Mean time to ack",m.data.mean_time_to_ack_s==null?"-":m.data.mean_time_to_ack_s+" s","Average time from detection to acknowledgement"],
    ];
    $("#tri-metrics").innerHTML=cards.map(c=>cardHtml(c[0],c[1],c[2])).join("");
  }else $("#tri-metrics").innerHTML=`<div class="card"><b>No data</b><span>${esc(errOf(m))}</span></div>`;
  if(g.ok)$("#tri-gates").innerHTML=g.data.gates.map(x=>`<div class="card gate" title="${esc(x.detail)}"><b class="state ${esc(x.status)}">${esc(x.name)}</b><span>${esc(x.status.replace("_"," "))}: ${esc(x.detail)}</span></div>`).join("");
  SLA=sla.ok?sla.data:{overdue:[],due_soon:[]};
  if(!al.ok){$("#tri-alerts").innerHTML=`<tr><td colspan="8"><small>${esc(errOf(al))}</small></td></tr>`;return}
  ALERT_LIST=al.data;
  ALERTS=Object.fromEntries(ALERT_LIST.map(a=>[a.id,a]));
  LAST_TRI_UPDATED=new Date().toTimeString().slice(0,8);
  updateRefreshStatus();
  renderAlertTable();
  if(SEL&&ALERTS[SEL])refreshSelected();
}

function isCertOverdue(a){
  if(!a.cert_in_reportable||a.cert_in_reported_at)return false;
  if(SLA.overdue.some(x=>(x.alert_id??x.id)===a.id))return true;
  if(a.cert_in_report_due_at)return Date.parse(a.cert_in_report_due_at)<=Date.now();
  return false;
}

function renderAlertTable(){
  const tbody=$("#tri-alerts");if(!tbody)return;
  // The table is rebuilt on every refresh. Remember where keyboard focus was so it can be put back afterwards.
  const ae=document.activeElement;
  const focusState=ae&&tbody.contains(ae)?{rowId:ae.closest("tr[data-row-id]")?.dataset.rowId,act:ae.dataset?.act||""}:null;
  const sev=$("#f-sev")?.value||"";
  const sort=$("#f-sort")?.value||"priority";
  const mine=!!$("#f-mine")?.checked;
  const certOverdue=!!$("#f-cert-overdue")?.checked;
  let list=ALERT_LIST.filter(a=>{
    if(sev&&a.severity!==sev)return false;
    if(mine&&a.owner!==ME?.username)return false;
    if(certOverdue&&!isCertOverdue(a))return false;
    return true;
  });
  list=[...list].sort((a,b)=>{
    if(sort==="priority")return (SEV_RANK[b.severity]||0)-(SEV_RANK[a.severity]||0)||(a.id-b.id);
    if(sort==="oldest")return a.id-b.id;
    if(sort==="sev_desc")return (SEV_RANK[b.severity]||0)-(SEV_RANK[a.severity]||0)||(b.id-a.id);
    if(sort==="sev_asc")return (SEV_RANK[a.severity]||0)-(SEV_RANK[b.severity]||0)||(a.id-b.id);
    return b.id-a.id;
  });
  const canAck=["l1","l2","hospital_admin"].includes(ME.role);
  tbody.innerHTML=list.length?list.map(a=>{
    const cs=certState(a), sel=a.id===SEL;
    return `<tr class="alert-row${sel?" selected":""}" data-row-id="${esc(a.id)}" tabindex="0" aria-selected="${sel?"true":"false"}">
      <td>${esc(a.id)}</td>
      <td class="sev ${esc(a.severity)}">${esc(a.severity)}</td>
      <td class="col-sm-hide">${esc(a.rule)}</td>
      <td>${esc(a.summary)}${a.last_handoff?`<br><small>Handoff: ${esc(a.last_handoff)}</small>`:""}</td>
      <td class="col-sm-hide">${esc(a.owner)}</td>
      <td>${esc(a.status)}</td>
      <td>${esc(a.verdict||"-")}<br><span class="badge ${esc(cs.cls)}">${esc(cs.text)}</span></td>
      <td class="row m0">
        <button type="button" data-act="open" data-id="${esc(a.id)}">Open</button>
        ${canAck&&a.status==="new"?`<button type="button" data-act="ack" data-id="${esc(a.id)}">Acknowledge</button>`:""}
      </td></tr>`;
  }).join(""):`<tr><td colspan="8"><small>No alerts match this filter.</small></td></tr>`;
  if(focusState?.rowId){
    const row=tbody.querySelector(`tr[data-row-id="${Number(focusState.rowId)}"]`);
    if(row){
      const target=focusState.act?row.querySelector(`[data-act="${focusState.act}"]`):null;
      (target||row).focus({preventScroll:true});
    }
  }
}

function certState(a){
  if(!a.cert_in_reportable)return {cls:"",text:"not reportable"};
  if(a.cert_in_reported_at)return {cls:"reported",text:"reported"};
  const od=SLA.overdue.find(x=>(x.alert_id??x.id)===a.id);
  if(od){
    const mins=od.minutes_remaining;
    return {cls:"overdue",text:mins!=null&&mins<0?`CERT-In overdue ${formatDuration(mins)}`:"CERT-In overdue"};
  }
  const ds=SLA.due_soon.find(x=>(x.alert_id??x.id)===a.id);
  if(ds){
    const mins=ds.minutes_remaining;
    return {cls:"due",text:mins!=null?`CERT-In due in ${formatDuration(mins)}`:"CERT-In due soon"};
  }
  if(a.cert_in_report_due_at){
    const mins=Math.round((Date.parse(a.cert_in_report_due_at)-Date.now())/60000);
    if(mins<=0)return {cls:"overdue",text:`CERT-In overdue ${formatDuration(mins)}`};
    if(mins<=120)return {cls:"due",text:`CERT-In due in ${formatDuration(mins)}`};
    return {cls:"",text:`CERT-In due in ${formatDuration(mins)}`};
  }
  return {cls:"",text:"on track"};
}

function openAlert(id){
  SEL=id;
  const a=ALERTS[id];
  if(!a){say("That alert is no longer in the list.","bad");return}
  $("#detail").classList.remove("hidden");
  $("#triage-split")?.classList.add("has-detail");
  $("#d-id").textContent=String(id);
  renderAlertTable();
  renderDetail(a);
  refreshSelected();
  if(window.innerWidth<960)$("#detail").scrollIntoView({behavior:"smooth",block:"start"});
}

function renderDetail(a){
  const canAck=["l1","l2","hospital_admin"].includes(ME.role),canVerdict=["hospital_admin","l2"].includes(ME.role);
  const cs=certState(a);
  $("#d-info").innerHTML=`<p><b class="sev ${esc(a.severity)}">${esc(a.severity)}</b> · ${esc(a.rule)} · status <b>${esc(a.status)}</b> · verdict <b>${esc(a.verdict||"none")}</b>
    ${a.cert_in_reportable?` · <span class="badge ${esc(cs.cls)}">${esc(cs.text)}</span>`:""}</p>
    <p>${esc(a.summary)}</p>${a.threat_category?`<p><small>Category: ${esc(a.threat_category)}${a.sla_breached?" · response SLA breached":""}</small></p>`:""}`;
  const actions=[];
  if(canAck&&a.status==="new")actions.push(`<button type="button" data-act="ack" data-id="${a.id}">Acknowledge</button>`);
  $("#d-actions").innerHTML=actions.join("")+(a.status!=="closed"?`
    <details class="w100"><summary>Hand off to an analyst</summary>
      <div class="row"><label class="m0">Analyst <select id="ho-to"></select></label>
        <label class="m0f1">Note <input class="w100" id="ho-note" maxlength="500"></label>
        <button type="button" class="p" data-act="handoff-save" data-id="${a.id}">Hand off</button></div></details>`:"")+
    (canVerdict&&a.status!=="closed"?`
    <details class="w100"><summary>Record a verdict</summary>
      <div class="row"><label class="m0">Verdict <select id="vd-verdict">${VERDICTS.map(v=>`<option value="${v[0]}">${esc(v[1])}</option>`).join("")}</select></label>
        <label class="m0f1">Note <input class="w100" id="vd-note" maxlength="500"></label>
        <button type="button" class="p" data-act="verdict-save" data-id="${a.id}">Save verdict</button></div></details>`:"");
  const fill=ANALYSTS.map(x=>`<option value="${Number(x.user_id)}">${esc(x.username)} (${esc(x.user_role)})</option>`).join("");
  const sel=$("#ho-to");if(sel)sel.innerHTML=fill||`<option value="">No active analysts</option>`;
  // The CERT-In form is drawn once for the selected alert; the status badge above the table refreshes on its own.
  const canReport=["hospital_admin","l2"].includes(ME.role)&&a.cert_in_reportable&&!a.cert_in_reported_at;
  $("#d-cert").innerHTML=canReport?`<div class="panel"><b>CERT-In report due</b> <small>(6-hour deadline from detection)</small>
     <div class="row mt8"><label class="m0">CERT-In reference <input class="w18em" id="cert-ref" maxlength="64" pattern="[A-Za-z0-9._/\\-]{3,64}" placeholder="e.g. CIRT-2026-0001"></label>
     <button type="button" class="p" data-act="cert-save" data-id="${a.id}">Mark CERT-In reported</button></div></div>`:
     (a.cert_in_reportable?`<p><small>CERT-In report: ${a.cert_in_reported_at?"recorded "+esc(fmt(a.cert_in_reported_at)):"not required from this role"}</small></p>`:"");
  $("#resp-form")?.remove();
  $("#d-response").innerHTML=`<form id="resp-form" data-id="${a.id}" class="panel">
    <div class="row">
      <label class="m0">Action <select id="resp-action">${Object.keys(RESPONSE).map(k=>`<option value="${k}">${esc(actionLabel(k))}</option>`).join("")}</select></label>
      <label class="m0">Target <input class="w16em" id="resp-target" required maxlength="200" placeholder="host"></label>
    </div>
    <small id="resp-warn" class="warn"></small>
    <label>Reason for the request <textarea id="resp-reason" required maxlength="500"></textarea></label>
    <button class="p" type="submit" id="resp-submit">Request response</button>
    <small> A disruptive action waits for a second person to approve it. The requester can never approve their own request.</small>
  </form>`;
  syncTargetHint();
}

function syncTargetHint(){
  const k=$("#resp-action")?.value;if(!k)return;
  $("#resp-target").placeholder=RESPONSE[k];
  const notConfigured=ACTION_STATE[k]===false;
  const warn=$("#resp-warn"), submit=$("#resp-submit");
  if(warn)warn.textContent=notConfigured
    ?"Not available at this site yet: no approved module is configured for this action, so it cannot run. Contain the host manually with hospital IT and note it in the handoff."
    :"";
  if(submit)submit.disabled=notConfigured;
}

async function refreshSelected(){
  if(!SEL)return;
  const id=SEL;
  const [ap,jb,al]=await Promise.all([get(`/api/alerts/${id}/response-approvals`),get(`/api/response-jobs?alert_id=${id}`),get("/api/analysts")]);
  if(SEL!==id)return;
  if(al.ok){ANALYSTS=al.data.analysts;const s=$("#ho-to");if(s){const cur=s.value;s.innerHTML=ANALYSTS.map(x=>`<option value="${Number(x.user_id)}">${esc(x.username)} (${esc(x.user_role)})</option>`).join("")||`<option value="">No active analysts</option>`;if(cur)s.value=cur}}
  const canDecide=["hospital_admin","l2"].includes(ME.role);
  if(ap.ok){
    APPROVALS=Object.fromEntries(ap.data.map(r=>[r.id,r]));
    $("#resp-approvals").innerHTML=ap.data.length?ap.data.map(r=>`<tr>
      <td>${esc(r.id)}</td><td>${esc(r.action)}</td><td>${esc(r.target)}</td>
      <td class="state ${esc(r.status)}">${esc(r.status)}</td><td>${esc(analystName(r.requested_by))}</td><td>${esc(analystName(r.approved_by))}</td>
      <td>${canDecide&&r.status==="pending"&&r.requested_by!==ME.user_id?
        `<button type="button" class="p" data-act="decide" data-id="${esc(r.id)}" data-decision="approved">Approve</button>
         <button type="button" data-act="decide" data-id="${esc(r.id)}" data-decision="rejected">Reject</button>`:
        (r.status==="pending"&&r.requested_by===ME.user_id?"<small>waiting for a second person</small>":"")}</td></tr>`).join(""):
      `<tr><td colspan="7"><small>No response requests for this alert.</small></td></tr>`;
  }else $("#resp-approvals").innerHTML=`<tr><td colspan="7"><small>${esc(errOf(ap))}</small></td></tr>`;
  if(jb.ok){
    $("#resp-jobs").innerHTML=jb.data.jobs.length?jb.data.jobs.map(j=>{
      const rc=j.result?.recap;
      const recap=rc?`ok ${rc.ok} · changed ${rc.changed} · unreachable ${rc.unreachable} · failed ${rc.failed}`:"-";
      return `<tr><td>${esc(j.job_id)}</td><td>${esc(j.action_type)}</td><td class="state ${esc(j.status)}">${esc(j.status)}</td>
        <td>${esc(j.attempts)} / ${esc(j.max_attempts)}</td><td><small>${esc(recap)}</small></td>
        <td><small>${j.errors.map(esc).join("<br>")||"-"}</small></td></tr>`}).join(""):
      `<tr><td colspan="6"><small>No response jobs yet. A request appears here as soon as it is submitted.</small></td></tr>`;
  }else $("#resp-jobs").innerHTML=`<tr><td colspan="6"><small>${esc(errOf(jb))}</small></td></tr>`;
}

async function alertAction(url,body,done){
  const r=await post(url,body);
  if(!r.ok){say(errOf(r),"bad");return}
  say(done,"ok");
  await refreshTriage();
  if(SEL&&ALERTS[SEL])renderDetail(ALERTS[SEL]);
}

async function requestResponse(id){
  const body={action:$("#resp-action").value,target:$("#resp-target").value.trim(),reason:$("#resp-reason").value.trim()};
  const r=await post(`/api/alerts/${id}/response-approvals`,body);
  if(!r.ok){say("Request refused: "+errOf(r),"bad");return}
  say(r.data.job_status==="pending_approval"?"Request sent. A second analyst must approve it before anything runs.":"Read-only step queued.","ok");
  $("#resp-target").value="";$("#resp-reason").value="";
  refreshSelected();
}

async function decide(approvalId,decision){
  const ap=APPROVALS[approvalId];
  if(decision==="approved"&&(!ap||DISRUPTIVE_ACTIONS.has(ap.action))){
    const action=ap?.action||"disruptive response";
    const target=ap?.target||"-";
    const reqBy=ap?analystName(ap.requested_by):"unknown requester";
    const ok=await askConfirm(`Approve disruptive action "${action}" on target "${target}" requested by ${reqBy}?`,"");
    if(!ok)return;
  }
  const r=await post(`/api/response-approvals/${approvalId}/decision`,{decision});
  if(!r.ok){say("Decision refused: "+errOf(r),"bad");return}
  say(decision==="approved"?"Approved and queued.":"Rejected.","ok");
  refreshSelected();
}

async function certReport(id){
  const ref=$("#cert-ref")?.value.trim()||"";
  if(!ref){say("Enter the CERT-In reference first.","bad");return}
  const r=await post(`/api/alerts/${id}/cert-in-report`,{reference_id:ref});
  if(!r.ok){say("CERT-In report refused: "+errOf(r),"bad");return}
  say("CERT-In report recorded.","ok");
  await refreshTriage();
  if(ALERTS[id])renderDetail(ALERTS[id]);
}

// ---- Hospital admin (hospital_admin only) --------------------------------------------------------------------
function mountAdmin(){
  const modeOptions=MODES.map(m=>`<option>${m}</option>`).join(""), classOptions=ASSET_CLASSES.map(c=>`<option>${c}</option>`).join("");
  $("#view").innerHTML=`<div id="panel-admin" role="tabpanel" aria-labelledby="tab-admin">
  <nav class="admin-nav row" aria-label="Admin sections">
    <a href="#sec-hospital">Hospital</a>
    <a href="#sec-users">Users</a>
    <a href="#sec-sources">Log sources</a>
    <a href="#sec-creds">Ingest credentials</a>
    <a href="#sec-assets">Asset inventory</a>
    <a href="#sec-grants">Break-glass access</a>
    <a href="#sec-audit">Audit trail</a>
    <button type="button" data-act="admin-expand">Expand all</button>
    <button type="button" data-act="admin-collapse">Collapse all</button>
    <a href="#sec-offboard" class="nav-danger">Offboarding</a>
  </nav>
  <details class="panel admin-sec" id="sec-hospital" open>
    <summary>Hospital data flow</summary>
    <div class="row"><span class="grow"></span><button type="button" data-act="refresh">Refresh all</button></div>
    <div class="cards" id="flow-cards"></div>
    <div class="wrap"><table><thead><tr><th>Log source</th><th>Kind</th><th>Accepted 24 h</th><th>Last event</th><th>Clock</th><th><span class="sr-only">Status</span></th></tr></thead><tbody id="flow-sources"></tbody></table></div>
    <p><small id="readiness"></small></p>
  </details>
  <details class="panel admin-sec" id="sec-users" open>
    <summary>Users</summary>
    <div class="wrap"><table><thead><tr><th>User</th><th>Email</th><th>Role</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="users"></tbody></table></div>
    <form id="user-form" class="row ai-end mt8">
      <label class="m0">Username <input name="username" required maxlength="40" autocomplete="off"></label>
      <label class="m0">Email <input name="email" type="email" required maxlength="120" autocomplete="off"></label>
      <label class="m0">Role <select name="role"><option>l1</option><option>l2</option><option>viewer</option><option>hospital_admin</option></select></label>
      <label class="m0">Temporary password <input name="password" type="password" required minlength="12" autocomplete="new-password"><small class="field-hint">At least 12 characters.</small></label>
      <button class="p" type="submit">Add user</button>
    </form>
  </details>
  <details class="panel admin-sec" id="sec-sources" open>
    <summary>Log sources</summary>
    <div class="wrap"><table><thead><tr><th>Name</th><th>Kind</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="sources"></tbody></table></div>
    <form id="src-form" class="row ai-end mt8">
      <label class="m0">Name <input name="name" required maxlength="80" autocomplete="off"></label>
      <label class="m0">Kind <select name="kind">${KINDS.map(k=>`<option>${k}</option>`).join("")}</select></label>
      <button class="p" type="submit">Add log source</button>
    </form>
  </details>
  <details class="panel admin-sec" id="sec-creds" open>
    <summary>Ingest credentials</summary>
    <div class="wrap"><table><thead><tr><th>Label</th><th>Log source</th><th>Key prefix</th><th>Status</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="creds"></tbody></table></div>
    <form id="cred-form" class="row ai-end mt8">
      <label class="m0">Log source <select name="log_source_id" id="cr-src" required></select></label>
      <label class="m0">Label <input name="label" required maxlength="80" autocomplete="off"></label>
      <button class="p" type="submit">Issue key</button>
    </form>
  </details>
  <details class="panel admin-sec" id="sec-assets" open>
    <summary>Asset inventory</summary>
    <div class="wrap"><table><thead><tr><th>Device</th><th>IP</th><th>Class</th><th>Monitoring</th><th>Criticality</th><th>Last seen</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="assets"></tbody></table></div>
    <form class="mt8" id="asset-form">
      <div class="row ai-end">
        <label class="m0">Device name <input name="device_name" required maxlength="120" autocomplete="off"></label>
        <label class="m0">IP address <input name="ip_address" maxlength="45" autocomplete="off"></label>
        <label class="m0">Department <input name="department" maxlength="80" autocomplete="off"></label>
        <label class="m0">Class <select name="asset_class" id="a-class">${classOptions}</select></label>
        <label class="m0">Monitoring <select name="monitoring_mode" id="a-mode">${modeOptions}</select></label>
        <label class="m0">Criticality <select name="criticality">${CRIT.map(c=>`<option ${c==="medium"?"selected":""}>${c}</option>`).join("")}</select></label>
        <button class="p" type="submit">Add asset</button>
      </div>
      <p id="a-note" class="field-note"></p>
    </form>
  </details>
  <details class="panel admin-sec" id="sec-grants" open>
    <summary>Break-glass access</summary>
    <p><small>The vendor requests access; you approve it here. Access is read-only, time-limited and audited. Review it once it ends.</small></p>
    <div class="wrap"><table><thead><tr><th>Scope</th><th>Ticket</th><th>Reason</th><th>State</th><th>Expires</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="grants"></tbody></table></div>
  </details>
  <details class="panel admin-sec" id="sec-audit" open>
    <summary>Audit trail</summary>
    <form id="audit-form" class="row ai-end">
      <label class="m0">Action <input name="action" maxlength="80" autocomplete="off"></label>
      <label class="m0">Outcome <select name="outcome"><option value="">Any</option><option>allow</option><option>deny</option><option>error</option></select></label>
      <button type="submit">Apply filter</button>
    </form>
    <div class="wrap"><table><thead><tr><th>When</th><th>Actor role</th><th>Context</th><th>Action</th><th>Resource</th><th>Outcome</th></tr></thead><tbody id="audit"></tbody></table></div>
    <div class="row mt8"><button type="button" data-act="audit-more" id="audit-more" class="hidden">Older events</button></div>
  </details>
  <hr class="sec-sep">
  <details class="panel panel-danger admin-sec" id="sec-offboard" open>
    <summary>Offboarding (irreversible hospital shutdown)</summary>
    <p><small>Starting offboarding disables every login in this hospital, including yours, and revokes every ingest key. No new changes are accepted. The vendor then exports, archives and purges the data.</small></p>
    <button type="button" class="danger" data-act="offboard">Start offboarding</button>
  </details></div>`;
  AUDIT_CURSOR=null;
  syncMedicalMode();
}

function toggleAllAdmin(open){
  document.querySelectorAll("#panel-admin details.admin-sec").forEach(d=>{d.open=open});
}

function syncMedicalMode(){
  const cls=$("#a-class")?.value, mode=$("#a-mode"), note=$("#a-note");
  if(!mode)return;
  const medical=MEDICAL.includes(cls);
  if(medical){mode.value="agentless_medical";mode.disabled=true;note.textContent="Clinical equipment is watched without an agent (agentless_medical). Medical devices are never isolated automatically.";}
  else{mode.disabled=false;note.textContent="";}
}

async function refreshAdmin(){
  const [users,sources,creds,assets,flow,grants]=await Promise.all([get("/api/users"),get("/api/log-sources"),get("/api/credentials"),get("/api/assets"),get("/api/data-flow"),get("/api/break-glass/grants")]);
  if(!$("#users"))return;
  if(flow.ok)renderFlow(flow.data);else $("#flow-cards").innerHTML=`<div class="card"><b>No data</b><span>${esc(errOf(flow))}</span></div>`;
  if(users.ok)$("#users").innerHTML=users.data.map(u=>`<tr>
    <td>${esc(u.username)}</td><td>${esc(u.email)}</td>
    <td><select data-role-for="${Number(u.id)}">${["l1","l2","viewer","hospital_admin"].map(r=>`<option ${r===u.role?"selected":""}>${r}</option>`).join("")}</select></td>
    <td class="state ${u.is_active?"active":"revoked"}">${u.is_active?"active":esc(u.status)}</td>
    <td class="row m0"><button type="button" data-act="user-role" data-id="${Number(u.id)}">Save role</button>
      ${u.is_active?`<button type="button" class="danger" data-act="user-disable" data-id="${Number(u.id)}">Disable</button>`:""}</td></tr>`).join("");
  if(sources.ok){
    SOURCE_NAMES=Object.fromEntries(sources.data.map(s=>[s.id,s.name]));
    const active=sources.data.filter(s=>!s.disabled_at);
    $("#sources").innerHTML=sources.data.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.kind)}</td>
      <td class="state ${s.disabled_at?"revoked":"active"}">${s.disabled_at?"disabled":"active"}</td>
      <td>${s.disabled_at?"":`<button type="button" class="danger" data-act="src-disable" data-id="${Number(s.id)}">Disable</button>`}</td></tr>`).join("");
    fillSelect($("#cr-src"),active.map(s=>[s.id,s.name]));
  }
  if(creds.ok){
    CREDS=Object.fromEntries(creds.data.map(c=>[c.id,c]));
    $("#creds").innerHTML=creds.data.map(c=>`<tr><td>${esc(c.label)}</td><td>${esc(SOURCE_NAMES[c.log_source_id]||`#${c.log_source_id}`)}</td><td><code>${esc(c.key_prefix)}</code></td>
      <td class="state ${c.revoked_at?"revoked":"active"}">${c.revoked_at?"revoked":"active"}${c.retire_after?` <small>until ${esc(fmt(c.retire_after))}</small>`:""}</td>
      <td class="row m0">${c.revoked_at?"":`<button type="button" data-act="cred-rotate" data-id="${Number(c.id)}">Rotate</button>
        <button type="button" class="danger" data-act="cred-revoke" data-id="${Number(c.id)}">Revoke</button>`}</td></tr>`).join("");
  }
  if(assets.ok)$("#assets").innerHTML=assets.data.map(a=>`<tr><td>${esc(a.device_name)}</td><td>${esc(a.ip_address||"-")}</td><td>${esc(a.asset_class)}</td>
    <td><select data-mode-for="${Number(a.asset_id)}" ${MEDICAL.includes(a.asset_class)?"disabled":""}>${MODES.map(m=>`<option ${m===a.monitoring_mode?"selected":""}>${m}</option>`).join("")}</select></td>
    <td><select data-crit-for="${Number(a.asset_id)}">${CRIT.map(c=>`<option ${c===a.criticality?"selected":""}>${c}</option>`).join("")}</select></td>
    <td><small>${esc(fmt(a.last_seen_at))}</small></td>
    <td><button type="button" data-act="asset-save" data-id="${Number(a.asset_id)}">Save</button></td></tr>`).join("");
  if(grants.ok)$("#grants").innerHTML=grants.data.grants.map(g=>`<tr><td>${esc(g.scope)}</td><td>${esc(g.ticket_id)}</td><td><small>${esc(g.reason)}</small></td>
    <td class="state ${esc(g.state)}">${esc(g.state)}${g.reviewed_at?" · reviewed":""}</td><td><small>${esc(fmt(g.expires_at))}</small></td>
    <td class="row m0">
      ${g.state==="pending"?`<button type="button" class="p" data-act="grant-approve" data-id="${esc(g.grant_id)}">Approve</button>`:""}
      ${g.state==="active"||g.state==="pending"?`<button type="button" class="danger" data-act="grant-revoke" data-id="${esc(g.grant_id)}">Revoke</button>`:""}
      ${g.approved_at&&!g.reviewed_at&&(g.state==="expired"||g.state==="revoked")?`<button type="button" data-act="grant-review" data-id="${esc(g.grant_id)}">Review</button>`:""}</td></tr>`).join("")||"";
  await loadAudit(false);
}

function fillSelect(el,pairs){
  if(!el)return;
  const cur=el.value;
  el.innerHTML=pairs.map(([v,t])=>`<option value="${esc(v)}">${esc(t)}</option>`).join("")||`<option value="">No active log sources</option>`;
  if(pairs.some(p=>String(p[0])===cur))el.value=cur;
}

function renderFlow(f){
  const lastSkew=f.sources.some(s=>s.ntp_in_sync===false);
  const clockVal=lastSkew?"drift detected":(f.sources.some(s=>s.ntp_in_sync)?"in sync":"no data yet");
  $("#flow-cards").innerHTML=[
    ["Last event",fmt(f.last_seen_event_ts),"Most recent accepted log timestamp"],
    ["Accepted (24 h)",f.accepted_24h,"Events stored in the last 24 hours"],
    ["Rejected (24 h)",f.rejected_24h,"Events refused by ingest validation in 24 h"],
    ["Clock",clockVal,"NTP time skew vs. hospital threshold across log sources"],
  ].map(c=>cardHtml(c[0],c[1],c[2])).join("");
  $("#flow-sources").innerHTML=f.sources.length?f.sources.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.kind)}</td>
    <td>${esc(s.accepted_24h)}</td><td><small>${esc(fmt(s.last_seen_event_ts))}</small></td>
    <td class="state ${s.ntp_in_sync===false?"fail":s.ntp_in_sync?"pass":""}">${s.ntp_in_sync===false?"drift "+esc(s.max_skew_seconds)+" s":s.ntp_in_sync?"in sync":"no data"}</td>
    <td></td></tr>`).join(""):`<tr><td colspan="6"><small>No log sources yet.</small></td></tr>`;
  $("#readiness").textContent=`${f.readiness.note} Sampled ${f.readiness.checked}, ready ${f.readiness.normalized}.`;
}

async function loadAudit(more){
  const form=$("#audit-form");if(!form)return;
  const p=new URLSearchParams({limit:"50"});
  const action=form.elements.action.value.trim(), outcome=form.elements.outcome.value;
  if(action)p.set("action",action);if(outcome)p.set("outcome",outcome);
  if(more&&AUDIT_CURSOR)p.set("before_id",String(AUDIT_CURSOR));
  const r=await get("/api/audit-events?"+p);
  if(!r.ok){$("#audit").innerHTML=`<tr><td colspan="6"><small>${esc(errOf(r))}</small></td></tr>`;return}
  const rows=r.data.events.map(e=>`<tr><td><small>${esc(fmt(e.occurred_at))}</small></td><td>${esc(e.actor_role)}</td>
    <td>${esc(e.auth_context)}</td><td>${esc(e.action)}</td><td><small>${esc(e.resource_type)}${e.resource_id?" #"+esc(e.resource_id):""}</small></td>
    <td class="state ${esc(e.outcome)==="deny"?"fail":""}">${esc(e.outcome)}</td></tr>`).join("");
  $("#audit").innerHTML=more?$("#audit").innerHTML+rows:(rows||`<tr><td colspan="6"><small>No events match.</small></td></tr>`);
  AUDIT_CURSOR=r.data.next_before_id;
  $("#audit-more").classList.toggle("hidden",!AUDIT_CURSOR);
}

async function createUser(){
  const f=$("#user-form").elements;
  const r=await post("/api/users",{username:f.username.value.trim(),email:f.email.value.trim(),role:f.role.value,password:f.password.value});
  if(!r.ok){say("User not added: "+errOf(r),"bad");return}
  say("User added. Give them the temporary password through a secure channel.","ok");
  $("#user-form").reset();refreshAdmin();
}
async function userRole(id){
  const role=document.querySelector(`[data-role-for="${id}"]`).value;
  const r=await patch(`/api/users/${id}`,{role});
  say(r.ok?"Role saved. Their open sessions have ended.":"Role not saved: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function userDisable(id){
  if(!await askConfirm("Disable this user? Their sessions end at once.",""))return;
  const r=await post(`/api/users/${id}/disable`);
  say(r.ok?"User disabled.":"Not disabled: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function createSource(){
  const f=$("#src-form").elements;
  const r=await post("/api/log-sources",{name:f.name.value.trim(),kind:f.kind.value});
  if(!r.ok){say("Log source not added: "+errOf(r),"bad");return}
  say("Log source added.","ok");$("#src-form").reset();refreshAdmin();
}
async function srcDisable(id){
  if(!await askConfirm("Disable this log source? Its ingest keys stop being useful for new events.",""))return;
  const r=await post(`/api/log-sources/${id}/disable`);
  say(r.ok?"Log source disabled.":"Not disabled: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function createCredential(){
  const f=$("#cred-form").elements;
  const r=await post("/api/credentials",{log_source_id:Number(f.log_source_id.value),label:f.label.value.trim()});
  if(!r.ok){say("Key not issued: "+errOf(r),"bad");return}
  showKey(r.data.key,r.data.label);say("Key issued. Copy it now; it is shown once.","ok");
  $("#cred-form").elements.label.value="";refreshAdmin();
}
async function credRotate(id){
  const overlap=await askRotate(CREDS[id]);
  if(overlap===null)return;
  if(!Number.isInteger(overlap)||overlap<0||overlap>1440){say("Overlap must be a whole number from 0 to 1440 minutes.","bad");return}
  const r=await post(`/api/credentials/${id}/rotate`,{overlap_minutes:overlap});
  if(!r.ok){say("Not rotated: "+errOf(r),"bad");return}
  showKey(r.data.key,r.data.label);say(`Rotated. The old key keeps working for ${overlap} minutes.`,"ok");refreshAdmin();
}
async function credRevoke(id){
  if(!await askConfirm("Revoke this key now? Collectors using it stop at once.",""))return;
  const r=await post(`/api/credentials/${id}/revoke`);
  say(r.ok?"Key revoked.":"Not revoked: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function createAsset(){
  const f=$("#asset-form").elements;
  const medical=MEDICAL.includes(f.asset_class.value);
  const body={device_name:f.device_name.value.trim(),ip_address:f.ip_address.value.trim(),department:f.department.value.trim(),
    asset_class:f.asset_class.value,monitoring_mode:medical?"agentless_medical":f.monitoring_mode.value,criticality:f.criticality.value};
  const r=await post("/api/assets",body);
  if(!r.ok){say("Asset not added: "+errOf(r),"bad");return}
  say("Asset added.","ok");$("#asset-form").reset();syncMedicalMode();refreshAdmin();
}
async function assetSave(id){
  const mode=document.querySelector(`[data-mode-for="${id}"]`), crit=document.querySelector(`[data-crit-for="${id}"]`);
  const body={criticality:crit.value};
  if(!mode.disabled)body.monitoring_mode=mode.value;
  const r=await patch(`/api/assets/${id}`,body);
  say(r.ok?"Asset saved.":"Asset not saved: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function grantAction(id,which){
  const text={approve:"Approve this vendor access? It becomes active now, for its approved scope and time.",
    revoke:"Revoke this access now? The vendor loses it at once.",review:"Mark this finished access as reviewed?"}[which];
  if(which!=="review"&&!await askConfirm(text,""))return;
  const urls={approve:`/api/break-glass/grants/${id}/approve`,revoke:`/api/break-glass/grants/${id}/revoke`,review:`/api/break-glass/grants/${id}/review`};
  const r=await post(urls[which]);
  say(r.ok?"Done.":"Not done: "+errOf(r),r.ok?"ok":"bad");refreshAdmin();
}
async function offboard(){
  if(!await askConfirm("Start offboarding for this hospital. Every login here, including yours, is disabled and every ingest key is revoked. This cannot be undone from this page.","OFFBOARD"))return;
  const r=await post("/api/offboarding/start");
  if(!r.ok){say("Offboarding not started: "+errOf(r),"bad");return}
  say(`Offboarding started: ${r.data.users_disabled} users disabled, ${r.data.keys_revoked} keys revoked.`,"ok");
  refreshAdmin();
}

// ---- Quality, visibility & executive (viewer, hospital_admin, l2) -----------------------------------------------
function mountQuality(){
  $("#view").innerHTML=`<div id="panel-quality" role="tabpanel" aria-labelledby="tab-quality">
  <section class="panel">
    <div class="row"><h2 class="grow m0">Detection quality</h2><button type="button" data-act="refresh">Refresh</button></div>
    <p><small id="dq-target"></small></p>
    <div class="wrap"><table><thead><tr><th>Rule</th><th>Log source</th><th>Alerts</th><th>Labeled</th><th>Coverage</th><th>False-positive range</th><th>Tuning</th></tr></thead><tbody id="dq"></tbody></table></div>
  </section>
  <section class="panel">
    <h2>SOC visibility</h2>
    <div class="cards" id="vis"></div>
  </section>${canSeeExec()?`
  <section class="panel" id="exec">
    <div class="print-only"><b>${esc(ME.tenant)}</b> · Executive summary, last 30 days · Printed <span id="exec-printed"></span></div>
    <div class="row noprint"><h2 class="grow m0">Executive summary <small>last 30 days</small></h2><button type="button" data-act="exec-print">Print</button></div>
    <div id="exec-body"></div>
  </section>`:""}</div>`;
}

// The executive report is for viewer and hospital_admin only (the API returns 403 to other roles).
function canSeeExec(){return !!ME&&["viewer","hospital_admin"].includes(ME.role)}

async function refreshQuality(){
  // The API gives the executive report to viewer and hospital_admin only. Asking as l2 would only return a 403.
  const canExec=canSeeExec();
  const [dq,vis,ex]=await Promise.all([get("/api/detection-quality"),get("/api/soc-visibility"),canExec?get("/api/executive-summary"):null]);
  if(!$("#dq"))return;
  if(dq.ok){
    $("#dq-target").textContent=dq.data.fp_target==null?"No false-positive target is set yet, so tuning is not judged.":`False-positive target ${pct(dq.data.fp_target)}. A group needs ${pct(dq.data.min_label_coverage)} of its alerts labeled and ${dq.data.min_labeled_sample} verdicts before it is judged.`;
    $("#dq").innerHTML=dq.data.rules.length?dq.data.rules.map(r=>{
      const cov=Math.max(0,Math.min(100,Math.round((r.label_coverage||0)*100)));
      const reasons=r.eligibility_reasons?.length?`<ul class="reason-list">${r.eligibility_reasons.map(x=>`<li>${esc(x)}</li>`).join("")}</ul>`:"";
      return `<tr><td>${esc(r.rule_id)}</td><td>${esc(r.log_source||"-")}</td>
      <td>${esc(r.total_alerts)}</td><td>${esc(r.labeled_alerts)}</td>
      <td><div class="cov-wrap"><progress class="cov-progress" max="100" value="${cov}" aria-label="Label coverage ${cov}%"></progress><span>${pct(r.label_coverage)}</span></div></td>
      <td>${pct(r.fp_min)} to ${pct(r.fp_max)}</td>
      <td><span class="state ${r.eligible_for_tuning?"pass":""}">${r.eligible_for_tuning?"eligible":"not yet"}</span> <small>${esc(r.fp_target_status)}</small>${reasons}</td></tr>`;
    }).join(""):
      `<tr><td colspan="7"><small>No alerts yet.</small></td></tr>`;
  }else $("#dq").innerHTML=`<tr><td colspan="7"><small>${esc(errOf(dq))}</small></td></tr>`;
  if(vis.ok){
    const v=vis.data;
    const cards=[
      ["Assets",v.total_assets,"Inventoried devices in this hospital"],
      ["EDR coverage",pct(v.edr_coverage),"Share of non-medical assets with EDR"],
      ["Agentless medical",v.agentless_medical_assets,"Clinical equipment monitored without an agent"],
      ["Unknown or unmanaged",v.unknown_or_unmanaged_assets,"Assets lacking active monitoring"],
      ["Refused requests",v.cross_tenant_or_unauthorized_attempts,"Blocked cross-tenant or unauthorized API calls"],
    ];
    $("#vis").innerHTML=cards.map(c=>cardHtml(c[0],c[1],c[2])).join("");
  }else $("#vis").innerHTML=`<div class="card"><b>No data</b><span>${esc(errOf(vis))}</span></div>`;
  const execBody=$("#exec-body");
  if(!execBody)return;
  if(!ex){
    execBody.innerHTML="";
  }else if(ex.ok){
    const d=ex.data;
    execBody.innerHTML=`<div class="card light ${esc(d.overall.status)}"><b class="state ${esc(d.overall.status)}">${esc(d.overall.status)}</b><span>${esc(d.overall.summary)}</span></div>
      <div class="cards">${d.sections.map(s=>`<div class="card light ${esc(s.status)} minmax-220-320">
        <b class="state ${esc(s.status)}">${esc(s.status)} · ${esc(s.title)}</b><span>${esc(s.headline)}</span><p><small>${esc(s.explanation)}</small></p></div>`).join("")}</div>`;
  }else if(ex.status===403){
    // Tier gate: the hospital's service tier does not include the report. Say so plainly, with the server's reason.
    execBody.innerHTML=`<div class="card light"><b>Not included in this service tier</b><span>${esc(errOf(ex))}</span></div>`;
  }else execBody.innerHTML=`<p><small>${esc(errOf(ex))}</small></p>`;
}

if(readToken()){TOKEN=readToken();start()}
