// Advanced-tier CISO & Hospital Executive Console (read-only telemetry & board posture; zero PHI).
let CISO_STATE={view:"overview",lens:"ciso",days:30,selectedPillar:null,data:null};

// Each audience opens on the view it reads first. The data is the same for all; the emphasis is not.
const CISO_LENSES={
  ciso:{label:"CISO / InfoSec Head",view:"overview"},
  medical:{label:"Medical Director (IEC 80001)",view:"clinical"},
  board:{label:"Hospital CEO / Board",view:"compliance"},
};

function mountCiso(){
  $("#view").innerHTML=`<div id="panel-ciso" role="tabpanel" aria-labelledby="tab-ciso">
    <section class="panel ciso-hero">
      <div class="row ciso-hero-top">
        <div class="ciso-hero-title">
          <div class="row m0">
            <h2 class="m0" id="ciso-hospital">${esc(ME.tenant)}</h2>
            <span class="badge ciso-tier-badge" id="ciso-tier-badge">CHECKING TIER</span>
            <span class="badge" id="ciso-ret-badge">Retention -</span>
          </div>
          <small id="ciso-subtitle">Board &amp; CISO Security Posture · Telemetry &amp; counts only (zero PHI)</small>
        </div>
        <div class="row m0 ciso-controls noprint">
          <label class="m0">Lens
            <select id="ciso-lens">
              <option value="ciso">CISO / InfoSec Head</option>
              <option value="medical">Medical Director (IEC 80001)</option>
              <option value="board">Hospital CEO / Board</option>
            </select>
          </label>
          <label class="m0">Window
            <select id="ciso-window">
              <option value="7">Last 7 days</option>
              <option value="30" selected>Last 30 days</option>
              <option value="90">Last 90 days</option>
            </select>
          </label>
          <button type="button" id="ciso-brief-btn">Board Brief</button>
          <button type="button" data-act="refresh">Refresh</button>
        </div>
      </div>
    </section>

    <div id="ciso-tier-gate" class="hidden"></div>

    <div id="ciso-summary-strip" class="ciso-summary-grid">
      <section class="panel ciso-posture-card" id="ciso-posture-card"></section>
      <div class="ciso-kpi-grid" id="ciso-kpi-grid"></div>
    </div>

    <nav class="row ciso-subnav noprint" role="tablist" aria-label="CISO dashboard views">
      <button type="button" role="tab" id="ciso-tab-overview" aria-controls="ciso-view-overview" aria-selected="true" tabindex="0" data-ciso-view="overview">1. Board Posture &amp; Escalations</button>
      <button type="button" role="tab" id="ciso-tab-clinical" aria-controls="ciso-view-clinical" aria-selected="false" tabindex="-1" data-ciso-view="clinical">2. Clinical &amp; Asset Risk (IEC 80001)</button>
      <button type="button" role="tab" id="ciso-tab-compliance" aria-controls="ciso-view-compliance" aria-selected="false" tabindex="-1" data-ciso-view="compliance">3. Regulatory &amp; Vendor Governance</button>
      <button type="button" role="tab" id="ciso-tab-roi" aria-controls="ciso-view-roi" aria-selected="false" tabindex="-1" data-ciso-view="roi">4. Detection Quality &amp; Gates</button>
    </nav>

    <div id="ciso-body"></div>
  </div>`;
  wireCisoEvents();
}

function wireCisoEvents(){
  const root=$("#panel-ciso");
  if(!root)return;
  root.addEventListener("click",e=>{
    const tab=e.target.closest("[data-ciso-view]");
    if(tab){setCisoView(tab.dataset.cisoView);return}
    const jump=e.target.closest("[data-ciso-jump]");
    if(jump){setCisoView(jump.dataset.cisoJump);$("#ciso-body")?.scrollIntoView({block:"start"});return}
    const pillar=e.target.closest("[data-ciso-pillar]");
    if(pillar){
      CISO_STATE.selectedPillar=CISO_STATE.selectedPillar===pillar.dataset.cisoPillar?null:pillar.dataset.cisoPillar;
      renderCisoPillarDetail();
      return;
    }
    if(e.target.id==="ciso-brief-btn"){openCisoBrief();return}
  });
  root.addEventListener("keydown",e=>{
    const tabs=[...root.querySelectorAll("[data-ciso-view]")];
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
    setCisoView(tabs[next].dataset.cisoView);
  });
  root.addEventListener("change",e=>{
    if(e.target.id==="ciso-lens"){
      CISO_STATE.lens=e.target.value;
      setCisoView(CISO_LENSES[CISO_STATE.lens].view);
      renderCiso();
    }
    if(e.target.id==="ciso-window"){CISO_STATE.days=Number(e.target.value)||30;renderCiso()}
  });
}

function setCisoView(view){
  CISO_STATE.view=view;
  document.querySelectorAll("#panel-ciso [data-ciso-view]").forEach(b=>{
    const on=b.dataset.cisoView===view;
    b.setAttribute("aria-selected",String(on));
    b.setAttribute("tabindex",on?"0":"-1");
  });
  renderCisoBody();
}

async function refreshCiso(){
  if(!$("#panel-ciso"))return;
  const tierRes=await get("/api/service-tier");
  if(!$("#panel-ciso"))return;
  const tierData=tierRes.ok?tierRes.data:null;
  const hasExec=!!(tierData&&Array.isArray(tierData.features)&&tierData.features.includes("executive_summary"));
  const isAdmin=ME&&ME.role==="hospital_admin";

  const [exec,metrics,vis,dq,gates,assets,alerts,sla,sources,jobs,grants,flow]=await Promise.all([
    hasExec?get("/api/executive-summary"):null,
    get("/api/metrics"),
    get("/api/soc-visibility"),
    get("/api/detection-quality"),
    get("/api/exit-criteria"),
    get("/api/assets"),
    get("/api/alerts"),
    get("/api/cert-in/sla"),
    get("/api/log-sources"),
    get("/api/response-jobs?limit=200"),
    isAdmin?get("/api/break-glass/grants"):null,
    isAdmin?get("/api/data-flow"):null,
  ]);
  if(!$("#panel-ciso"))return;
  CISO_STATE.data={
    tier:tierData,hasExec,
    exec:exec&&exec.ok?exec.data:null,
    execErr:exec&&!exec.ok?errOf(exec):"",
    metrics:metrics.ok?metrics.data:null,
    vis:vis.ok?vis.data:null,
    dq:dq.ok?dq.data:null,
    gates:gates.ok?gates.data:null,
    assets:assets.ok?assets.data:[],
    alerts:alerts.ok?alerts.data:[],
    sla:sla.ok?sla.data:{counts:{overdue:0,due_soon:0,on_track:0,reported_on_time:0,reported_late:0},overdue:[],due_soon:[]},
    sources:sources.ok?sources.data:[],
    jobs:jobs.ok?(jobs.data.jobs||[]):[],
    grants:grants&&grants.ok?(grants.data.grants||[]):null,
    flow:flow&&flow.ok?flow.data:null,
  };
  renderCiso();
}

function cisoTimeCutoff(){
  return Date.now()-CISO_STATE.days*86400000;
}

function parseAlertTs(a){
  const raw=a.created||a.detected_at||a.event_ts;
  if(!raw)return 0;
  const normalized=String(raw).includes("T")?String(raw):String(raw).replace(" ","T")+"Z";
  const ms=Date.parse(normalized);
  return Number.isNaN(ms)?0:ms;
}

function renderCiso(){
  const d=CISO_STATE.data;if(!d||!$("#panel-ciso"))return;
  const tierName=d.tier?.service_tier||"unknown";
  const retDays=d.tier?.retention_days;
  const badge=$("#ciso-tier-badge");
  badge.textContent=tierName.toUpperCase()+" TIER";
  badge.className="badge ciso-tier-badge "+(d.hasExec?"reported":"due");
  $("#ciso-ret-badge").textContent=retDays!=null?`Retention: ${retDays} days`:"Retention -";
  $("#ciso-subtitle").textContent=d.hasExec
    ?"Board & CISO Security Posture · Automated containment + IEC 80001 medical guardrails active · Zero PHI"
    :"Hospital Security Posture · Upgrade to Advanced tier to unlock board executive report & automated containment";

  const gate=$("#ciso-tier-gate");
  if(!d.hasExec){
    gate.classList.remove("hidden");
    gate.innerHTML=`<section class="panel ciso-gate-banner">
      <div class="row m0"><b class="state AMBER">Advanced tier required for full CISO Executive Report</b>
        <small>Current plan: <b>${esc(tierName)}</b> · Only the vendor admin can change a hospital's service tier.</small></div>
      <p class="mt8 m0"><small>Essential tier includes detection, triage, read-only triage snapshots, and live asset/CERT-In visibility shown below. Advanced tier unlocks automated containment, medical-device egress blocks, and the monthly RED/AMBER/GREEN board assurance report.</small></p>
    </section>`;
  }else{
    gate.classList.add("hidden");gate.innerHTML="";
  }

  renderCisoPostureAndKpis(d);
  renderCisoBody();
}

function renderCisoPostureAndKpis(d){
  const ex=d.exec, vis=d.vis, slaCounts=d.sla?.counts||{};
  const pendingJobs=d.jobs.filter(j=>j.status==="pending_approval").length;
  const medEgressJobs=d.jobs.filter(j=>j.action_type==="medical_device_block_egress").length;
  const medicalCount=vis?vis.agentless_medical_assets:d.assets.filter(a=>MEDICAL.includes(a.asset_class)||a.monitoring_mode==="agentless_medical").length;
  const blindSpots=vis?vis.unknown_or_unmanaged_assets:0;
  const overdueN=slaCounts.overdue||0, dueSoonN=slaCounts.due_soon||0;

  // Overall posture card
  const overallStatus=ex?ex.overall.status:"AMBER";
  let countsText="Board summary gated on Advanced tier";
  let headline=ex?ex.overall.summary:"Live telemetry summary from hospital inventory, alerts, and CERT-In SLA.";
  if(ex){
    const g=ex.sections.filter(s=>s.status==="GREEN").length;
    const a=ex.sections.filter(s=>s.status==="AMBER").length;
    const r=ex.sections.filter(s=>s.status==="RED").length;
    countsText=`${g} Green · ${a} Amber · ${r} Red`;
  }
  // Priorities for the chosen audience. Each item jumps to the view that explains it.
  const onTimeN=slaCounts.reported_on_time||0, lateN=slaCounts.reported_late||0;
  const focus={
    ciso:[
      [`${pendingJobs} containment approval(s) waiting`,"overview"],
      [`${blindSpots} unmanaged or unknown device(s)`,"clinical"],
      [`${overdueN} CERT-In report(s) overdue, ${dueSoonN} due soon`,"compliance"],
    ],
    medical:[
      [`${medicalCount} clinical device(s) under agentless IEC 80001 monitoring`,"clinical"],
      [`${medEgressJobs} safe egress block(s); 0 host isolations permitted`,"clinical"],
      ["Vendor access and pipeline integrity","compliance"],
    ],
    board:[
      [`Overall posture: ${overallStatus}`,"overview"],
      [`${onTimeN} CERT-In incident(s) filed on time, ${lateN} late`,"compliance"],
      ["Detection quality and readiness gates","roi"],
    ],
  }[CISO_STATE.lens];
  const lensLabel=CISO_LENSES[CISO_STATE.lens].label;

  $("#ciso-posture-card").innerHTML=`
    <div class="row m0">
      <span class="ciso-eyebrow">Overall Hospital Posture</span>
      <span class="badge ciso-light-pill ${esc(overallStatus)} ml-auto">${esc(overallStatus)}</span>
    </div>
    <div class="ciso-posture-score">${esc(countsText)}</div>
    <p class="m0">${esc(headline)}</p>
    <div class="ciso-lens-callout"><small>Priorities for ${esc(lensLabel)}</small>
      <ul class="ciso-focus">${focus.map(([text,view])=>`<li><button type="button" data-ciso-jump="${esc(view)}">${esc(text)}</button></li>`).join("")}</ul>
    </div>`;

  // 4 Executive KPI tiles
  const speedSec=ex?.sections?.find(s=>s.id==="detection_response_time")?.figures;
  const slaSec=ex?.sections?.find(s=>s.id==="sla_compliance")?.figures;
  const mttdVal=speedSec?.mttd_minutes!=null?`${speedSec.mttd_minutes} m`:"-";
  const mttrVal=speedSec?.mttr_hours!=null?`${speedSec.mttr_hours} h`:"-";
  const slaPct=slaSec?.compliance_percent!=null?`${slaSec.compliance_percent}%`:"-";
  const slaSub=slaSec?(slaSec.judged?`${slaSec.met_sla} of ${slaSec.judged} judged on time`:"No critical/high alerts judged"):(ex?"-":"Advanced tier report");

  const reportedOk=slaCounts.reported_on_time||0, reportedLate=slaCounts.reported_late||0;
  const reportedTot=reportedOk+reportedLate;
  const certPct=reportedTot?Math.round((reportedOk/reportedTot)*100)+"%":"-";
  const certSub=`${reportedOk}/${reportedTot} on time · ${overdueN} overdue, ${dueSoonN} due soon`;

  const cards=[
    ["MTTD / MTTR",`${mttdVal} / ${mttrVal}`,"Targets <= 15 m detect · <= 4 h respond",speedSec?"":"muted"],
    ["Critical & High SLA",slaPct,slaSub,slaSec?.compliance_percent>=95?"GREEN":(slaSec?.compliance_percent>=80?"AMBER":"")],
    ["CERT-In 6h SLA",certPct,certSub,overdueN>0?"RED":(dueSoonN>0?"AMBER":"GREEN")],
    ["Clinical Safety (IEC 80001)",`${medicalCount} devices`,`Agentless medical · ${medEgressJobs} egress action(s) · 0 host blocks`,medicalCount>0?"GREEN":""],
  ];
  $("#ciso-kpi-grid").innerHTML=cards.map(c=>`
    <div class="card ciso-kpi${c[3]?" light "+esc(c[3]):""}">
      <span>${esc(c[0])}</span>
      <b class="${c[3]?"state "+esc(c[3]):""}">${esc(c[1])}</b>
      <small class="card-help">${esc(c[2])}</small>
    </div>`).join("");
}

function renderCisoBody(){
  const body=$("#ciso-body"), d=CISO_STATE.data;
  if(!body||!d)return;
  if(CISO_STATE.view==="overview")body.innerHTML=renderCisoOverview(d);
  else if(CISO_STATE.view==="clinical")body.innerHTML=renderCisoClinical(d);
  else if(CISO_STATE.view==="compliance")body.innerHTML=renderCisoCompliance(d);
  else body.innerHTML=renderCisoRoi(d);
  if(CISO_STATE.view==="overview")renderCisoPillarDetail();
}

function renderCisoOverview(d){
  const ex=d.exec;
  const pillarsHtml=ex?`
    <section class="panel" id="ciso-view-overview" role="tabpanel" aria-labelledby="ciso-tab-overview">
      <div class="row">
        <div class="grow">
          <h3 class="m0">Six Executive Assurance Pillars <small>(30-day rolling evaluation)</small></h3>
          <small>Deterministic traffic-light thresholds — click any pillar to inspect its figures and threshold rule.</small>
        </div>
      </div>
      <div class="ciso-pillars-grid">${ex.sections.map(s=>`
        <button type="button" class="ciso-pillar-btn${CISO_STATE.selectedPillar===s.id?" selected":""}" data-ciso-pillar="${esc(s.id)}">
          <div class="row m0"><span class="ciso-pillar-title">${esc(s.title)}</span><span class="badge ciso-light-pill ${esc(s.status)} ml-auto">${esc(s.status)}</span></div>
          <div class="ciso-pillar-headline">${esc(s.headline)}</div>
        </button>`).join("")}</div>
      <div id="ciso-pillar-detail" class="ciso-pillar-detail hidden"></div>
    </section>`:`<section class="panel" id="ciso-view-overview" role="tabpanel" aria-labelledby="ciso-tab-overview">
      <h3 class="m0">Assurance Pillars</h3>
      <p><small>${esc(d.execErr||"The six-pillar board report unlocks on the Advanced or Enterprise service tier.")}</small></p>
    </section>`;

  // Trend chart + Authority Attention Queue
  const chartHtml=renderCisoTrendChart(d);
  const escHtml=renderCisoEscalations(d);
  return `${pillarsHtml}<div class="ciso-two-col">${chartHtml}${escHtml}</div>`;
}

function renderCisoPillarDetail(){
  const box=$("#ciso-pillar-detail"), ex=CISO_STATE.data?.exec;
  if(!box||!ex)return;
  document.querySelectorAll("[data-ciso-pillar]").forEach(b=>b.classList.toggle("selected",b.dataset.cisoPillar===CISO_STATE.selectedPillar));
  const sec=ex.sections.find(s=>s.id===CISO_STATE.selectedPillar);
  if(!sec){box.classList.add("hidden");box.innerHTML="";return}
  const figs=Object.entries(sec.figures||{}).map(([k,v])=>`<span class="badge">${esc(k.replace(/_/g," "))}: <b>${esc(v==null?"-":v)}</b></span>`).join(" ");
  box.classList.remove("hidden");
  box.innerHTML=`<div class="row m0"><b>${esc(sec.title)} (${esc(sec.status)})</b><small class="ml-auto">${esc(ex.methodology?.privacy||"")}</small></div>
    <p class="mt8 m0">${esc(sec.explanation)}</p>
    <div class="row mt8 m0">${figs}</div>`;
}

function renderCisoTrendChart(d){
  const days=CISO_STATE.days, now=Date.now(), cutoff=cisoTimeCutoff();
  const buckets=[];
  if(days<=7){
    for(let i=6;i>=0;i--){
      const start=now-(i+1)*86400000, end=now-i*86400000;
      const lbl=new Date(end).toLocaleDateString(undefined,{weekday:"short"});
      buckets.push({label:lbl,start,end,alerts:0,contained:0,fp:0});
    }
  }else if(days<=30){
    for(let i=3;i>=0;i--){
      const start=now-(i+1)*7*86400000, end=now-i*7*86400000;
      buckets.push({label:`W${4-i}`,start,end,alerts:0,contained:0,fp:0});
    }
  }else{
    for(let i=2;i>=0;i--){
      const start=now-(i+1)*30*86400000, end=now-i*30*86400000;
      buckets.push({label:`P${3-i}`,start,end,alerts:0,contained:0,fp:0});
    }
  }
  const recentAlerts=d.alerts.filter(a=>parseAlertTs(a)>=cutoff);
  recentAlerts.forEach(a=>{
    const ts=parseAlertTs(a);
    const b=buckets.find(x=>ts>=x.start&&ts<=x.end)||buckets[buckets.length-1];
    if(!b)return;
    b.alerts++;
    if(a.verdict==="false_positive")b.fp++;
  });
  d.jobs.filter(j=>["succeeded","queued","running"].includes(j.status)).forEach(j=>{
    const raw=j.created_at||j.approved_at;
    const ts=raw?Date.parse(String(raw).includes("T")?raw:String(raw).replace(" ","T")+"Z"):0;
    if(ts<cutoff)return;
    const b=buckets.find(x=>ts>=x.start&&ts<=x.end)||buckets[buckets.length-1];
    if(b)b.contained++;
  });

  const maxVal=Math.max(4,...buckets.map(b=>Math.max(b.alerts,b.contained,b.fp)));
  const w=520, h=180, padL=32, padB=24, plotW=w-padL-12, plotH=h-padB-14;
  const gW=plotW/buckets.length, barW=Math.min(18,(gW-16)/3);
  const grid=[0,0.5,1].map(f=>{
    const y=(14+plotH*(1-f)).toFixed(1), val=Math.round(maxVal*f);
    return `<line x1="${padL}" y1="${y}" x2="${w-8}" y2="${y}" class="ciso-svg-grid"></line>
      <text x="${padL-6}" y="${Number(y)+4}" text-anchor="end" class="ciso-svg-txt">${val}</text>`;
  }).join("");
  const bars=buckets.map((b,i)=>{
    const gx=padL+i*gW+(gW-barW*3-6)/2;
    const parts=[[b.alerts,"ciso-bar-alert"],[b.contained,"ciso-bar-contain"],[b.fp,"ciso-bar-fp"]];
    return parts.map(([v,cls],j)=>{
      const bh=v>0?Math.max(3,(v/maxVal)*plotH):1.5;
      const x=(gx+j*(barW+3)).toFixed(1), y=(14+plotH-bh).toFixed(1);
      return `<rect x="${x}" y="${y}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="2" class="${cls}"><title>${esc(b.label)}: ${v}</title></rect>`;
    }).join("")+`<text x="${(padL+i*gW+gW/2).toFixed(1)}" y="${h-6}" text-anchor="middle" class="ciso-svg-txt">${esc(b.label)}</text>`;
  }).join("");

  return `<section class="panel">
    <div class="row">
      <div class="grow"><h3 class="m0">Detection &amp; Containment Trend (${days}d)</h3><small>${recentAlerts.length} alert(s) observed in window</small></div>
      <div class="ciso-legend"><span class="ciso-dot-a">Alerts</span><span class="ciso-dot-c">Contained</span><span class="ciso-dot-f">False pos.</span></div>
    </div>
    <div class="wrap"><svg viewBox="0 0 ${w} ${h}" class="ciso-svg-chart" role="img" aria-label="Detection and containment trend chart">${grid}${bars}</svg></div>
  </section>`;
}

function renderCisoEscalations(d){
  const items=[];
  (d.sla.overdue||[]).forEach(x=>{
    items.push({tone:"RED",tag:"CERT-In Overdue",meta:formatDuration(x.minutes_remaining||0)+" past deadline",
      text:`Alert #${x.alert_id??x.id} · ${x.rule} (${x.threat_category||"reportable"})`});
  });
  (d.sla.due_soon||[]).forEach(x=>{
    items.push({tone:"AMBER",tag:"CERT-In 6h Deadline",meta:"Due in "+formatDuration(x.minutes_remaining||0),
      text:`Alert #${x.alert_id??x.id} · ${x.rule} (${x.threat_category||"reportable"})`});
  });
  d.jobs.filter(j=>j.status==="pending_approval").forEach(j=>{
    items.push({tone:"AMBER",tag:"Maker-Checker Approval",meta:"2nd approver needed",
      text:`Job #${j.job_id}: ${j.action_type} for Alert #${j.alert_id}`});
  });
  if(d.grants){
    d.grants.filter(g=>g.state==="pending").forEach(g=>{
      items.push({tone:"AMBER",tag:"Vendor Break-Glass",meta:`Scope ${g.scope}`,
        text:`Ticket ${g.ticket_id} awaiting hospital admin approval`});
    });
  }
  const listHtml=items.length?items.slice(0,6).map(it=>`
    <div class="ciso-esc-item">
      <div class="row m0"><b class="state ${esc(it.tone)}">${esc(it.tag)}</b><small class="ml-auto">${esc(it.meta)}</small></div>
      <div class="mt8">${esc(it.text)}</div>
    </div>`).join(""):`<p><small>All clear — no pending containment approvals, break-glass requests, or urgent CERT-In deadlines.</small></p>`;
  return `<section class="panel">
    <div class="row"><h3 class="m0 grow">Items Requiring Authority Attention</h3><span class="badge">${items.length} open</span></div>
    <div class="ciso-esc-list">${listHtml}</div>
  </section>`;
}

function renderCisoClinical(d){
  const medAssets=d.assets.filter(a=>MEDICAL.includes(a.asset_class)||a.monitoring_mode==="agentless_medical");
  const modCounts={};
  medAssets.forEach(a=>{modCounts[a.asset_class]=(modCounts[a.asset_class]||0)+1});
  const modText=Object.keys(modCounts).length
    ?Object.entries(modCounts).map(([k,v])=>`${k} (${v})`).join(", ")
    :"No medical modalities inventoried yet.";
  const medJobs=d.jobs.filter(j=>j.action_type==="medical_device_block_egress").length;
  const unknownHosts=d.vis?.unknown_hosts_seen??0;

  // Group assets by department
  const depts={};
  d.assets.forEach(a=>{
    const key=a.department&&a.department.trim()?a.department.trim():"Unassigned";
    if(!depts[key])depts[key]={total:0,edr:0,med:0,unmanaged:0,highCrit:0};
    depts[key].total++;
    if(a.monitoring_mode==="edr_managed")depts[key].edr++;
    else if(a.monitoring_mode==="agentless_medical")depts[key].med++;
    else if(a.monitoring_mode==="unmanaged")depts[key].unmanaged++;
    if(a.criticality==="critical"||a.criticality==="high")depts[key].highCrit++;
  });
  const deptRows=Object.entries(depts).sort((a,b)=>b[1].total-a[1].total).map(([name,s])=>{
    const cov=s.total?Math.round(((s.total-s.unmanaged)/s.total)*100):0;
    const modeParts=[];
    if(s.med)modeParts.push(`${s.med} agentless medical`);
    if(s.edr)modeParts.push(`${s.edr} EDR`);
    if(s.unmanaged)modeParts.push(`${s.unmanaged} unmanaged`);
    return `<tr><td><b>${esc(name)}</b></td><td>${s.total}</td><td>${esc(modeParts.join(" · ")||"other")}</td>
      <td class="state ${cov>=90?"pass":(cov>=75?"warn":"fail")}">${cov}%</td><td>${s.highCrit}</td>
      <td>${s.med?"Egress-only (IEC 80001)":"Standard containment"}</td></tr>`;
  }).join("")||`<tr><td colspan="6"><small>No assets inventoried yet.</small></td></tr>`;

  return `<div id="ciso-view-clinical" role="tabpanel" aria-labelledby="ciso-tab-clinical" class="ciso-two-col">
    <section class="panel">
      <div class="row"><h3 class="m0 grow">Clinical Equipment Safety (IEC 80001)</h3><span class="badge reported">Guardrail Active</span></div>
      <p><small>Medical devices are monitored without agents via Suricata IDS. Host isolation and account disablement are hard-blocked on clinical equipment; only network egress filtering is allowed.</small></p>
      <div class="cards">
        ${cardHtml("Agentless medical",medAssets.length,"Clinical devices protected without agents")}
        ${cardHtml("Egress blocks",medJobs,"Medical-safe network egress actions")}
        ${cardHtml("Unknown hosts",unknownHosts,"Event hosts missing from inventory")}
      </div>
      <p class="m0"><small><b>Modalities:</b> ${esc(modText)}</small></p>
    </section>
    <section class="panel">
      <h3 class="m0">Department Coverage &amp; Criticality</h3>
      <small>Grouped from hospital asset inventory (${d.assets.length} total assets)</small>
      <div class="wrap mt8"><table>
        <thead><tr><th>Department</th><th>Assets</th><th>Monitoring</th><th>Monitored</th><th>High/Crit</th><th>Guardrail</th></tr></thead>
        <tbody>${deptRows}</tbody>
      </table></div>
    </section>
  </div>`;
}

function renderCisoCompliance(d){
  const c=d.sla.counts||{};
  const retDays=d.tier?.retention_days;
  const reportable=d.alerts.filter(a=>a.cert_in_reportable);
  const certRows=reportable.slice(0,25).map(a=>{
    const cs=certState(a);
    return `<tr><td>#${esc(a.id)}</td><td>${esc(a.threat_category||a.rule)}</td>
      <td><span class="badge ${esc(cs.cls)}">${esc(cs.text)}</span></td>
      <td><code>${esc(a.cert_in_reference_id||"Pending")}</code></td></tr>`;
  }).join("")||`<tr><td colspan="4"><small>No CERT-In reportable alerts recorded.</small></td></tr>`;

  const refused=d.vis?.cross_tenant_or_unauthorized_attempts??0;
  let vendorBody="";
  if(d.grants){
    const grantRows=d.grants.slice(0,15).map(g=>`<tr><td><code>${esc(g.ticket_id)}</code></td><td><code>${esc(g.scope)}</code></td>
      <td class="state ${esc(g.state)}">${esc(g.state)}</td><td>${g.reviewed_at?"Reviewed":"Pending review"}</td></tr>`).join("")
      ||`<tr><td colspan="4"><small>No vendor break-glass grants requested.</small></td></tr>`;
    const driftCount=d.flow?d.flow.sources.filter(s=>s.ntp_in_sync===false).length:0;
    const flowLine=d.flow?`${d.flow.accepted_24h} accepted / ${d.flow.rejected_24h} rejected in 24 h · ${driftCount?driftCount+" source(s) with NTP drift":"clocks in sync"}`:"Data flow unavailable";
    vendorBody=`<div class="wrap"><table><thead><tr><th>Ticket</th><th>Scope</th><th>State</th><th>Audit</th></tr></thead><tbody>${grantRows}</tbody></table></div>
      <div class="ciso-esc-item mt8"><b>Log Pipeline &amp; Clock Integrity</b><br><small>${esc(flowLine)}</small></div>`;
  }else{
    const srcRows=d.sources.map(s=>`<tr><td>${esc(s.name)}</td><td>${esc(s.kind)}</td>
      <td class="state ${s.disabled_at?"revoked":"active"}">${s.disabled_at?"disabled":"active"}</td></tr>`).join("")
      ||`<tr><td colspan="3"><small>No log sources configured.</small></td></tr>`;
    vendorBody=`<p><small>Detailed break-glass grant &amp; audit trail rows are restricted to hospital admins. Configured log sources:</small></p>
      <div class="wrap"><table><thead><tr><th>Log source</th><th>Kind</th><th>Status</th></tr></thead><tbody>${srcRows}</tbody></table></div>`;
  }

  return `<div id="ciso-view-compliance" role="tabpanel" aria-labelledby="ciso-tab-compliance" class="ciso-two-col">
    <section class="panel">
      <div class="row"><h3 class="m0 grow">CERT-In 6-Hour SLA &amp; Retention</h3><span class="badge ${c.overdue?"overdue":"reported"}">${c.overdue?c.overdue+" overdue":"Compliant"}</span></div>
      <div class="cards">
        ${cardHtml("Reported on time",c.reported_on_time||0,"Filed within 6h deadline")}
        ${cardHtml("Due / Overdue",`${c.due_soon||0} / ${c.overdue||0}`,"Active reportable alerts")}
        ${cardHtml("Retention",retDays!=null?retDays+" d":"-","CERT-In minimum is 180 d")}
      </div>
      <div class="wrap"><table><thead><tr><th>Alert</th><th>Category</th><th>Deadline</th><th>CERT-In Ref</th></tr></thead><tbody>${certRows}</tbody></table></div>
    </section>
    <section class="panel">
      <div class="row"><h3 class="m0 grow">Vendor Zero-Trust &amp; Pipeline Integrity</h3><span class="badge">${refused} refused attempts</span></div>
      <p><small>Vendors have zero standing access to hospital data. All cross-tenant or unauthorized API requests are refused and logged.</small></p>
      ${vendorBody}
    </section>
  </div>`;
}

function renderCisoRoi(d){
  const gatesHtml=d.gates?.gates?.length
    ?d.gates.gates.map(x=>`<div class="card gate"><b class="state ${esc(x.status)}">${esc(x.name)}</b><span>${esc(x.status.replace("_"," "))}: ${esc(x.detail)}</span></div>`).join("")
    :`<div class="card"><b>No gate data</b><span>Exit criteria unavailable</span></div>`;
  const dq=d.dq;
  const dqRows=dq?.rules?.length?dq.rules.map(r=>{
    const cov=Math.max(0,Math.min(100,Math.round((r.label_coverage||0)*100)));
    return `<tr><td><code>${esc(r.rule_id)}</code></td><td>${esc(r.log_source||"-")}</td><td>${esc(r.total_alerts)}</td>
      <td><div class="cov-wrap"><progress class="cov-progress" max="100" value="${cov}" aria-label="Label coverage ${cov}%"></progress><span>${pct(r.label_coverage)}</span></div></td>
      <td>${pct(r.fp_min)} to ${pct(r.fp_max)}</td>
      <td class="state ${r.eligible_for_tuning?"pass":""}">${esc(r.fp_target_status)}</td></tr>`;
  }).join(""):`<tr><td colspan="6"><small>No rule quality metrics yet.</small></td></tr>`;
  const targetNote=dq?(dq.fp_target==null?"No false-positive target set yet.":`False-positive ceiling: ${pct(dq.fp_target)} (needs >= ${pct(dq.min_label_coverage)} coverage and ${dq.min_labeled_sample} labeled verdicts).`):"";

  return `<div id="ciso-view-roi" role="tabpanel" aria-labelledby="ciso-tab-roi">
    <section class="panel">
      <h3 class="m0">SOC Operational Readiness Gates</h3>
      <div class="cards mt8">${gatesHtml}</div>
    </section>
    <section class="panel">
      <h3 class="m0">Detection Rule Efficacy &amp; Label Coverage</h3>
      <p class="mt8 m0"><small>${esc(targetNote)}</small></p>
      <div class="wrap mt8"><table>
        <thead><tr><th>Rule</th><th>Log source</th><th>Alerts</th><th>Label coverage</th><th>FP range</th><th>Target status</th></tr></thead>
        <tbody>${dqRows}</tbody>
      </table></div>
    </section>
  </div>`;
}

function openCisoBrief(){
  const d=CISO_STATE.data, dlg=$("#dlg-ciso-brief"), out=$("#dlg-ciso-body");
  if(!dlg||!out||!d)return;
  const ex=d.exec, c=d.sla.counts||{};
  const pillars=ex?ex.sections.map(s=>`<li><b>${esc(s.title)} (${esc(s.status)}):</b> ${esc(s.headline)} — ${esc(s.explanation)}</li>`).join("")
    :"<li>Executive six-pillar report requires Advanced or Enterprise service tier.</li>";
  out.innerHTML=`<p class="m0"><b>${esc(ME.tenant)}</b> · Tier: <b>${esc(d.tier?.service_tier||"-")}</b> · Retention: <b>${esc(d.tier?.retention_days||"-")} days</b></p>
    <p class="mt8 m0">${esc(ex?ex.overall.summary:"Summary generated from live telemetry.")}</p>
    <ul class="ciso-brief-list">${pillars}</ul>
    <p class="mt8 m0"><small>CERT-In: ${c.reported_on_time||0} reported on time, ${c.overdue||0} overdue, ${c.due_soon||0} due soon · Medical devices protected (agentless): ${d.vis?.agentless_medical_assets??0}.</small></p>`;
  dlg.showModal();
}
