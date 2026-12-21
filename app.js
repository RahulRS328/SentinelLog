"use strict";
const byId = id => document.getElementById(id);
function item(tag, text, cls="") {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}
const guidance = {
  ...windowsGuidance,
  SL01:"Check for stale credentials and confirm the source with the account owner.",
  SL02:"Review the targeted accounts for successful sessions and check whether the address is a shared gateway.",
  SL03:"Verify the login with the account owner. Review MFA and session history before deciding on containment.",
  SL04:"Check the firewall policy and approved monitoring schedule for this source."
};
let report, chosenAlert;
function inspect(alert, row) {
  chosenAlert=[alert.id,alert.time,alert.src,alert.evidence.at(-1).record].join("/");
  document.querySelectorAll(".row").forEach(r => r.classList.toggle("active", r === row));
  const {id,name,severity,src,host,time,evidence} = alert;
  byId("detail").replaceChildren(
    item("small",id+"  /  "+severity.toUpperCase()),
    item("h2",name),item("p",time+" · "+src+" → "+host),
    item("small","EVIDENCE  /  RECORD · UTC · EVENT · TARGET"),
    item("pre",evidence.map(e => [String(e.record ?? e.line),e.time.slice(11,19),
      e.type,e.user ?? e.port ?? e.provider].join("  ")).join("\n")),
    item("small","TRIAGE"),item("p",guidance[id]));
}
function renderQueue() {
  const filter = byId("filter").value;
  const term = byId("query").value.trim().toLowerCase();
  const queue = byId("queue");
  queue.replaceChildren();
  byId("detail").replaceChildren(item("p","No alerts match this view."));
  const matches = report.alerts.filter(a =>
    (filter==="All severities" || a.severity===filter) &&
    JSON.stringify(a).toLowerCase().includes(term));
  byId("count").textContent = "Alerts ("+matches.length+")";
  const previous=chosenAlert;
  for (const alert of matches) {
    const row = item("button","","row");
    const title = item("div",alert.name);
    title.append(item("span",alert.id+" · "+alert.src+" → "+alert.host));
    row.append(item("em",alert.severity,alert.severity),title,item("time",alert.time.slice(11,19)));
    row.onclick = () => inspect(alert,row);
    queue.append(row);
    if (queue.children.length===1 || previous===[alert.id,alert.time,alert.src,alert.evidence.at(-1).record].join("/")) inspect(alert,row);
  }
}
function load(input,label) {
  disconnect();
  report = analyze(input);
  renderReport(label,true);
}
function renderReport(label,reset) {
  const {events,rejected,alerts} = report;
  byId("status").textContent = label+" · "+(events.length ?
    events[0].time+" — "+events.at(-1).time : "No events to display")+
    (rejected.length ? " · Rejected lines: "+rejected.slice(0,10).join(", "):"");
  byId("metrics").replaceChildren(...Object.entries({
    "Events analyzed":events.length,"Alerts generated":alerts.length,
    "Critical alerts":alerts.filter(a=>a.severity==="Critical").length,
    ...(report.channels ? {"Windows warnings / errors":events.filter(e=>e.level>=1 && e.level<=3).length} : {"Rejected lines":rejected.length})
  }).map(([key,value])=>{
    const card = item("article","");
    card.append(item("span",key),item("b",value));
    return card;
  }));
  const bins = new Map();
  for(const e of events) {
    const t = Math.floor(e.ms/300000)*300000;
    bins.set(t,(bins.get(t)||0)+1);
  }
  const peak = Math.max(1,...bins.values());
  byId("chart").replaceChildren(...Array.from(bins,([t,n])=>{
    const bin = item("div",n,"bin");
    bin.title = new Date(t).toISOString();
    const bar = document.createElementNS("http://www.w3.org/2000/svg","svg");
    bar.setAttribute("width","100%");
    bar.setAttribute("height",60);
    const rect = document.createElementNS(bar.namespaceURI,"rect");
    const height = 60*n/peak;
    for(const [k,v] of Object.entries({width:"100%",height,y:60-height,rx:3,fill:"#48cbb0"}))
      rect.setAttribute(k,v);
    bar.append(rect);
    bin.append(bar,bin.title.slice(11,16));
    return bin;
  }));
  if(reset) {
    byId("filter").selectedIndex=0;
    byId("query").value="";
  }
  renderLogs(reset);
  renderQueue();
}
byId("query").oninput=byId("filter").onchange=renderQueue;
byId("import").onclick=()=>byId("file").click();
byId("file").onchange=async event=>{
  const file=event.target.files[0];
  if(!file) return;
  event.target.value="";
  try {
    if(file.size>2000000) throw Error();
    load(await file.text(),file.name);
  } catch {
    byId("status").textContent="Import failed. Choose a readable JSONL file up to 2 MB.";
  }
};
byId("export").onclick=()=>{
  if(!report || (report.channels && !confirm("This report contains private Windows event metadata. Save only to a private local folder outside your project?"))) return;
  const link=item("a","");
  link.download="sentinellog-report.json";
  link.href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:"application/json"}));
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),1000);
};
byId("reset").onclick=()=>load(demo.map(e=>JSON.stringify(e)).join("\n"),"Synthetic demo");
