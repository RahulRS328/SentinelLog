"use strict";
const token = location.hash.slice(1);
const canMonitor = location.hostname==="localhost" && /^[a-f0-9]{32}$/.test(token);
const heartbeat=byId("heartbeat"), pause=byId("pause");
let generation=0, timer, selected, live=false;
const levels=["Audit","Critical","Error","Warning","Information","Verbose"];
function renderLogs(reset=false) {
  const source=byId("source"), search=byId("search");
  if(reset) {
    selected=null;
    search.value="";
    source.replaceChildren(...["All channels",...(report.channels?Object.keys(report.channels):["Imported"])].map(s=>item("option",s)));
  }
  const term=search.value.toLowerCase().trim();
  const rows=report.events.filter(e=>(!source.selectedIndex || (e.channel||"Imported")===source.value) &&
    (JSON.stringify(e)+" "+levels[e.level]).toLowerCase().includes(term)).reverse();
  byId("total").textContent=rows.length+" of "+report.events.length+" records · Newest first · Select a timestamp for details";
  const body=byId("records");
  body.replaceChildren();
  const info=byId("eventInfo");
  info.textContent="Select a record to inspect its fields.";
  for(const e of rows.slice(0,1000)) {
    const tr=item("tr","");
    const open=item("button",e.time.replace("T"," ").slice(0,19));
    const cell=item("td","");
    cell.append(open);
    tr.append(cell);
    for(const value of [e.channel||"Imported",e.id??"—",levels[e.level]||"—",e.provider||e.src,e.type,e.record??e.line])
      tr.append(item("td",value));
    const key=[e.channel,e.record??e.line,e.time].join("/");
    tr.onclick=()=>{
      selected=key;
      body.querySelector(".chosen")?.classList.remove("chosen");
      tr.classList.add("chosen");
      info.textContent=Object.entries(e).filter(([k])=>k!=="ms").map(([k,v])=>k+"  ·  "+v).join("\n");
    };
    body.append(tr);
    if(key===selected) tr.onclick();
  }
  if(rows.length>1000) byId("total").textContent+=" · Showing first 1,000";
}
byId("source").onchange=byId("search").oninput=()=>renderLogs();
function state(label,text) {
  document.querySelector("header b").textContent="●  "+label;
  heartbeat.textContent=text;
}
function disconnect() {
  generation++;
  clearTimeout(timer);
  live=false;
  pause.hidden=true;
  byId("channels").replaceChildren();
  state("Offline analysis",canMonitor?"Select Live monitor to resume Windows collection.":"Open Start SentinelLog.cmd for Windows monitoring.");
}
async function poll(version) {
  if(version!==generation) return;
  try {
    const res=await fetch("/events",{headers:{"X-Sentinel-Session":token},cache:"no-store",signal:AbortSignal.timeout(12000)});
    if(!res.ok) throw Error();
    const data=await res.json();
    if(version!==generation) return;
    const first=!lastEvents;
    const changed=first || report.protection!==data.protection || JSON.stringify(data.events)!==lastEvents ||
      JSON.stringify(report.channels)!==JSON.stringify(data.channels);
    const channels=Object.entries(data.channels);
    const connected=channels.filter(([,s])=>!["Access denied","Unavailable"].includes(s)).length;
    if(changed) {
      report=analyzeWindows(data);
      lastEvents=JSON.stringify(data.events);
      byId("channels").replaceChildren(...channels.map(([channel,status])=>{
        const card=item("div",channel);
        card.append(item("span",status,["Access denied","Unavailable"].includes(status)?"High":""));
        return card;
      }));
      const protection=item("div","Defender now");
      protection.append(item("span","Real-time: "+data.protection,data.protection==="On"?"":"High"));
      byId("channels").append(protection);
      renderReport("Windows · Last 24 hours · Up to 100 recent events per channel",first);
    }
    report.checked=data.checked;
    state(connected?"Live · "+connected+"/4 channels":"No available channels",
      "Checked "+data.checked.slice(11,19)+" UTC · Refresh every 5 s");
  } catch {
    if(version!==generation) return;
    state("Disconnected","Could not refresh. Displayed data may be stale. Retrying…");
  }
  if(version===generation) timer=setTimeout(()=>poll(version),5000);
}
let lastEvents="";
function start() {
  if(!canMonitor) {
    heartbeat.textContent="Double-click Start SentinelLog.cmd in your project folder to open the private live session.";
    return;
  }
  clearTimeout(timer);
  live=true;
  pause.hidden=false;
  pause.textContent="Pause";
  if(!report?.channels) {
    report=analyzeWindows({events:[],channels:{}});
    lastEvents="";
    renderReport("Waiting for Windows events",true);
  }
  state("Connecting","Reading Windows event channels…");
  poll(++generation);
}
byId("monitor").onclick=start;
pause.onclick=()=>{
  if(!live) return start();
  live=false;
  generation++;
  clearTimeout(timer);
  pause.textContent="Resume";
  state("Paused","Showing a frozen snapshot. Windows continues its own logging.");
};
if(canMonitor) start();
else byId("reset").click();
