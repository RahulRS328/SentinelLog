// Reproduce the synthetic fixture without network or system access.
const fs = require("node:fs");
const events = [];
function add(seconds, host, ip, type, value) {
  const time = new Date(Date.UTC(2026,5,15,9,0,seconds)).toISOString().replace(".000","");
  events.push({time,host,src:"192.0.2."+ip,type,[type==="deny"?"port":"user"]:value});
}
for(let i=0;i<180;i++) {
  add(i*20,"desk-0"+(1+i%5),10+i%20,i%13?"success":"failure","staff"+i%17);
}
for(let i=0;i<8;i++) add(540+i*6,"edge-01",82,"deny",8000+i);
for(let i=0;i<4;i++) add(1360+i*15,"vpn-01",73,"failure",["sam","eli","lee","kim"][i]);
for(let i=0;i<5;i++) add(2120+i*22,"app-02",91,"failure","dev");
for(let i=0;i<5;i++) add(2840+i*9,"vpn-01",45,"failure","alex");
add(2900,"vpn-01",45,"success","alex");
events.sort((a,b)=>a.time.localeCompare(b.time));
fs.writeFileSync("sample.jsonl",events.map(e=>JSON.stringify(e)).join("\n")+"\n");
fs.writeFileSync("demo.js","const demo = "+JSON.stringify(events,null,0)+";\n");

// Analyze only the fixture just produced. Never load a Windows snapshot or user export.
const {analyze} = require("./engine");
const {alerts, rejected} = analyze(fs.readFileSync("sample.jsonl", "utf8"));
const report = {
  dataset: "Synthetic training data only",
  source: "sample.jsonl",
  events: events.length,
  rejected: rejected.length,
  alertCount: alerts.length,
  alerts: alerts.map(a => ({
    ...a,
    evidence: a.evidence.map(({ms, ...record}) => record)
  }))
};
fs.mkdirSync("examples", {recursive:true});
fs.writeFileSync("examples/incident-report.json", JSON.stringify(report, null, 2)+"\n");
