"use strict";
const runEngine = typeof module === "undefined" ? analyze : require("./engine").analyze;
const windowsRules = {
  "Defender:1116":["WD01","High","Defender detected a threat","Review Protection History and check the remediation status."],
  "Defender:1118":["WD02","Critical","Defender remediation failed","Review Protection History for the failed action and affected item."],
  "Defender:5001":["WD03","High","Defender recorded a protection shutdown","Real-time protection was disabled at this time. Check Defender now for its latest status and verify whether the change was expected."],
  "Security:1102":["WA01","High","Security log cleared","Verify the maintenance record and check whether historical logs are available."],
  "Security:4720":["WA02","Medium","Account created","Check the account creation against approved changes."],
  "Security:4740":["WA03","Medium","Account locked out","Review recent failures and saved credentials."],
  "System:7045":["WS01","Medium","Service installed","Verify the service installation against recent software changes.","Service Control Manager"],
  "System:41":["WS02","Medium","Unexpected restart","Review power loss, crashes and hardware events. This is a reliability signal.","Microsoft-Windows-Kernel-Power"]
};
const windowsGuidance = Object.fromEntries(Object.values(windowsRules).map(([id,,,hint])=>[id,hint]));

function analyzeWindows(snapshot) {
  const events = snapshot.events.map(e=>({...e,ms:Date.parse(e.time),host:"This-PC"}))
    .reverse().sort((a,b)=>a.ms-b.ms);
  const alerts=[], network=[];
  for (const e of events) {
    const rule = windowsRules[e.channel+":"+e.id];
    e.type = "Event "+e.id;
    if(rule && (!rule[4] || rule[4]===e.provider)) {
      const [id,severity,name] = rule;
      e.type=name;
      alerts.push({id,severity,name,time:e.time,src:e.channel,host:e.host,evidence:[e]});
    }
    if(e.channel==="Security" && [4624,4625,5157].includes(e.id)) {
      e.type=({4624:"success",4625:"failure",5157:"deny"})[e.id];
      if(e.src && e.src!=="-" && (e.id!==5157 || e.port)) {
        e.src=e.src.replace(/^::ffff:/i,"");
        if(e.port) e.port=Number(e.port);
        network.push(e);
      }
    }
  }
  const result=runEngine(network.map(e=>JSON.stringify(e)).join("\n"));
  for(const a of result.alerts) {
    a.evidence=a.evidence.map(e=>network[e.line-1]);
    alerts.push(a);
  }
  alerts.sort((a,b)=>b.time.localeCompare(a.time));
  return {...snapshot,events,alerts,rejected:[],unsupportedNetworkRecords:result.rejected.length};
}
if(typeof module!=="undefined") module.exports={analyzeWindows};
