const test=require("node:test");
const assert=require("node:assert/strict");
const {analyzeWindows}=require("./windows");
function event(id,i,channel="Security") {
  return {channel,id,record:String(i),time:"2026-06-15T09:30:"+String(i).padStart(2,"0")+"Z",
    provider:"Example",user:"staff",src:"192.0.2.1"};
}
test("empty snapshot never falls back to the demo",()=>{
  const result=analyzeWindows({channels:{Security:"Access denied"},events:[]});
  assert.equal(result.alerts.length,0);
  assert.equal(result.channels.Security,"Access denied");
});
test("network correlation retains record numbers",()=>{
  const events=[1,2,3,4,5].map(i=>event(4625,i));
  events.push(event(4624,6));
  const report=analyzeWindows({events:events.reverse()});
  assert.deepEqual(report.alerts.map(a=>a.id),["SL03","SL01"]);
  assert.equal(report.alerts[0].evidence.at(-1).record,"6");
});
test("Defender signal and service installation are channel and provider scoped",()=>{
  const events=[event(1116,1,"Application"),event(1116,2,"Defender"),event(7045,3,"System"),
    {...event(7045,4,"System"),provider:"Service Control Manager"}];
  assert.deepEqual(analyzeWindows({events}).alerts.map(a=>a.id),["WS01","WD01"]);
});
test("missing addresses are retained without combining unrelated logons",()=>{
  const events=Array.from({length:6},(_,i)=>({...event(4625,i),src:"-"}));
  const report=analyzeWindows({events});
  assert.equal(report.events.length,6);
  assert.equal(report.alerts.length,0);
});
test("eight distinct inbound denied ports trigger SL04",()=>{
  const events=Array.from({length:8},(_,i)=>({...event(5157,i),port:String(i+1)}));
  assert.deepEqual(analyzeWindows({events}).alerts.map(a=>a.id),["SL04"]);
});
