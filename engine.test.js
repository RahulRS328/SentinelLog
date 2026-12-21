const test = require("node:test");
const assert = require("node:assert/strict");
const {analyze} = require("./engine");
const fs = require("node:fs");

function event(second, props={}) {
  const time = new Date(second*1000).toISOString().replace(".000","");
  return JSON.stringify({time,host:"vpn",src:"192.0.2.1",user:"sam",type:"failure",...props});
}
const run = lines => analyze(lines.join("\n")).alerts.map(a=>a.id);
const failures = [0,1,2,3,4].map(t=>event(t));

test("demo produces five detections with original evidence",()=>{
  const result = analyze(fs.readFileSync("sample.jsonl","utf8"));
  assert.equal(result.events.length,203);
  assert.deepEqual(result.rejected,[]);
  assert.deepEqual(result.alerts.map(a=>a.id),["SL03","SL01","SL01","SL02","SL04"]);
  assert.deepEqual(result.alerts[0].evidence.map(e=>e.line),[161,162,163,165,166,169]);
});
test("inclusive boundary, unordered input and suppression",()=>{
  const four = failures.slice(0,4);
  assert.deepEqual(run([event(300),...four]),["SL01"]);
  assert.deepEqual(run([...four,event(301)]),[]);
  assert.deepEqual(run([...failures,event(5)]),["SL01"]);
});
test("host, source and account isolation",()=>{
  for(const change of [{host:"db"},{src:"192.0.2.2"},{user:"pat"}])
    assert.deepEqual(run([...failures.slice(0,4),event(4,change)]),[]);
});
test("success consumes prior failures and expires at ten minutes",()=>{
  const success = t=>event(t,{type:"success"});
  assert.deepEqual(run([...failures,success(600),success(601)]),["SL03","SL01"]);
  assert.deepEqual(run([...failures,success(601)]),["SL01"]);
});
test("distinct accounts and ports only",()=>{
  assert.deepEqual(run(["a","b","c","c","d"].map((user,i)=>event(i,{user}))),["SL02"]);
  const ports = [1,2,3,4,5,6,7,7,8].map((port,i)=>event(i,{type:"deny",port}));
  assert.deepEqual(run(ports.slice(0,8)),[]);
  assert.deepEqual(run(ports),["SL04"]);
});
test("malformed records are isolated",()=>{
  const r=analyze(["{",event(0,{src:"300.0.0.1"}),event(0,{type:"deny",port:0}),
    event(0,{time:"2026-02-30T00:00:00Z"}),event(1)].join("\n"));
  assert.deepEqual(r.rejected,[1,2,3,4]);
  assert.equal(r.events.length,1);
});
