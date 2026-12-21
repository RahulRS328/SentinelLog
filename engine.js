"use strict";

const rules = [
  ["SL01", "Repeated login failures", "High", "failure", 5, 300, "user"],
  ["SL02", "Multiple accounts targeted", "High", "failure", 4, 120, "user"],
  ["SL03", "Login after repeated failures", "Critical", "success", 5, 600, "user"],
  ["SL04", "Multiple ports denied", "Medium", "deny", 8, 60, "port"]
];

function analyze(input) {
  const events = [], rejected = [], alerts = [];
  input.split(/\r?\n/).forEach((line, i) => {
    if (!line.trim()) return;
    try {
      const {time, host, src, type, user, port} = JSON.parse(line);
      if (typeof time !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(time) ||
          new Date(time).toISOString().replace(".000", "") !== time ||
          typeof host !== "string" || !/^[\w.-]{1,100}$/.test(host) ||
          typeof src !== "string" || src.split(".").length !== 4 ||
          !src.split(".").every(x => /^(0|[1-9]\d{0,2})$/.test(x) && +x <= 255) ||
          !(type === "deny" ? Number.isInteger(port) && port > 0 && port <= 65535 :
            ["success", "failure"].includes(type) && typeof user === "string" &&
            user.trim() && user.length <= 100)) throw Error();
      events.push({line:i+1, time, ms:Date.parse(time), host, src, type,
        ...(type === "deny" ? {port} : {user})});
    } catch {
      rejected.push(i+1);
    }
  });
  events.sort((a,b) => a.ms-b.ms);
  const windows = new Map();
  for (const e of events) {
    for (const [id, name, severity, type, threshold, seconds, field] of rules) {
      const login = id === "SL03";
      if (e.type !== type && !(login && e.type === "failure")) continue;
      const account = login || id === "SL01";
      const key = JSON.stringify([id,e.host,e.src,account ? e.user : null]);
      const history = windows.get(key) || new Map();
      windows.set(key, history);
      for (const [k,v] of history) {
        if (e.ms - v.ms <= seconds*1000) break;
        history.delete(k);
      }
      const crossed = history.size >= threshold;
      if (!login || e.type === "failure") {
        const k = account ? e.line : e[field];
        history.delete(k);
        history.set(k,e);
        if (account && history.size > threshold) history.delete(history.keys().next().value);
      }
      if (login ? e.type === "success" && crossed : !crossed && history.size >= threshold) {
        const evidence = Array.from(history.values());
        if (login) evidence.push(e);
        alerts.push({id,name,severity,time:e.time,src:e.src,host:e.host,evidence});
      }
      if (login && e.type === "success") history.clear();
    }
  }
  return {events,rejected,alerts:alerts.reverse()};
}

if (typeof module !== "undefined") module.exports = {analyze};
