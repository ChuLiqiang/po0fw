import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const read = path => readFileSync(new URL("../" + path, import.meta.url), "utf8");
const script = read("scripts/po0-firewall-whitelist.js");
const primary = "43.142.1.200", backup = "124.221.69.228";
const ip = "192.0.2.0/24";
const response = JSON.stringify({enabled:true, currentIp:ip, whitelist:[{ip,slot:0}], limit:5});

for (const file of [
  "po0-firewall-whitelist.sgmodule", "surge/po0-firewall-whitelist.sgmodule",
  "loon/po0-firewall-whitelist.plugin", "quantumultx/po0-firewall-whitelist.snippet",
  "shadowrocket/po0-firewall-whitelist.srmodule", "stash/po0-firewall-whitelist.stoverride",
  "egern/po0-firewall-whitelist.yaml"
]) {
  const source = read(file);
  for (const host of [primary,backup]) {
    const pos = source.indexOf(host+"/32");
    assert.ok(pos >= 0 && /direct/i.test(source.slice(pos,pos+50)), file);
  }
  assert.match(source, /raw\.githubusercontent\.com\/ChuLiqiang\/po0fw\/main\/(scripts|egern)\/po0-firewall-whitelist\.js/);
}

for (const client of ["loon","surge","shadowrocket","stash","qx"]) {
  const calls = [], notices = [];
  const record = ({url,timeout}) => calls.push([url, timeout]);
  const notify = (...args) => notices.push(args);
  await new Promise((resolve,reject) => {
    const ctx = {
      $environment: {[client+"-version"]:"test"}, $argument:"tokens=pgnfw_mock@0",
      $notification:{post:notify}, $done:resolve, setTimeout:queueMicrotask,
      $httpClient:{
        get(opts,cb) {
          record(opts);
          if (calls.length===1) cb(null,null,null);
          else cb(null,{status:200},response);
        },
        post() { reject(Error("unexpected write")); }
      }
    };
    if (client==="qx") {
      delete ctx.$httpClient;
      ctx.$prefs = {valueForKey:()=>null, setValueForKey:()=>true};
      ctx.$notify = notify;
      ctx.$task = {async fetch(opts) {
        record(opts);
        if (opts.method!=="GET") reject(Error("unexpected write"));
        if (calls.length===1) throw Error("timeout");
        return {statusCode:200,body:response};
      }};
    }
    vm.runInNewContext(script,ctx);
  });
  const timeout = client==="loon" ? 7500 : client==="qx" ? 15000 : 7;
  assert.deepEqual(calls,[primary,backup].map(host=>["https://"+host+"/api/firewall/pgnfw_mock",timeout]));
  assert.equal(notices.length,0,client);
}
console.log("7 module checks and 5 client fallback + silence tests passed");
