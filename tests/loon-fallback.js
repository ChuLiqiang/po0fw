const assert = require("node:assert/strict");
const vm = require("node:vm");
const source = require("node:fs").readFileSync(
  __dirname + "/../scripts/po0-firewall-whitelist.js", "utf8"
).split("var tokens =")[0];

async function check(replies, expected, slot = null) {
  const seen = [];
  const ctx = vm.createContext({ $loon: "test" });
  vm.runInContext(source, ctx);
  ctx.httpRequestOnce = async (method, opts) => {
    const url = new URL(opts.url);
    assert.equal(opts.timeout, 7500);
    assert.equal(url.pathname, "/api/firewall/test" + (method === "POST" ? "/add" : ""));
    if (method === "POST") assert.equal(url.search, "?slot=2");
    seen.push(method + " " + url.hostname);
    const result = replies.shift();
    if (result === "timeout") return {error: result};
    if (typeof result === "number") return {status: result, body: "{}"};
    const ip = "192.0.2.0/24";
    return { status: 200, body: JSON.stringify({
      enabled: true, currentIp: ip, whitelist: result ? [{ip, slot: 2}] : []
    }) };
  };
  const {st} = await ctx.ensureWhitelisted({token: "test", slot}, 0);
  assert.deepEqual(seen, expected);
  return st;
}

(async () => {
  const primary = "GET 43.142.1.200", backup = "GET 124.221.69.228";
  assert.ok((await check([true], [primary])).alreadyWhitelisted);
  assert.ok((await check(["timeout", true], [primary, backup])).alreadyWhitelisted);
  assert.ok((await check([401], [primary])).error);
  assert.ok((await check([false, 502, true],
    [primary, "POST 43.142.1.200", "POST 124.221.69.228"], 2)).applied);
  console.log("4 Loon checks passed");
})().catch(e => { console.error(e); process.exitCode = 1; });
