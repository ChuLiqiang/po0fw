import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
// 测试 Egern 原生模块（含 403 throw 解析、并发执行、持续失败不吞通知）
{
  // 将 HTTP_RETRY_DELAY_MS 在测试临时副本中缩短为 1ms，避免真实等待 4.5s
  const egernPath = path.join(ROOT, "egern/po0-firewall-whitelist.js");
  const egernCode = fs
    .readFileSync(egernPath, "utf8")
    .replace("const HTTP_RETRY_DELAY_MS = 1500;", "const HTTP_RETRY_DELAY_MS = 1;");
  const tmpEgern = path.join(ROOT, "tests/.tmp-egern-test.mjs");
  fs.writeFileSync(tmpEgern, egernCode, "utf8");
  try {
    const { default: egernMain } = await import(pathToFileURL(tmpEgern).href);
    const kv = new Map();
    const jsonKv = new Map();
    const notices = [];
    let callCount = 0;

    const makeCtx = (tokens, handler) => ({
      env: { tokens },
      device: { cellular: { carrier: "CMCC" }, wifi: {} },
      storage: {
        get: (k) => kv.get(k) ?? null,
        set: (k, v) => kv.set(k, v),
        getJSON: (k) => jsonKv.get(k) ?? null,
        setJSON: (k, v) => jsonKv.set(k, v),
      },
      notify: (n) => notices.push(n),
      http: {
        async post(url) {
          callCount++;
          return handler(url, callCount);
        },
      },
    });

    // 403 槽位冲突首次运行弹通知
    await egernMain(
      makeCtx("pgnfw_eg1@1", () => {
        throw new Error('HTTP error! status: 403, body: {"currentIp":"203.0.113.0/24"}');
      })
    );
    assert.equal(notices.length, 1);
    assert.match(notices[0].body, /槽位冲突/);

    // 关键回归验证：Egern 持续失败时第二次运行必须继续弹通知，不能静默吞掉！
    await egernMain(
      makeCtx("pgnfw_eg1@1", () => {
        throw new Error('HTTP error! status: 403, body: {"currentIp":"203.0.113.0/24"}');
      })
    );
    assert.equal(notices.length, 2);

    // 恢复正常后弹一次成功通知，随后例行相同状态保持静默
    notices.length = 0;
    await egernMain(
      makeCtx("pgnfw_eg1@0,pgnfw_eg2", async () => ({
        status: 200,
        text: async () =>
          JSON.stringify({
            enabled: true,
            currentIp: "203.0.113.0/24",
            limit: 5,
            whitelist: [{ ip: "203.0.113.0/24", slot: 0 }],
          }),
      }))
    );
    assert.equal(notices.length, 1);
    assert.match(notices[0].subtitle, /po0 加白 2\/2/);

    await egernMain(
      makeCtx("pgnfw_eg1@0,pgnfw_eg2", async () => ({
        status: 200,
        text: async () =>
          JSON.stringify({
            enabled: true,
            currentIp: "203.0.113.0/24",
            limit: 5,
            whitelist: [{ ip: "203.0.113.0/24", slot: 0 }],
          }),
      }))
    );
    assert.equal(notices.length, 1);

    // 主端点网络失败时，重试切到备用端点
    const egUrls = [];
    notices.length = 0;
    await egernMain(
      makeCtx("pgnfw_egfo", async (url) => {
        egUrls.push(url);
        if (url.startsWith("https://43.142.1.200/")) throw new Error("The request timed out.");
        return {
          status: 200,
          text: async () =>
            JSON.stringify({
              enabled: true,
              currentIp: "203.0.113.0/24",
              limit: 5,
              whitelist: [{ ip: "203.0.113.0/24", slot: null }],
            }),
        };
      })
    );
    assert.deepEqual(egUrls, [
      "https://43.142.1.200/api/firewall/pgnfw_egfo/add",
      "https://124.221.69.228/api/firewall/pgnfw_egfo/add",
    ]);
    assert.match(notices[0].subtitle, /po0 加白 1\/1/);
  } finally {
    fs.rmSync(tmpEgern, { force: true });
  }
}
