/*
 * po0 防火墙自动加白
 * 兼容：Surge / Stash / Shadowrocket / Loon / Quantumult X
 * （Egern 运行模型不同，用独立的 egern/po0-firewall-whitelist.js）
 *
 * 策略（先查后加）：
 * 1. 触发时先发只读 GET /api/firewall/<token> 探测当前出口 IP 与服务端白名单状态。
 * 2. 比对当前出口 IP 是否已经在白名单网段（/24）中且槽位匹配：
 *    - 若已在白名单：跳过 POST 加白请求，不推进 LRU 淘汰队列，保持静默不弹通知。
 *    - 若不在白名单：才发起 POST /api/firewall/<token>/add[?slot=N] 写入加白，并弹通知。
 * 3. 服务端按 C 段（/24）归一化，白名单满 5 个按最早写入 FIFO 淘汰（带 @slot 槽位永不被淘汰）。
 */

var INLINE_TOKENS = "";

var API_BASES = [
  "https://43.142.1.200/api/firewall/",
  "https://124.221.69.228/api/firewall/",
];
var STORE_PREFIX = "po0_fw_";
var TOKENS_KEY = "po0fw_tokens";
var HIST_WINDOW_MS = 24 * 3600 * 1000; // 📶 标记的记账窗口

/* ---------- 环境兼容层 ---------- */

var isQX = typeof $task !== "undefined";
var isSurgeLike = typeof $httpClient !== "undefined"; // Surge/Stash/Shadowrocket/Loon

// 客户端细分：各家注入的标识不同，Loon 有全局 $loon，
// Surge 系则在 $environment 里带 surge-version / shadowrocket-version 等字段。
var envInfo = "";
try {
  if (typeof $environment !== "undefined" && $environment) {
    envInfo = JSON.stringify($environment).toLowerCase();
  }
} catch (e) {}

var isLoon = typeof $loon !== "undefined" || envInfo.indexOf("loon") >= 0;
var isSurgeFamily =
  envInfo.indexOf("surge-version") >= 0 ||
  envInfo.indexOf("shadowrocket") >= 0 ||
  envInfo.indexOf("stash") >= 0;

// ⚠️ timeout 单位在不同客户端不一致：
//   Surge / Shadowrocket / Stash → 秒
//   Loon / Quantumult X          → 毫秒
// 写死 15 会让 Loon 只等 15 毫秒 → 必然超时 → 回调 error=null → 通知里显示 "(null)"。
// 无法判定时干脆不传 timeout，交给模块声明的 timeout=60 兜底，避免再踩单位坑。
var REQUEST_TIMEOUT = null;
// Loon 60 秒内最多两轮各三次请求，预留退避时间。
if (isLoon) REQUEST_TIMEOUT = 7500;
else if (isQX) REQUEST_TIMEOUT = 15000;
else if (isSurgeFamily) REQUEST_TIMEOUT = 7; // 两轮各三次请求和退避都要在 60 秒内完成

function storeRead(key) {
  if (isQX) return $prefs.valueForKey(key);
  if (typeof $persistentStore !== "undefined") return $persistentStore.read(key);
  return null;
}

function storeWrite(value, key) {
  if (isQX) return $prefs.setValueForKey(value, key);
  if (typeof $persistentStore !== "undefined") return $persistentStore.write(value, key);
  return false;
}

function notify(title, subtitle, body) {
  if (isQX) $notify(title, subtitle, body);
  else if (typeof $notification !== "undefined") $notification.post(title, subtitle, body);
}

// 各客户端失败时回传的 error 五花八门：Loon 在网络瞬断 / TLS 握手失败时
// 直接回调 error=null，裸 String(null) 只会得到毫无信息量的 "null"。
function describeHttpError(error) {
  var text;
  if (error === null || error === undefined) text = "";
  else if (typeof error === "object")
    text = String(error.message || error.error || error.description || "");
  else text = String(error);
  text = text.replace(/^\s+|\s+$/g, "");
  if (text === "" || text === "null" || text === "undefined" || text === "{}") {
    return "网络请求失败（超时 / 握手失败 / 被拦截）";
  }
  return text;
}

function httpRequestOnce(method, opts) {
  return new Promise(function (resolve) {
    if (isQX) {
      opts.method = method;
      $task.fetch(opts).then(
        function (resp) {
          resolve({ body: resp.body, status: resp.statusCode });
        },
        function (err) {
          resolve({ error: describeHttpError((err && err.error) || err) });
        }
      );
    } else if (isSurgeLike) {
      // 注意：不能把 $httpClient.post 解引用成局部变量再调用 —— Shadowrocket 的
      // $httpClient 是 ObjC 桥接对象，脱离对象调用会抛
      // "self type check failed for Objective-C instance method"。必须直调。
      var cb = function (error, response, body) {
        if (error) resolve({ error: describeHttpError(error) });
        else resolve({ body: body, status: response && (response.status || response.statusCode) });
      };
      if (method === "POST") $httpClient.post(opts, cb);
      else $httpClient.get(opts, cb);
    } else {
      resolve({ error: "unsupported client" });
    }
  });
}

function delay(ms) {
  return new Promise(function (resolve) {
    if (typeof setTimeout === "function") setTimeout(resolve, ms);
    else resolve();
  });
}

// 移动网络下单次请求失败很常见（cron 触发时链路刚唤醒 / 切网瞬间）。
// 服务端对重复 IP 幂等，重试 POST /add 不会重复占坑或推进淘汰队列，因此可安全重试。
var HTTP_RETRY = 3;
var HTTP_RETRY_DELAY_MS = 1500;

// 服务端瞬时异常也值得重试：po0 API 偶发返回裸 400（body 仅 "Error"）/ 5xx，
// 几秒后同一 token 即成功。规范 JSON 错误（如 token 无效 {"code":400,...}）不重试。
function isRetryableServerError(r) {
  if (!r.status) return true; // 部分客户端超时回调没有 error，也没有 HTTP 状态码
  if (r.status >= 500) return true;
  if (r.status >= 200 && r.status < 300) return false;
  if (r.status === 403) return false; // 槽位冲突，重试无意义
  try {
    JSON.parse(r.body);
    return false; // 规范 JSON 错误 = 确定性失败，不重试
  } catch (e) {
    return true; // 非 JSON body（如裸 "Error"）= 服务端瞬时异常
  }
}

function httpRequest(method, path, opts, attempt) {
  attempt = attempt || 1;
  var request = Object.assign({}, opts);
  request.url = API_BASES[(attempt - 1) % API_BASES.length] + path;
  return httpRequestOnce(method, request).then(function (r) {
    if (!r.error && !isRetryableServerError(r)) return r;
    if (attempt >= HTTP_RETRY) {
      if (r.error) r.error = r.error + "（已重试 " + HTTP_RETRY + " 次）";
      return r;
    }
    return delay(HTTP_RETRY_DELAY_MS * attempt).then(function () {
      return httpRequest(method, path, opts, attempt + 1);
    });
  });
}

function getArgumentTokens() {
  if (typeof $argument === "undefined" || $argument === null) return "";
  // Loon 插件 argument=[{tokens}] 会注入对象形态
  if (typeof $argument === "object") return String($argument.tokens || "");
  if (typeof $argument === "string" && $argument.length > 0) {
    // Shadowrocket 等客户端可能把配置里的外层引号原样传入，先剥掉
    if (/^["'].*["']$/.test($argument)) $argument = $argument.slice(1, -1);
    // Loon 也可能注入 JSON 字符串
    if ($argument.charAt(0) === "{") {
      try {
        return String(JSON.parse($argument).tokens || "");
      } catch (e) {}
    }
    // Surge/Stash 风格 tokens=xxx&...
    var pairs = $argument.split("&");
    for (var i = 0; i < pairs.length; i++) {
      var idx = pairs[i].indexOf("=");
      if (idx > 0 && pairs[i].slice(0, idx) === "tokens") {
        return decodeURIComponent(pairs[i].slice(idx + 1));
      }
    }
    // 直接把整串当 token 填的兜底（如 Loon argument="pgnfw_..."）
    if ($argument.indexOf("pgnfw_") === 0) return $argument;
  }
  return "";
}

function onCellular() {
  try {
    var iface =
      ($network.v4 && $network.v4.primaryInterface) ||
      ($network.v6 && $network.v6.primaryInterface) ||
      "";
    return iface.indexOf("pdp_ip") === 0;
  } catch (e) {
    return false; // 客户端不支持 $network 时按非蜂窝处理
  }
}

function finish(title, content, allOk) {
  if (isQX) {
    $done();
    return;
  }
  $done({
    title: title,
    content: content,
    icon: allOk ? "checkmark.shield" : "exclamationmark.shield",
    "icon-color": allOk ? "#34C759" : "#FF3B30",
  });
}

/* ---------- 业务逻辑 ---------- */

// 服务端按 C 段（/24）加白，条目可能是精确 IP 或 x.x.x.0/24。
// 任一侧为 /24 段时按前三段比较，两侧均为精确 IP 时要求全等。
function sameC24(a, b) {
  if (!a || !b) return false;
  a = String(a);
  b = String(b);
  if (a === b) return true;
  if (a.slice(-3) !== "/24" && b.slice(-3) !== "/24") return false;
  var pa = a.replace("/24", "").split(".");
  var pb = b.replace("/24", "").split(".");
  return (
    pa.length === 4 && pb.length === 4 && pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2]
  );
}

function readHistory(key) {
  try {
    var h = JSON.parse(storeRead(key) || "[]");
    var cutoff = Date.now() - HIST_WINDOW_MS;
    return h.filter(function (e) {
      return e.ts > cutoff;
    });
  } catch (e) {
    return [];
  }
}

// Loon 的只读状态必须完整可信，才能决定是否需要写入。
function validStatus(data) {
  function validIp(ip) {
    if (typeof ip !== "string" || !/^\d+\.\d+\.\d+\.\d+(?:\/24)?$/.test(ip)) return false;
    return ip.replace("/24", "").split(".").every(function (part) {
      return Number(part) <= 255;
    });
  }
  return data && !Array.isArray(data) && data.enabled === true &&
    validIp(data.currentIp) && Array.isArray(data.whitelist) &&
    data.whitelist.every(function (entry) {
      if (typeof entry === "string") return validIp(entry);
      return entry && !Array.isArray(entry) && validIp(entry.ip) &&
        (entry.slot === null || entry.slot === undefined ||
          ((typeof entry.slot === "number" || typeof entry.slot === "string") &&
            /^\d+$/.test(String(entry.slot)) && Number(entry.slot) <= 4));
    });
}

function matchesRequestedSlot(st, slot) {
  if (!st.applied) return false;
  if (slot === null || slot === undefined || slot === "") return true;
  return st.whitelist.some(function (ip) {
    return sameC24(ip, st.currentIp) && String(st.slotOf[ip]) === String(slot);
  });
}

function parseApiResponse(r) {
  if (r.error) return { error: r.error };
  var data = null;
  try {
    data = JSON.parse(r.body);
  } catch (e) {}
  // 带槽位写入且本机 IP 已占用别的槽位 → 服务端 403 冲突，需去 UI 删旧槽位
  if (r.status === 403) {
    return {
      error: "槽位冲突：本机 IP 已在其它槽位，请先去 UI 删除",
      conflict: true,
      currentIp: data && data.currentIp,
    };
  }
  var businessCode = data && data.code;
  if (isLoon && (typeof businessCode === "number" || typeof businessCode === "string") && businessCode >= 400) {
    return { error: "HTTP " + businessCode + ": " + (data.message || data.error || "请求被拒绝") };
  }
  if (!data || !(r.status >= 200 && r.status < 300) || !data.currentIp || !Array.isArray(data.whitelist) || (isLoon && !validStatus(data))) {
    return { error: "响应异常 HTTP " + (r.status || "未知") };
  }
  // whitelist 元素为 {ip, slot} 对象（旧版曾是纯 IP 字符串）：记下 ip→slot 再摊平成 IP 数组
  var raw = Array.isArray(data.whitelist) ? data.whitelist : [];
  data.slotOf = {};
  raw.forEach(function (e) {
    if (e && typeof e === "object" && e.slot !== null && e.slot !== undefined) {
      data.slotOf[e.ip] = e.slot;
    }
  });
  data.whitelist = raw.map(function (e) {
    return e && typeof e === "object" ? e.ip : e;
  });
  data.applied =
    data.enabled === true &&
    data.whitelist.some(function (ip) {
      return sameC24(ip, data.currentIp);
    });
  return data;
}

// 纯只读探测：GET /api/firewall/<token>（不带 /add），不改动服务端任何数据
function fetchStatus(token) {
  var path = encodeURIComponent(token);
  var opts = {
    headers: { "Content-Type": "application/json" },
  };
  if (REQUEST_TIMEOUT !== null) opts.timeout = REQUEST_TIMEOUT;
  return httpRequest("GET", path, opts).then(parseApiResponse);
}

function apiCall(token, slot) {
  // token 走 URL 路径，命中 /add 即把当前出口 IP 加白；带 slot 则钉固定槽位
  var path = encodeURIComponent(token) + "/add";
  if (slot !== null && slot !== undefined && slot !== "") {
    path += "?slot=" + encodeURIComponent(slot);
  }
  var opts = {
    headers: { "Content-Type": "application/json" },
    body: "",
  };
  if (REQUEST_TIMEOUT !== null) opts.timeout = REQUEST_TIMEOUT;

  return httpRequest("POST", path, opts).then(function (r) {
    var st = parseApiResponse(r);
    if (isLoon) st.applied = matchesRequestedSlot(st, slot);
    return st;
  });
}

function ensureWhitelisted(item, index) {
  var kvState = STORE_PREFIX + index;
  var kvHist = STORE_PREFIX + "hist_" + index;
  var cellular = onCellular();
  var ctx = { kvState: kvState, kvHist: kvHist, slot: item.slot };

  if (item.invalidError) {
    ctx.st = { error: item.invalidError };
    return Promise.resolve(ctx);
  }

  // 1. 先查：发只读 GET 查看当前出口 IP 是否已经在白名单
  return fetchStatus(item.token).then(function (st) {
    if (st.error) {
      ctx.st = st;
      return ctx;
    }

    if (matchesRequestedSlot(st, item.slot)) {
      // 当前出口 IP 已放行且槽位匹配，直接跳过 POST 写入
      st.alreadyWhitelisted = true;
      var hist = readHistory(kvHist);
      var last = hist.length ? hist[hist.length - 1] : null;
      if (!last || last.ip !== st.currentIp) {
        hist.push({ ip: st.currentIp, src: cellular ? "cell" : "fixed", ts: Date.now() });
        storeWrite(JSON.stringify(hist.slice(-10)), kvHist);
      }
      ctx.st = st;
      return ctx;
    }

    // 2. 未放行或槽位需要更新，才调用 POST /add
    return apiCall(item.token, item.slot).then(function (postSt) {
      if (postSt.applied) {
        var hist = readHistory(kvHist);
        var last = hist.length ? hist[hist.length - 1] : null;
        if (!last || last.ip !== postSt.currentIp) {
          hist.push({ ip: postSt.currentIp, src: cellular ? "cell" : "fixed", ts: Date.now() });
          storeWrite(JSON.stringify(hist.slice(-10)), kvHist);
        }
      }
      ctx.st = postSt;
      return ctx;
    });
  });
}

// 每 token 一行：不含 token，只含白名单/坑位信息；蜂窝加的 IP 标 📶
function describe(index, ctx) {
  var st = ctx.st;
  var pin = ctx.slot !== null && ctx.slot !== undefined && ctx.slot !== "" ? " 📌" + ctx.slot : "";
  var head = "#" + (index + 1) + pin + " ";
  if (st.error) return head + "❌ " + st.error;
  if (st.enabled === false) return head + "⚠️ 防火墙未启用";
  if (!st.applied) return head + "❌ 加白未生效 " + st.whitelist.length + "/" + st.limit;

  var hist = readHistory(ctx.kvHist);
  var cellIps = {};
  hist.forEach(function (e) {
    if (e.src === "cell") cellIps[e.ip] = true;
  });
  var slotOf = st.slotOf || {};
  var ips = st.whitelist
    .map(function (ip) {
      var slotTag = slotOf[ip] !== undefined ? " 📌" + slotOf[ip] : "";
      return ip + slotTag + (cellIps[ip] ? " 📶" : "") + (sameC24(ip, st.currentIp) ? " ←" : "");
    })
    .join("\n    ");
  var statusSuffix = st.alreadyWhitelisted ? " (已在白名单)" : "";
  return head + "✅ " + st.whitelist.length + "/" + st.limit + statusSuffix + "\n    " + ips;
}

// 分隔符兼容 , | ; 、；非 pgnfw_ 开头的段（如未修改的占位提示）直接忽略。
// 每段可带可选 @槽位 后缀：pgnfw_xxx@0 → 钉槽位 0；无后缀则 slotless。
var tokens = (getArgumentTokens() || storeRead(TOKENS_KEY) || INLINE_TOKENS || "")
  .split(/[,|;、\s]+/)
  .map(function (s) {
    return s.trim();
  })
  .filter(function (s) {
    return s.indexOf("pgnfw_") === 0;
  })
  .map(function (s) {
    var at = s.indexOf("@");
    if (at === -1) return { token: s, slot: null };
    var slotRaw = s.slice(at + 1);
    if (!isLoon) {
      var n = parseInt(slotRaw, 10);
      return { token: s.slice(0, at), slot: isNaN(n) ? null : n };
    }
    if (!/^\d+$/.test(slotRaw) || Number(slotRaw) > 4) {
      return { token: s.slice(0, at), slot: null,
        invalidError: "槽位号 '@" + slotRaw + "' 无效（须为 0..4）" };
    }
    return { token: s.slice(0, at), slot: Number(slotRaw) };
  });

if (tokens.length === 0) {
  notify(
    "po0 防火墙加白",
    "未配置 token",
    "模块参数 tokens / 存储 key po0fw_tokens / 脚本内 INLINE_TOKENS 三选一填入 pgnfw_ token"
  );
  finish("po0 加白：未配置 token", "请填入 pgnfw_ token，多个用 | 分割", false);
} else {
  Promise.all(
    tokens.map(function (t, i) {
      return ensureWhitelisted(t, i);
    })
  ).then(function (results) {
    var okCount = 0;
    var exitIp = "?";
    var lines = [];
    var changed = false;
    var hasNewWrite = false;

    for (var i = 0; i < results.length; i++) {
      var st = results[i].st;
      if (st.applied) okCount++;
      if (st.currentIp) exitIp = st.currentIp;
      lines.push(describe(i, results[i]));

      if (st.applied && !st.alreadyWhitelisted) {
        hasNewWrite = true;
      }

      var state = (st.currentIp || "?") + "|" + (st.applied ? "1" : "0");
      if (storeRead(results[i].kvState) !== state) {
        storeWrite(state, results[i].kvState);
        changed = true;
      }
    }

    var allOk = okCount === results.length;
    var title =
      "po0 加白 " + okCount + "/" + results.length + " · 出口 " + exitIp + (onCellular() ? " 📶" : "");
    var content = lines.join("\n");

    // 仅在真实发生新增写入加白（hasNewWrite）、或存在加白失败/未生效（!allOk）时才发送系统通知；
    // 若当前出口 IP 已在白名单中（已加白网络之间漫游），保持静默不打扰。
    if (hasNewWrite || !allOk) {
      notify("po0 防火墙加白", title, content);
    }
    finish(title, content, allOk);
  }).catch(function (e) {
    notify("po0 防火墙加白", "脚本异常", String(e && e.message ? e.message : e));
    finish("po0 加白：脚本异常", String(e && e.message ? e.message : e), false);
  });
}
