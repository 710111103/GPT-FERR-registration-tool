/* 浏览器环境桩：在 goja 里为 sentinel/sdk.js 提供 DOM / navigator / screen 等对象。
   由 Go 注入 globalThis.__ENV 与 globalThis.__host。 */
(function () {
  "use strict";
  var E = globalThis.__ENV || {};
  var H = globalThis.__host || {};
  var root = globalThis;
  root.window = root;
  root.self = root;
  root.top = root;
  root.parent = root;
  root.frames = root;

  /* ---------- 确定性随机源：同一账号种子产出同一套噪声 ---------- */
  var seedStr = String(E.seed || "dx");
  var hsh = 2166136261 >>> 0;
  for (var si = 0; si < seedStr.length; si++) {
    hsh ^= seedStr.charCodeAt(si);
    hsh = Math.imul(hsh, 16777619) >>> 0;
  }
  var rs = hsh >>> 0;
  function rnd() {
    rs = (rs + 0x6d2b79f5) >>> 0;
    var t = rs;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  Math.random = rnd;

  /* ---------- base64 / 转义 ---------- */
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  function b64encode(s) {
    s = String(s);
    if (typeof root.__hostTrace === "function") { try { root.__hostTrace(s); } catch (e) {} }
    var out = "", i = 0;
    for (; i + 2 < s.length; i += 3) {
      var c1 = s.charCodeAt(i) & 255, c2 = s.charCodeAt(i + 1) & 255, c3 = s.charCodeAt(i + 2) & 255;
      out += B64.charAt(c1 >> 2) + B64.charAt(((c1 & 3) << 4) | (c2 >> 4)) +
        B64.charAt(((c2 & 15) << 2) | (c3 >> 6)) + B64.charAt(c3 & 63);
    }
    var rem = s.length - i;
    if (rem === 1) {
      var a = s.charCodeAt(i) & 255;
      out += B64.charAt(a >> 2) + B64.charAt((a & 3) << 4) + "==";
    } else if (rem === 2) {
      var b1 = s.charCodeAt(i) & 255, b2 = s.charCodeAt(i + 1) & 255;
      out += B64.charAt(b1 >> 2) + B64.charAt(((b1 & 3) << 4) | (b2 >> 4)) +
        B64.charAt((b2 & 15) << 2) + "=";
    }
    return out;
  }
  var B64REV = {};
  for (var bi = 0; bi < B64.length; bi++) B64REV[B64.charAt(bi)] = bi;
  function b64decode(s) {
    s = String(s).replace(/[^A-Za-z0-9+/]/g, "");
    var out = "", i = 0;
    for (; i + 3 < s.length; i += 4) {
      var n1 = B64REV[s.charAt(i)] || 0, n2 = B64REV[s.charAt(i + 1)] || 0,
        n3 = B64REV[s.charAt(i + 2)] || 0, n4 = B64REV[s.charAt(i + 3)] || 0;
      out += String.fromCharCode((n1 << 2) | (n2 >> 4));
      out += String.fromCharCode(((n2 & 15) << 4) | (n3 >> 2));
      out += String.fromCharCode(((n3 & 3) << 6) | n4);
    }
    var tail = s.length - i;
    if (tail === 3) {
      var t1 = B64REV[s.charAt(i)] || 0, t2 = B64REV[s.charAt(i + 1)] || 0, t3 = B64REV[s.charAt(i + 2)] || 0;
      out += String.fromCharCode((t1 << 2) | (t2 >> 4));
      out += String.fromCharCode(((t2 & 15) << 4) | (t3 >> 2));
    } else if (tail === 2) {
      var u1 = B64REV[s.charAt(i)] || 0, u2 = B64REV[s.charAt(i + 1)] || 0;
      out += String.fromCharCode((u1 << 2) | (u2 >> 4));
    }
    return out;
  }
  function esc(s) {
    s = String(s);
    var out = "";
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c >= 65 && c <= 90) out += s.charAt(i);
      else if (c >= 97 && c <= 122) out += s.charAt(i);
      else if (c >= 48 && c <= 57) out += s.charAt(i);
      else if (c === 42) out += "*";
      else if (c === 43) out += "+";
      else if (c === 45) out += "-";
      else if (c === 46) out += ".";
      else if (c === 47) out += "/";
      else if (c === 64) out += "@";
      else if (c === 95) out += "_";
      else if (c < 256) out += "%" + (c < 16 ? "0" : "") + c.toString(16).toUpperCase();
      else out += "%u" + ("0000" + c.toString(16).toUpperCase()).slice(-4);
    }
    return out;
  }
  function unesc(s) {
    s = String(s);
    return s.replace(/%u([0-9a-fA-F]{4})|%([0-9a-fA-F]{2})/g, function (m, u, b) {
      return u ? String.fromCharCode(parseInt(u, 16)) : String.fromCharCode(parseInt(b, 16));
    });
  }
  function utf8Encode(str) {
    str = String(str);
    var bytes = [];
    for (var i = 0; i < str.length; i++) {
      var c = str.charCodeAt(i);
      if (c < 0x80) bytes.push(c);
      else if (c < 0x800) bytes.push(0xc0 | (c >> 6), 0x80 | (c & 63));
      else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        var c2 = str.charCodeAt(i + 1);
        var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
        i++;
        bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));
      } else bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    }
    return bytes;
  }
  function dxNormMsg(v) {
    return String(v)
      .replace(/Cannot read property '([^']*)' of (undefined|null)/g, "Cannot read properties of $2 (reading '$1')")
      .replace(/Cannot set property '([^']*)' of (undefined|null)/g, "Cannot set properties of $2 (setting '$1')");
  }
  root.__dxNorm = dxNormMsg;
  root.btoa = b64encode;
  root.atob = b64decode;
  root.escape = esc;
  root.unescape = unesc;

  /* ---------- TextEncoder / TextDecoder ---------- */
  if (typeof root.TextEncoder !== "function") {
    root.TextEncoder = function TextEncoder() { this.encoding = "utf-8"; };
    root.TextEncoder.prototype.encode = function (s) { return new Uint8Array(utf8Encode(s === undefined ? "" : s)); };
    root.TextEncoder.prototype.encodeInto = function (s, dest) {
      var b = utf8Encode(s === undefined ? "" : s);
      var n = Math.min(b.length, dest.length);
      for (var i = 0; i < n; i++) dest[i] = b[i];
      return { read: String(s).length, written: n };
    };
  }
  if (typeof root.TextDecoder !== "function") {
    root.TextDecoder = function TextDecoder(enc, opts) { this.encoding = enc || "utf-8"; this.fatal = !!(opts && opts.fatal); };
    root.TextDecoder.prototype.decode = function (buf) {
      if (!buf) return "";
      var arr = buf instanceof Uint8Array ? buf : new Uint8Array(buf.buffer || buf, buf.byteOffset || 0, buf.byteLength || 0);
      var out = "", i = 0;
      while (i < arr.length) {
        var b = arr[i++];
        if (b < 0x80) { out += String.fromCharCode(b); continue; }
        if (b >= 0xc0 && b < 0xe0 && i < arr.length) { out += String.fromCharCode(((b & 31) << 6) | (arr[i++] & 63)); continue; }
        if (b >= 0xe0 && b < 0xf0 && i + 1 < arr.length) {
          out += String.fromCharCode(((b & 15) << 12) | ((arr[i] & 63) << 6) | (arr[i + 1] & 63)); i += 2; continue;
        }
        if (b >= 0xf0 && i + 2 < arr.length) {
          var cp = ((b & 7) << 18) | ((arr[i] & 63) << 12) | ((arr[i + 1] & 63) << 6) | (arr[i + 2] & 63);
          i += 3;
          cp -= 0x10000;
          out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 1023));
          continue;
        }
        out += "\uFFFD";
      }
      return out;
    };
  }

  /* ---------- 定时器：同步桩 ---------- */
  var timerId = 1;
  var pendingTimers = [];
  root.setTimeout = function (fn, ms) {
    // 定时器不能在 DX 同步执行期间触发；真 SDK 用 setTimeout 做超时竞速，
    // 立即执行会直接把 session_observer_vm_timeout 打出来。
    var id = timerId++;
    if (typeof fn === "function") pendingTimers.push({ id: id, fn: fn, at: Number(ms) || 0 });
    return id;
  };
  root.setInterval = function (fn) {
    var id = timerId++;
    if (typeof fn === "function") pendingTimers.push({ id: id, fn: fn, at: Number(ms) || 0, repeat: true });
    return id;
  };
  root.__pumpTimers = function (limit) {
    var n = 0;
    while (pendingTimers.length && n < (limit || 64)) {
      var t = pendingTimers.shift();
      n++;
      try { t.fn(); } catch (e) {}
    }
    return n;
  };
  root.clearTimeout = function () {};
  root.clearInterval = function () {};
  root.requestAnimationFrame = function (fn) { var id = timerId++; if (typeof fn === "function") { try { fn(H.now()); } catch (e) {} } return id; };
  root.cancelAnimationFrame = function () {};
  root.requestIdleCallback = function (fn) {
    var id = timerId++;
    if (typeof fn === "function") { try { fn({ timeRemaining: function () { return 12.5; }, didTimeout: false }); } catch (e) {} }
    return id;
  };
  root.cancelIdleCallback = function () {};
  root.queueMicrotask = function (fn) { Promise.resolve().then(fn); };
  root.structuredClone = function (o) { return o === undefined ? o : JSON.parse(JSON.stringify(o)); };

  /* ---------- crypto ---------- */
  var cryptoObj = {
    getRandomValues: function (arr) {
      for (var i = 0; i < arr.length; i++) arr[i] = Math.floor(rnd() * 256);
      return arr;
    },
    randomUUID: function () {
      function hx(n) { return ("0" + n.toString(16)).slice(-2); }
      var b = [];
      for (var i = 0; i < 16; i++) b.push(Math.floor(rnd() * 256));
      b[6] = (b[6] & 15) | 64;
      b[8] = (b[8] & 63) | 128;
      var s = "";
      for (var j = 0; j < 16; j++) {
        s += hx(b[j]);
        if (j === 3 || j === 5 || j === 7 || j === 9) s += "-";
      }
      return s;
    },
    subtle: {
      digest: function () { return Promise.resolve(new ArrayBuffer(32)); }
    }
  };
  root.crypto = cryptoObj;
  root.msCrypto = cryptoObj;

  /* ---------- performance ---------- */
  var perfBase = Number(E.perfNow || 0) || 12.5;
  var perfTicks = 0;
  /* 真机 Resource Timing 回放：条目数量/时序/体积决定 DX 判定页面加载是否充分。
     数据来自 assets/perf-surface.json（真实 Chrome 快照），时序加亚毫秒抖动。 */
  var perfEntries = [];
  (function () {
    var src = E.perfEntries;
    if (!src || !src.length) return;
    for (var i = 0; i < src.length; i++) {
      var raw = src[i] || {}, ent = {};
      for (var k in raw) { if (Object.prototype.hasOwnProperty.call(raw, k)) ent[k] = raw[k]; }
      ent.startTime = Math.max(0, Number(ent.startTime) || 0);
      if (ent.entryType === "navigation") {
        ent.name = String(E.href || ent.name || "");
        ent.startTime = 0;
        if (!(Number(ent.duration) > 0)) ent.duration = 4607.7;
      } else {
        ent.startTime = ent.startTime + rnd() * 4;
      }
      if (!ent.nextHopProtocol) ent.nextHopProtocol = "h2";
      perfEntries.push(ent);
    }
  })();
  if (!perfEntries.length) {
    perfEntries.push({
      name: String(E.href || ""), entryType: "navigation", startTime: 0, duration: 4607.7,
      initiatorType: "navigation", nextHopProtocol: "h2", transferSize: 14108,
      encodedBodySize: 13808, decodedBodySize: 59548, responseStatus: 200
    });
  }
  function perfPush(ent) { perfEntries.push(ent); }
  root.performance = {
    now: function () { perfTicks += 1; return perfBase + perfTicks * 0.031 + rnd() * 0.07; },
    timeOrigin: Number(E.timeOrigin || 0),
    memory: { jsHeapSizeLimit: Number(E.heapLimit || 4294705152), usedJSHeapSize: 18874368, totalJSHeapSize: 32505856 },
    getEntriesByType: function (type) {
      var out = [], t = String(type);
      for (var i = 0; i < perfEntries.length; i++) if (perfEntries[i].entryType === t) out.push(perfEntries[i]);
      return out;
    },
    getEntriesByName: function (name) {
      var out = [], n = String(name);
      for (var i = 0; i < perfEntries.length; i++) if (perfEntries[i].name === n) out.push(perfEntries[i]);
      return out;
    },
    getEntries: function () { return perfEntries.slice(); },
    mark: function (name) { perfPush({ name: String(name), entryType: "mark", startTime: this.now(), duration: 0 }); },
    measure: function (name) { perfPush({ name: String(name), entryType: "measure", startTime: this.now(), duration: 0 }); },
    clearMarks: function () {},
    clearMeasures: function () {}
  };
  root.PerformanceObserver = function PerformanceObserver(cb) {
    this._cb = (typeof cb === "function") ? cb : function () {};
    this._types = [];
    this.observe = function (opts) {
      var t = opts && opts.type ? String(opts.type) : "";
      if (t) this._types.push(t);
      return undefined;
    };
    this.disconnect = function () { this._types = []; };
    this.takeRecords = function () { return []; };
  };
  root.PerformanceObserverEntryList = function PerformanceObserverEntryList() {
    this.getEntries = function () { return []; };
    this.getEntriesByType = function () { return []; };
    this.getEntriesByName = function () { return []; };
  };

  /* ---------- DOM 元素桩 ---------- */
  function makeEl(tag) {
    var e = {
      tagName: String(tag || "div").toUpperCase(),
      nodeName: String(tag || "div").toUpperCase(),
      nodeType: 1,
      style: {},
      dataset: {},
      children: [],
      attrs: {},
      className: "",
      id: "",
      innerHTML: "",
      outerHTML: "",
      textContent: "",
      value: "",
      checked: false,
      disabled: false,
      tabIndex: 0,
      getAttribute: function (n) { return this.attrs[n] === undefined ? null : this.attrs[n]; },
      setAttribute: function (n, v) { this.attrs[n] = String(v); },
      removeAttribute: function (n) { delete this.attrs[n]; },
      hasAttribute: function (n) { return this.attrs[n] !== undefined; },
      appendChild: function (c) { this.children.push(c); return c; },
      removeChild: function (c) { var i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); return c; },
      insertBefore: function (c) { this.children.push(c); return c; },
      addEventListener: function () {},
      removeEventListener: function () {},
      querySelectorAll: function () { return []; },
      querySelector: function () { return null; },
      getElementsByTagName: function () { return []; },
      getBoundingClientRect: function () {
        return { x: 0, y: 0, width: 0, height: 0, top: 0, right: 0, bottom: 0, left: 0 };
      },
      getContext: function () { return null; },
      toDataURL: function () { return "data:,"; },
      focus: function () {},
      blur: function () {},
      click: function () {},
      dispatchEvent: function () { return true; },
      remove: function () {},
      contains: function () { return false; },
      matches: function () { return false; },
      closest: function () { return null; },
      get clientWidth() { return Number(E.innerWidth || 1920); },
      get clientHeight() { return Number(E.innerHeight || 1080); },
      get offsetWidth() { return Number(E.innerWidth || 1920); },
      get offsetHeight() { return Number(E.innerHeight || 1080); },
      get scrollWidth() { return Number(E.innerWidth || 1920); },
      get scrollHeight() { return Number(E.innerHeight || 1080); },
      get childNodes() { return this.children; },
      get firstChild() { return this.children[0] || null; },
      get lastChild() { return this.children[this.children.length - 1] || null; },
      get parentNode() { return null; },
      get parentElement() { return null; },
      get offsetParent() { return null; }
    };
    return e;
  }
  root.Node = function Node() {};
  root.Element = function Element() {};
  root.HTMLElement = function HTMLElement() {};
  root.HTMLCanvasElement = function HTMLCanvasElement() {};
  root.HTMLInputElement = function HTMLInputElement() {};
  root.Event = function Event(t) { this.type = t || ""; };
  root.MessageEvent = function MessageEvent(t, o) { this.type = t || ""; this.data = (o || {}).data; };
  root.CustomEvent = root.Event;
  root.WebGLRenderingContext = function WebGLRenderingContext() {};
  root.WebGL2RenderingContext = function WebGL2RenderingContext() {};

  var href = String(E.href || "https://chatgpt.com/");
  var host = String(E.host || "chatgpt.com");

  var docEl = makeEl("html");
  var body = makeEl("body");
  var head = makeEl("head");
  var scriptSrcs = (E.scriptSrcs && E.scriptSrcs.length) ? E.scriptSrcs.slice() : ["https://chatgpt.com/_next/static/chunks/main-app.js"];
  var scriptNodes = [];
  for (var sc = 0; sc < scriptSrcs.length; sc++) {
    var sn = makeEl("script");
    sn.src = scriptSrcs[sc];
    sn.attrs.src = scriptSrcs[sc];
    scriptNodes.push(sn);
    head.appendChild(sn);
  }
  root.document = {
    documentElement: docEl,
    body: body,
    head: head,
    scripts: scriptNodes,
    styleSheets: [],
    forms: [],
    images: [],
    links: [],
    createElement: makeEl,
    createElementNS: function (ns, tag) { return makeEl(tag); },
    createTextNode: function (t) { return { nodeValue: String(t), textContent: String(t) }; },
    createDocumentFragment: function () { return makeEl("fragment"); },
    createEvent: function () { return { initEvent: function () {}, initCustomEvent: function () {} }; },
    querySelectorAll: function () { return []; },
    querySelector: function () { return null; },
    getElementsByTagName: function () { return []; },
    getElementsByClassName: function () { return []; },
    getElementById: function () { return null; },
    addEventListener: function () {},
    removeEventListener: function () {},
    hasFocus: function () { return true; },
    elementFromPoint: function () { return body; },
    cookie: "",
    readyState: "complete",
    visibilityState: "visible",
    hidden: false,
    title: String(E.title || "ChatGPT"),
    referrer: "",
    baseURI: href,
    documentURI: href,
    URL: String(E.href || "https://chatgpt.com/"),
    domain: String(E.host || "chatgpt.com"),
    characterSet: "UTF-8",
    contentType: "text/html",
    compatMode: "CSS1Compat",
    activeElement: body,
    currentScript: scriptNodes.length ? scriptNodes[0] : null
  };

  /* ---------- location / history ---------- */
  var href = String(E.href || "https://chatgpt.com/");
  var host = String(E.host || "chatgpt.com");
  root.location = {
    href: href,
    origin: "https://" + host,
    protocol: "https:",
    host: host,
    hostname: host,
    port: "",
    pathname: String(E.pathname || "/"),
    search: String(E.search || ""),
    hash: "",
    toString: function () { return href; },
    assign: function () {},
    replace: function () {},
    reload: function () {}
  };
  root.document.location = root.location;
  root.document.defaultView = root;
  root.history = { length: Number(E.historyLength || 1), state: null, scrollRestoration: "auto", pushState: function () {}, replaceState: function () {}, back: function () {}, forward: function () {}, go: function () {} };

  /* ---------- storage ---------- */
  function makeStorage(init) {
    var data = {};
    if (init) for (var k in init) if (Object.prototype.hasOwnProperty.call(init, k)) data[k] = String(init[k]);
    var st = {
      length: 0,
      key: function (i) { var ks = Object.keys(data); return i < ks.length ? ks[i] : null; },
      getItem: function (q) { return Object.prototype.hasOwnProperty.call(data, q) ? data[q] : null; },
      setItem: function (q, v) { data[q] = String(v); },
      removeItem: function (q) { delete data[q]; },
      clear: function () { data = {}; }
    };
    Object.defineProperty(st, "length", { get: function () { return Object.keys(data).length; }, enumerable: true, configurable: true });
    return st;
  }
  root.localStorage = makeStorage(E.localStorage);
  root.sessionStorage = makeStorage(E.sessionStorage);

  /* ---------- navigator ---------- */
  var ua = String(E.userAgent || "");
  var langs = (E.languages && E.languages.length) ? E.languages.slice() : ["en-US", "en"];
  var nav = {
    userAgent: ua,
    appVersion: ua.replace(/^Mozilla\//, ""),
    appName: "Netscape",
    appCodeName: "Mozilla",
    product: "Gecko",
    productSub: "20030107",
    vendor: String(E.vendor || "Google Inc."),
    vendorSub: "",
    language: String(E.language || langs[0] || "en-US"),
    languages: langs,
    platform: String(E.platform || "Win32"),
    hardwareConcurrency: Number(E.hardwareConcurrency || 8),
    deviceMemory: Number(E.deviceMemory || 8),
    maxTouchPoints: 0,
    webdriver: false,
    cookieEnabled: true,
    onLine: true,
    doNotTrack: null,
    plugins: [],
    mimeTypes: [],
    pdfViewerEnabled: true,
    javaEnabled: function () { return false; },
    sendBeacon: function () { return true; },
    vibrate: function () { return true; },
    getBattery: function () { return Promise.resolve({ charging: true, chargingTime: 0, dischargingTime: Infinity, level: 1 }); },
    getGamepads: function () { return []; },
    getInstalledRelatedApps: function () { return Promise.resolve([]); },
    registerProtocolHandler: function () {},
    canShare: function () { return false; },
    share: function () { return Promise.resolve(); }
  };
  root.navigator = nav;

  /* ---------- screen ---------- */
  root.screen = {
    width: Number(E.screenWidth || 1920),
    height: Number(E.screenHeight || 1080),
    availWidth: Number(E.availWidth || E.screenWidth || 1920),
    availHeight: Number(E.availHeight || 1040),
    availLeft: 0,
    availTop: 0,
    colorDepth: Number(E.colorDepth || 24),
    pixelDepth: Number(E.colorDepth || 24),
    orientation: { type: "landscape-primary", angle: 0, addEventListener: function () {}, removeEventListener: function () {} }
  };

  /* ---------- window 尺寸 / 媒体 ---------- */
  root.devicePixelRatio = Number(E.devicePixelRatio || 1);
  root.innerWidth = Number(E.screenWidth || 1920);
  root.innerHeight = Number(E.screenHeight || 1080) - 40;
  root.outerWidth = Number(E.screenWidth || 1920);
  root.outerHeight = Number(E.screenHeight || 1080);
  root.screenX = 0;
  root.screenY = 0;
  root.scrollX = 0;
  root.scrollY = 0;
  root.pageXOffset = 0;
  root.pageYOffset = 0;
  root.origin = "https://" + host;
  root.isSecureContext = true;
  root.matchMedia = function () {
    return { matches: false, media: "", onchange: null, addListener: function () {}, removeListener: function () {}, addEventListener: function () {}, removeEventListener: function () {}, dispatchEvent: function () { return true; } };
  };
  root.getComputedStyle = function () {
    return { getPropertyValue: function () { return ""; }, length: 0, item: function () { return ""; } };
  };
  root.addEventListener = function () {};
  root.removeEventListener = function () {};
  root.dispatchEvent = function () { return true; };
  root.postMessage = function () {};
  root.open = function () { return null; };
  root.close = function () {};
  root.focus = function () {};
  root.blur = function () {};
  root.print = function () {};
  root.alert = function () {};
  root.confirm = function () { return true; };
  root.prompt = function () { return null; };
  root.scrollTo = function () {};
  root.scrollBy = function () {};
  root.scroll = function () {};
  root.resizeTo = function () {};
  root.moveTo = function () {};
  root.captureEvents = function () {};
  root.releaseEvents = function () {};

  /* ---------- Intl 桩：时区来自 Go ---------- */
  function pad2(n) { return (n < 10 ? "0" : "") + n; }
  var MON = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
  var MON3 = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  var DAY = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  var DAY3 = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  var tzName = String(E.tzName || "UTC");
  var tzOffsetMin = Number(E.tzOffsetMin || 0);
  function partsOf(d) {
    if (H.dateParts) {
      var p = H.dateParts(d);
      if (p) return p;
    }
    return {
      year: d.getUTCFullYear(), month: d.getUTCMonth(), day: d.getUTCDate(), weekday: d.getUTCDay(),
      hour: d.getUTCHours(), minute: d.getUTCMinutes(), second: d.getUTCSeconds(), ms: d.getUTCMilliseconds(),
      tzName: tzName, offsetMin: tzOffsetMin
    };
  }
  function offsetText(min) {
    var sign = min <= 0 ? "+" : "-";
    var a = Math.abs(min);
    return "GMT" + sign + pad2(Math.floor(a / 60)) + pad2(a % 60);
  }
  function dateToString(d) {
    var p = partsOf(d);
    return DAY[p.weekday] + " " + MON3[p.month] + " " + pad2(p.day) + " " + p.year + " " +
      pad2(p.hour) + ":" + pad2(p.minute) + ":" + pad2(p.second) + " " + offsetText(p.offsetMin) +
      " (" + (p.tzName || tzName) + ")";
  }
  function dateToISO(d) { return d.toISOString(); }
  var RealDate = root.Date;
  function DateShim() {
    var d;
    if (arguments.length === 0) d = new RealDate(DateShim.now());
    else if (arguments.length === 1) d = new RealDate(arguments[0]);
    else d = new RealDate(arguments[0], arguments[1], arguments[2] === undefined ? 1 : arguments[2], arguments[3] || 0, arguments[4] || 0, arguments[5] || 0, arguments[6] || 0);
    return d;
  }
  DateShim.prototype = RealDate.prototype;
  DateShim.now = function () { return Number(E.nowMs || 0) || RealDate.now(); };
  DateShim.parse = RealDate.parse;
  DateShim.UTC = RealDate.UTC;
  root.Date = DateShim;
  var proto = RealDate.prototype;
  proto.toString = function () { return dateToString(this); };
  proto.toDateString = function () { var p = partsOf(this); return DAY3[p.weekday] + " " + MON3[p.month] + " " + pad2(p.day) + " " + p.year; };
  proto.toTimeString = function () { var p = partsOf(this); return pad2(p.hour) + ":" + pad2(p.minute) + ":" + pad2(p.second) + " " + offsetText(p.offsetMin) + " (" + (p.tzName || tzName) + ")"; };
  proto.toLocaleString = function () { return dateToString(this); };
  proto.toLocaleDateString = function () { return proto.toDateString.call(this); };
  proto.toLocaleTimeString = function () { return proto.toTimeString.call(this); };
  proto.getTimezoneOffset = function () { return -partsOf(this).offsetMin; };
  proto.getFullYear = function () { return partsOf(this).year; };
  proto.getMonth = function () { return partsOf(this).month; };
  proto.getDate = function () { return partsOf(this).day; };
  proto.getDay = function () { return partsOf(this).weekday; };
  proto.getHours = function () { return partsOf(this).hour; };
  proto.getMinutes = function () { return partsOf(this).minute; };
  proto.getSeconds = function () { return partsOf(this).second; };

  var intl = {
    getCanonicalLocales: function (l) { return Array.isArray(l) ? l.slice() : [l]; },
    DateTimeFormat: function (locales, opts) {
      var o = opts || {};
      this.resolvedOptions = function () {
        return {
          locale: String(E.language || "en-US"),
          calendar: "gregory",
          numberingSystem: "latn",
          timeZone: String(o.timeZone || E.timezone || tzName),
          hour12: false
        };
      };
      this.format = function (d) { return dateToString(d === undefined ? new RealDate(DateShim.now()) : new RealDate(d)); };
      this.formatToParts = function (d) {
        var p = partsOf(new RealDate(d === undefined ? DateShim.now() : d));
        return [
          { type: "month", value: MON3[p.month] }, { type: "literal", value: " " },
          { type: "day", value: pad2(p.day) }, { type: "literal", value: ", " },
          { type: "year", value: String(p.year) }, { type: "literal", value: " " },
          { type: "hour", value: pad2(p.hour) }, { type: "literal", value: ":" },
          { type: "minute", value: pad2(p.minute) }, { type: "literal", value: ":" },
          { type: "second", value: pad2(p.second) }
        ];
      };
      this.formatRange = function (a, b) { return this.format(a) + " – " + this.format(b); };
      this.formatRangeToParts = function (a, b) { return this.formatToParts(a); };
    },
    NumberFormat: function (locales, opts) {
      this.format = function (v) { return String(v); };
      this.formatToParts = function (v) { return [{ type: "integer", value: String(v) }]; };
      this.resolvedOptions = function () { return { locale: String(E.language || "en-US"), numberingSystem: "latn", style: (opts || {}).style || "decimal" }; };
    },
    Collator: function () {
      this.compare = function (a, b) { return a < b ? -1 : a > b ? 1 : 0; };
      this.resolvedOptions = function () { return { locale: String(E.language || "en-US") }; };
    },
    ListFormat: function () {
      this.format = function (arr) { return (arr || []).join(", "); };
      this.formatToParts = function (arr) { return [{ type: "element", value: (arr || []).join(", ") }]; };
      this.resolvedOptions = function () { return { locale: String(E.language || "en-US") }; };
    },
    RelativeTimeFormat: function () {
      this.format = function (v, u) { return String(v) + " " + String(u); };
      this.resolvedOptions = function () { return { locale: String(E.language || "en-US") }; };
    },
    PluralRules: function () { this.select = function (n) { return n === 1 ? "one" : "other"; }; this.resolvedOptions = function () { return { locale: String(E.language || "en-US") }; }; },
    Segmenter: function () { this.segment = function (s) { return []; }; }
  };
  intl.DateTimeFormat.prototype = {};
  intl.NumberFormat.prototype = {};
  try { root.Intl = intl; } catch (e) {}

  /* ---------- URL ---------- */
  if (typeof root.URL !== "function") {
    root.URL = function URL(u, base) {
      var full = String(u);
      if (base && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(full)) full = String(base).replace(/\/+$/, "") + "/" + full.replace(/^\/+/, "");
      var m = /^([a-zA-Z][a-zA-Z0-9+.-]*:)\/\/([^\/?#]+)([^?#]*)(\?[^#]*)?(#.*)?$/.exec(full) || [];
      this.href = full;
      this.protocol = m[1] || "https:";
      this.host = m[2] || host;
      this.hostname = (m[2] || host).split(":")[0];
      this.port = ((m[2] || "").split(":")[1] || "");
      this.pathname = m[3] || "/";
      this.search = m[4] || "";
      this.hash = m[5] || "";
      this.origin = this.protocol + "//" + this.host;
      this.searchParams = new URLSearchParams(this.search);
      this.toString = function () { return full; };
      this.toJSON = function () { return full; };
    };
  }
  if (typeof root.URLSearchParams !== "function") {
    root.URLSearchParams = function URLSearchParams(s) {
      var pairs = [];
      String(s || "").replace(/^\?/, "").split("&").forEach(function (kv) {
        if (!kv) return;
        var i = kv.indexOf("=");
        pairs.push([i < 0 ? kv : kv.slice(0, i), i < 0 ? "" : kv.slice(i + 1)]);
      });
      this.get = function (k) { for (var i = 0; i < pairs.length; i++) if (pairs[i][0] === k) return decodeURIComponent(pairs[i][1]); return null; };
      this.getAll = function (k) { var r = []; for (var i = 0; i < pairs.length; i++) if (pairs[i][0] === k) r.push(decodeURIComponent(pairs[i][1])); return r; };
      this.has = function (k) { return this.get(k) !== null; };
      this.set = function (k, v) { this.delete(k); pairs.push([k, encodeURIComponent(v)]); };
      this.append = function (k, v) { pairs.push([k, encodeURIComponent(v)]); };
      this.delete = function (k) { pairs = pairs.filter(function (p) { return p[0] !== k; }); };
      this.toString = function () { return pairs.map(function (p) { return p[0] + "=" + p[1]; }).join("&"); };
      Object.defineProperty(this, "size", { get: function () { return pairs.length; } });
    };
  }

  /* ---------- 会话遥测键（DX 程序会读） ---------- */
  var telemetry = E.telemetry || {};
  for (var tk in telemetry) if (Object.prototype.hasOwnProperty.call(telemetry, tk)) root[tk] = telemetry[tk];

  /* ---------- window 构造器 / 原生函数表面 ----------
     真 Chrome 的 window 上有 700+ 个构造器。DX 的表面采样会枚举这些名字，
     上下文被裁剪过时载荷会明显变薄。这里按真机名单补齐，保持 name/toString 像原生。 */
  function makeNativeStub(name) {
    var fn = function () { return {}; };
    try { Object.defineProperty(fn, "name", { value: name }); } catch (e) {}
    try {
      Object.defineProperty(fn, "toString", {
        value: function () { return "function " + name + "() { [native code] }"; }
      });
    } catch (e) {}
    return fn;
  }
  (function () {
    var props = E.windowProps;
    if (!props || !props.length) return;
    for (var i = 0; i < props.length; i++) {
      var nm = String(props[i] || "");
      if (!nm) continue;
      if (typeof root[nm] !== "undefined") continue;
      root[nm] = makeNativeStub(nm);
    }
    var fns = ["alert", "confirm", "prompt", "open", "close", "print", "stop", "focus", "blur",
      "getSelection", "find", "scroll", "moveTo", "moveBy", "resizeTo", "resizeBy",
      "structuredClone", "reportError", "createImageBitmap", "getComputedStyle", "matchMedia"];
    for (var j = 0; j < fns.length; j++) {
      if (typeof root[fns[j]] !== "function") root[fns[j]] = makeNativeStub(fns[j]);
    }
  })();

  /* ---------- console ---------- */
  root.console = root.console || {};
  ["log", "warn", "error", "info", "debug", "trace", "dir", "table", "group", "groupEnd", "time", "timeEnd", "assert"].forEach(function (m) {
    if (typeof root.console[m] !== "function") root.console[m] = function () {};
  });
})();
