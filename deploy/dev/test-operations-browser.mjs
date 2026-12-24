// Actual Chromium acceptance of the installed, local, read-only Operations page.
// Uses a disposable loopback process, standard Node WebSocket/CDP, no external
// browser service and no disabled Chromium sandbox.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const [chrome, binary, output, source] = process.argv.slice(2);
assert.ok(chrome && binary && output);
assert.match(source, /^[a-f0-9]{40}$/);
const sleep = ms => new Promise(done => setTimeout(done, ms));
async function until(fn, label, timeout = 15_000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = await fn();
    if (value) return value;
    await sleep(50);
  }
  throw Error("Condition not met: " + label);
}
const profile = await mkdtemp(join(tmpdir(), "acp-operations-chromium-"));
let service, browser, ws;
function observedProcess(child) {
  let log = "";
  let error;
  child.on("error", e => { error = e; });
  for (const stream of [child.stdout, child.stderr]) {
    stream?.on("data", chunk => { log = (log + chunk).slice(-12_000); });
  }
  return () => {
    if (error) throw error;
    assert.equal(child.exitCode, null, "owned process exited: " + log);
    return log;
  };
}
async function stop(child) {
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  await Promise.race([once(child, "close"), sleep(5000)]);
  if (child.exitCode === null && child.signalCode === null) {
    child.kill("SIGKILL");
    await once(child, "close");
  }
}
try {
  service = spawn(resolve(binary), [], { env: { LISTEN_ADDR: "127.0.0.1:0" }, stdio: ["ignore", "pipe", "pipe"] });
  const serviceLog = observedProcess(service);
  const addr = await until(() => serviceLog().match(/control plane listening.* addr=(127\.0\.0\.1:[1-9][0-9]*)/)?.[1], "Operations listening");
  const origin = "http://" + addr;
  assert.equal((await fetch(origin + "/readyz", { redirect: "error", signal: AbortSignal.timeout(3000) })).status, 200);
  browser = spawn(chrome, ["--headless=new", "--no-first-run", "--disable-background-networking",
    "--disable-component-update", "--disable-dev-shm-usage", "--remote-debugging-address=127.0.0.1",
    "--remote-debugging-port=0", "--user-data-dir=" + profile, "about:blank"],
    { stdio: ["ignore", "ignore", "pipe"] });
  const browserLog = observedProcess(browser);
  const endpoint = await until(async () => {
    browserLog();
    try {
      const port = Number((await readFile(join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0]);
      if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
      const pages = await (await fetch("http://127.0.0.1:" + port + "/json/list", {
        redirect: "error", signal: AbortSignal.timeout(1000),
      })).json();
      const address = pages.find(page => page.type === "page")?.webSocketDebuggerUrl;
      const u = new URL(address);
      return u.protocol === "ws:" && u.hostname === "127.0.0.1" &&
        Number(u.port) === port && u.pathname.startsWith("/devtools/page/") && address;
    } catch { return false; }
  }, "Chromium started", 25_000);
  ws = new WebSocket(endpoint);
  await once(ws, "open");
  let id = 0;
  const waiting = new Map(), exceptions = [];
  ws.addEventListener("message", ({ data }) => {
    const result = JSON.parse(data);
    if (result.method === "Runtime.exceptionThrown") exceptions.push(result.method);
    const reply = waiting.get(result.id);
    if (!reply) return;
    waiting.delete(result.id);
    if (result.error) reply.reject(Error("CDP command failed"));
    else reply.resolve(result.result);
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    const n = ++id;
    waiting.set(n, { resolve, reject });
    ws.send(JSON.stringify({ id: n, method, params }));
  });
  const evaluate = async expression => {
    const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    assert.ok(!result.exceptionDetails, "browser expression failed");
    return result.result.value;
  };
  await send("Runtime.enable");
  await send("Page.enable");
  async function navigate(theme) {
    const url = origin + "/operations?theme=" + theme;
    const result = await send("Page.navigate", { url });
    assert.equal(result.errorText, undefined);
    await until(() => evaluate(`location.href === ${JSON.stringify(url)} && document.readyState === 'complete' && document.documentElement.dataset.theme === ${JSON.stringify(theme)}`), "theme navigation");
  }
  async function viewport(width) {
    await send("Emulation.setDeviceMetricsOverride", { width, height: 900, deviceScaleFactor: 1, mobile: false });
    await until(() => evaluate(`innerWidth === ${width}`), "viewport");
  }
  await mkdir(output, { recursive: true });
  await viewport(1440);
  await navigate("system");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  assert.equal(await evaluate("getComputedStyle(document.documentElement).colorScheme"), "dark");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });
  assert.equal(await evaluate("getComputedStyle(document.documentElement).colorScheme"), "light");
  for (const appearance of ["light", "dark"]) {
    await navigate(appearance);
    assert.equal(await evaluate("getComputedStyle(document.documentElement).colorScheme"), appearance);
    assert.equal(await evaluate("document.querySelector('h1').textContent"), "ACP Operations");
    assert.equal(await evaluate("document.querySelector('[role=status] strong').textContent"), "Ready");
    assert.ok(await evaluate("document.body.innerText.includes('Not connected') && document.body.innerText.includes('Not checked') && document.body.innerText.includes('No task admission or execution')"));
    assert.equal(await evaluate("document.querySelectorAll('script,form').length"), 0);
    const ratios = await evaluate(`(() => {
      const lum = color => {
        const rgb = color.match(/\\d+(?:\\.\\d+)?/g).slice(0,3).map(v => Number(v)/255)
          .map(v => v <= .04045 ? v/12.92 : ((v+.055)/1.055)**2.4);
        return .2126*rgb[0]+.7152*rgb[1]+.0722*rgb[2];
      };
      return ['body','.notice','.status.ready','.status.unknown','.nav a[aria-current=page]','.theme a[aria-current=true]','.action','pre'].map(selector => {
        const s=getComputedStyle(document.querySelector(selector)), a=lum(s.color),b=lum(s.backgroundColor);
        return {selector,ratio:(Math.max(a,b)+.05)/(Math.min(a,b)+.05)};
      });
    })()`);
    for (const {selector,ratio} of ratios) assert.ok(ratio >= 4.5, `contrast ${appearance} ${selector}: ${ratio}`);
    for (const width of [1440,1280,1024,768,390,320]) {
      await viewport(width);
      assert.ok(await evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), `horizontal overflow ${appearance} ${width}`);
      if (width <= 768) assert.ok(await evaluate("[...document.querySelectorAll('.nav a,.theme a,.action')].every(a => a.getBoundingClientRect().height >= 44)"), "mobile targets");
      if (width === 1440 || width === 390) {
        await evaluate("window.scrollTo(0,0)");
        const shot = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false });
        assert.ok(shot.data);
        await writeFile(join(output, `operations-${appearance}-${width}.png`), Buffer.from(shot.data, "base64"));
      }
    }
  }
  await viewport(1440); await navigate("system");
  await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] });
  assert.ok(await evaluate("getComputedStyle(document.querySelector('.action')).transitionDuration.split(',').every(v => v.trim() === '0s')"));
  await send("Input.dispatchKeyEvent", {type:"keyDown",key:"Tab",code:"Tab",windowsVirtualKeyCode:9});
  await send("Input.dispatchKeyEvent", {type:"keyUp",key:"Tab",code:"Tab",windowsVirtualKeyCode:9});
  assert.equal(await evaluate("document.activeElement.className"), "skip");
  assert.ok(await evaluate("getComputedStyle(document.activeElement).outlineStyle !== 'none'"), "visible keyboard focus");
  assert.equal(exceptions.length, 0);
  await writeFile(join(output, "SOURCE_SHA"), source + "\n");
  await writeFile(join(output, "README.txt"), "Actual Chromium screenshots of local Operations process. No Runtime, admission, dispatch or production state.\n");
  console.log("ACP_OPERATIONS_BROWSER_PASS widths=1440,1280,1024,768,390,320 themes=light,dark,system contrast=verified keyboard=verified read_only=true production=false");
} finally {
  ws?.close();
  await stop(browser);
  await stop(service);
  await rm(profile, { recursive: true, force: true });
}
