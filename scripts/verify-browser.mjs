import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

const port = Number(process.env.PASTE_PRIVACY_PORT || 5181);
const targetUrl = process.env.PASTE_PRIVACY_URL || `http://127.0.0.1:${port}/`;
const chromePath =
  process.env.CHROME_PATH ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const userDataDir = await mkdtemp(join(tmpdir(), "paste-privacy-chrome-"));

let chrome;
let server;

try {
  if (!process.env.PASTE_PRIVACY_URL) {
    server = spawn("python3", ["-m", "http.server", String(port), "--bind", "127.0.0.1"], {
      stdio: ["ignore", "ignore", "pipe"]
    });
    await waitForServer(targetUrl);
  }

  const browserWs = await launchChrome();
  const cdp = await connectCdp(browserWs);
  const desktop = await runViewportCheck(cdp, {
    name: "desktop",
    width: 1280,
    height: 860,
    mobile: false,
    screenshot: process.env.SAVE_SCREENSHOT
  });
  const mobile = await runViewportCheck(cdp, {
    name: "mobile",
    width: 390,
    height: 844,
    mobile: true,
    screenshot: process.env.SAVE_MOBILE_SCREENSHOT
  });
  await cdp.close();

  if (!desktop.ok || !mobile.ok) {
    throw new Error(JSON.stringify({ desktop, mobile }, null, 2));
  }

  console.log(
    `browser ok: desktop findings=${desktop.findings}, mobile overflow=${mobile.overflow}, screenshots=${desktop.screenshot},${mobile.screenshot}`
  );
} finally {
  if (chrome && !chrome.killed) chrome.kill("SIGTERM");
  if (server && !server.killed) server.kill("SIGTERM");
  await rm(userDataDir, { recursive: true, force: true });
}

async function waitForServer(url) {
  const deadline = Date.now() + 10000;
  let lastError;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch (error) {
      lastError = error;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  throw lastError || new Error(`Timed out waiting for ${url}`);
}

async function launchChrome() {
  const args = [
    "--headless=new",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-background-networking",
    "--remote-debugging-port=0",
    `--user-data-dir=${userDataDir}`,
    "about:blank"
  ];

  chrome = spawn(chromePath, args, { stdio: ["ignore", "ignore", "pipe"] });
  chrome.on("exit", (code) => {
    if (code !== 0 && code !== null) console.error(`Chrome exited with code ${code}`);
  });

  return new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Timed out waiting for Chrome DevTools")), 10000);
    chrome.stderr.on("data", (chunk) => {
      const match = String(chunk).match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        clearTimeout(timeout);
        resolve(match[1]);
      }
    });
    chrome.on("error", reject);
  });
}

function connectCdp(wsUrl) {
  const socket = new WebSocket(wsUrl);
  let nextId = 1;
  const pending = new Map();
  const waiters = [];

  socket.addEventListener("message", (event) => {
    const message = JSON.parse(event.data);
    if (message.id && pending.has(message.id)) {
      const { resolve, reject } = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) reject(new Error(message.error.message));
      else resolve(message.result || {});
      return;
    }

    for (const waiter of [...waiters]) {
      const sameMethod = waiter.method === message.method;
      const sameSession = !waiter.sessionId || waiter.sessionId === message.sessionId;
      if (sameMethod && sameSession) {
        clearTimeout(waiter.timeout);
        waiters.splice(waiters.indexOf(waiter), 1);
        waiter.resolve(message.params || {});
      }
    }
  });

  const open = new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });

  return open.then(() => ({
    send(method, params = {}, sessionId) {
      const id = nextId++;
      const payload = sessionId ? { id, method, params, sessionId } : { id, method, params };
      socket.send(JSON.stringify(payload));
      return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
    },
    waitFor(method, sessionId, timeoutMs = 10000) {
      return new Promise((resolve, reject) => {
        const waiter = {
          method,
          sessionId,
          resolve,
          timeout: setTimeout(() => {
            waiters.splice(waiters.indexOf(waiter), 1);
            reject(new Error(`Timed out waiting for ${method}`));
          }, timeoutMs)
        };
        waiters.push(waiter);
      });
    },
    close() {
      socket.close();
    }
  }));
}

async function runViewportCheck(cdp, viewport) {
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  await cdp.send("Page.enable", {}, sessionId);
  await cdp.send("Runtime.enable", {}, sessionId);
  await cdp.send(
    "Emulation.setDeviceMetricsOverride",
    {
      width: viewport.width,
      height: viewport.height,
      deviceScaleFactor: viewport.mobile ? 2 : 1,
      mobile: viewport.mobile
    },
    sessionId
  );

  const loaded = cdp.waitFor("Page.loadEventFired", sessionId);
  await cdp.send("Page.navigate", { url: targetUrl }, sessionId);
  await loaded;

  const details = await evaluate(
    cdp,
    sessionId,
    `(() => {
      const byTest = (id) => document.querySelector('[data-testid="' + id + '"]');
      byTest('source-text').value = [
        'Please redact jane@example.com before posting.',
        'Key: sk-demo1234567890abcdef1234567890abc',
        'Private URL http://10.1.2.3/admin and card 4242 4242 4242 4242.'
      ].join('\\n');
      byTest('source-text').dispatchEvent(new Event('input', { bubbles: true }));
      byTest('scan-button').click();
      const safe = byTest('safe-text').value;
      const report = byTest('report-text').value;
      const scanRect = byTest('scan-button').getBoundingClientRect();
      return {
        title: document.title,
        findings: Number(byTest('finding-count').textContent),
        risk: byTest('risk-label').textContent,
        safeHasLabels: safe.includes('[REDACTED:'),
        safeLeaksKey: safe.includes('sk-demo1234567890abcdef1234567890abc'),
        reportHasChecklist: report.includes('## Before sharing'),
        overflow: Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth),
        scanVisible: scanRect.top >= 0 && scanRect.top < window.innerHeight,
        status: byTest('status').textContent
      };
    })()`
  );

  const screenshot = viewport.screenshot || join(tmpdir(), `paste-privacy-${viewport.name}.png`);
  const screenshotResult = await cdp.send(
    "Page.captureScreenshot",
    { format: "png", captureBeyondViewport: false },
    sessionId
  );
  const screenshotBuffer = Buffer.from(screenshotResult.data, "base64");
  if (viewport.screenshot) {
    await mkdir(dirname(viewport.screenshot), { recursive: true });
    await writeFile(viewport.screenshot, screenshotBuffer);
  }

  return {
    ...details,
    screenshot,
    ok:
      details.title === "Paste Privacy Card" &&
      details.findings >= 4 &&
      details.risk === "High" &&
      details.safeHasLabels &&
      !details.safeLeaksKey &&
      details.reportHasChecklist &&
      details.overflow === 0 &&
      details.scanVisible
  };
}

async function evaluate(cdp, sessionId, expression) {
  const result = await cdp.send(
    "Runtime.evaluate",
    {
      expression,
      awaitPromise: true,
      returnByValue: true
    },
    sessionId
  );
  if (result.exceptionDetails) {
    throw new Error(result.exceptionDetails.text || "Browser evaluation failed");
  }
  return result.result.value;
}
