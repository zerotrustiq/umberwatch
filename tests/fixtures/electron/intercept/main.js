// Intercept fixture (Phase 6 Task 6, data only). CI copies this folder to resources/app of an Electron
// build installed at the claude-desktop Linux path; crates/cli/tests/intercept_e2e.rs then runs
// `umberwatch record claude-desktop --intercept`. Every request goes to UMBERWATCH_FIXTURE_URL, a
// loopback server the test runs. When all four are done the fixture writes UMBERWATCH_FIXTURE_DONE.
const { app, net, BrowserWindow } = require('electron');
const https = require('https');
const fs = require('fs');

const base = process.env.UMBERWATCH_FIXTURE_URL;
const done = process.env.UMBERWATCH_FIXTURE_DONE;

// Node https: honours HTTPS_PROXY only where the bundled Node supports NODE_USE_ENV_PROXY.
function nodePost(path, agent, holdMs) {
  return new Promise((resolve) => {
    const req = https.request(base + path, { method: 'POST', agent }, (res) => {
      res.resume();
      res.on('end', () => resolve(`${path}: HTTP ${res.statusCode} (remote ${req.remote || 'none'})`));
    });
    req.on('socket', (s) => s.on('connect', () => (req.remote = `${s.remoteAddress}:${s.remotePort}`)));
    req.on('error', (e) => resolve(`${path}: ${e.code || e.message} (remote ${req.remote || 'none'})`));
    req.flushHeaders();
    // Held open so the one-second connection watch sees the socket.
    setTimeout(() => req.end('via=' + path), holdMs);
  });
}

app.whenReady().then(async () => {
  const win = new BrowserWindow({ show: false });
  await win.loadURL('data:text/html,<html></html>');
  await win.webContents.executeJavaScript(
    `fetch(${JSON.stringify(base + '/renderer-fetch')}, { method: 'POST', mode: 'no-cors', body: 'via=renderer' }).catch(() => {})`
  );
  await new Promise((resolve) => {
    const req = net.request({ method: 'POST', url: base + '/net-request' });
    req.on('response', (res) => {
      res.on('data', () => {});
      res.on('end', resolve);
    });
    req.on('error', resolve);
    req.end('via=net-request');
  });
  const results = [await nodePost('/node-https', undefined, 0)];
  // Its own agent ignores the proxy variables, so it goes out directly; the session CA is not in its roots.
  results.push(await nodePost('/node-direct', new https.Agent({ rejectUnauthorized: false }), 2500));
  // How each Node call ended, for the test's failure message.
  fs.writeFileSync(done, results.join('\n'));
});
