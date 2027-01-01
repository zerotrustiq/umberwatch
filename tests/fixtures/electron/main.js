// Fixture app (data only, never run by the tests). Run by hand with
// `electron main.js --log-net-log=netlog.json --net-log-capture-mode=Everything --disable-http2 --disable-quic`
// to regenerate netlog.json: the net.request POST goes through Chromium and is logged; the Node fetch
// uses Node's own sockets and never appears in the log.
const { app, net } = require('electron');

app.whenReady().then(async () => {
  const req = net.request({ method: 'POST', url: 'https://fixture.test/net-request' });
  req.setHeader('Content-Type', 'application/json');
  req.end(JSON.stringify({ via: 'electron-net' }));
  await fetch('https://fixture.test/node-fetch', { method: 'POST', body: 'via=node-fetch' });
  setTimeout(() => app.quit(), 2000);
});
