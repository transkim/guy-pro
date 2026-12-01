// GUY PRO desktop (Windows) shell. The whole app runs in a sandboxed renderer;
// this process only serves the app files and offers save-file / clipboard helpers.
const { app, BrowserWindow, ipcMain, shell, dialog, clipboard, protocol, net, session, powerMonitor, Menu } = require('electron');
const path = require('path');
const fs = require('fs');
const { pathToFileURL } = require('url');

const APP_DIR = path.join(__dirname, '..', 'app');
const ORIGIN = 'app://guypro';
let win = null;

protocol.registerSchemesAsPrivileged([{ scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true } }]);

if (!app.requestSingleInstanceLock()) app.quit();
else app.on('second-instance', () => { if (win) { if (win.isMinimized()) win.restore(); win.focus(); } });

app.setAppUserModelId('app.guypro.desktop');
Menu.setApplicationMenu(null);

const SECURITY_HEADERS = {
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; connect-src 'self' https://api.pwnedpasswords.com; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

function createWindow() {
  win = new BrowserWindow({
    width: 1360, height: 880, minWidth: 380, minHeight: 600,
    title: 'GUY PRO',
    icon: path.join(APP_DIR, 'img', 'icon-512.png'),
    backgroundColor: '#070d24',
    autoHideMenuBar: true,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true, nodeIntegration: false, sandbox: true,
      webSecurity: true, spellcheck: false, devTools: !app.isPackaged,
    },
  });
  win.setContentProtection(true); // hidden from screenshots until the vault says otherwise
  win.once('ready-to-show', () => win.show());
  win.loadURL(ORIGIN + '/index.html');
  win.webContents.setWindowOpenHandler(({ url }) => {
    if (/^https:\/\//i.test(url)) shell.openExternal(url);
    return { action: 'deny' };
  });
  win.webContents.on('will-navigate', (e, url) => { if (!url.startsWith(ORIGIN + '/')) e.preventDefault(); });
  win.on('closed', () => { win = null; });
}

app.whenReady().then(() => {
  protocol.handle('app', (req) => {
    const u = new URL(req.url);
    if (u.host !== 'guypro') return new Response('Not found', { status: 404 });
    const file = path.normalize(path.join(APP_DIR, decodeURIComponent(u.pathname)));
    if (!file.startsWith(APP_DIR + path.sep)) return new Response('Forbidden', { status: 403 });
    return net.fetch(pathToFileURL(file).toString()).then((res) => {
      const headers = new Headers(res.headers);
      for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
      if (file.endsWith('.mjs')) headers.set('Content-Type', 'text/javascript');
      return new Response(res.body, { status: res.status, headers });
    });
  });
  // No camera, microphone, location, notifications... A password manager needs none of them.
  session.defaultSession.setPermissionRequestHandler((_wc, perm, cb) => cb(perm === 'clipboard-sanitized-write'));
  session.defaultSession.setPermissionCheckHandler((_wc, perm) => perm === 'clipboard-sanitized-write');
  createWindow();

  // Lock the vault when Windows locks or sleeps.
  const lock = (why) => { if (win) win.webContents.send('guypro:lock', why); };
  powerMonitor.on('lock-screen', () => lock('screen'));
  powerMonitor.on('suspend', () => lock('suspend'));
});

app.on('web-contents-created', (_e, wc) => {
  wc.on('will-attach-webview', (e) => e.preventDefault());
});

const fromRenderer = (e) => e.senderFrame && e.senderFrame.url.startsWith(ORIGIN + '/');

ipcMain.handle('guypro:save', async (e, { name, bytes }) => {
  if (!fromRenderer(e)) return { saved: false };
  const safe = String(name).replace(/[\\/:*?"<>|]/g, '_').slice(0, 120);
  const ext = path.extname(safe).slice(1) || 'txt';
  const r = await dialog.showSaveDialog(win, {
    defaultPath: path.join(app.getPath('documents'), safe),
    filters: [{ name: ext.toUpperCase(), extensions: [ext] }],
  });
  if (r.canceled || !r.filePath) return { saved: false };
  // Written once, straight from memory to the chosen file. No temporary copies.
  fs.writeFileSync(r.filePath, Buffer.from(bytes), { mode: 0o600 });
  return { saved: true, where: r.filePath };
});

let lastCopied = null;
ipcMain.handle('guypro:copy', (e, text) => { if (fromRenderer(e)) { lastCopied = String(text); clipboard.writeText(lastCopied); } });
ipcMain.handle('guypro:clearIfEquals', (e, text) => {
  if (fromRenderer(e) && clipboard.readText() === String(text)) clipboard.clear();
});
ipcMain.handle('guypro:protect', (e, on) => { if (fromRenderer(e) && win) win.setContentProtection(!!on); });
ipcMain.handle('guypro:open', (e, url) => { if (fromRenderer(e) && /^https?:\/\//i.test(url)) shell.openExternal(url); });

app.on('window-all-closed', () => {
  // Don't leave a copied password behind after the app closes.
  if (lastCopied !== null && clipboard.readText() === lastCopied) clipboard.clear();
  app.quit();
});
