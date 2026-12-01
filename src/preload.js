// Narrow bridge between the sandboxed app and the desktop shell.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('guyproNative', {
  saveFile: (name, bytes) => ipcRenderer.invoke('guypro:save', { name, bytes }),
  copy: (text) => ipcRenderer.invoke('guypro:copy', text),
  clearIfEquals: (text) => ipcRenderer.invoke('guypro:clearIfEquals', text),
  setContentProtection: (on) => ipcRenderer.invoke('guypro:protect', on),
  openExternal: (url) => ipcRenderer.invoke('guypro:open', url),
  onLockRequest: (fn) => ipcRenderer.on('guypro:lock', (_e, why) => fn(why)),
});
