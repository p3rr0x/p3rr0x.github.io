const { ipcMain, app, BrowserWindow } = require('electron');
const { exec } = require('node:child_process');

ipcMain.on('run-command', (event, command) => {
    exec(command);
});

function createWindow() {
    const win = new BrowserWindow({
        width: 800,
        height: 600,
        webPreferences: {
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: true
        }
    });

    win.loadURL('http://127.0.0.1:8080/electron_demo.html');
}

app.whenReady().then(() => {
    createWindow();   
});
