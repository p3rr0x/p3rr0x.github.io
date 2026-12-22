const { app, BrowserWindow } = require('electron');


function createWindow() {
    const win = new BrowserWindow({
        width: 800,
        height: 600,
    });

    win.loadFile('v8_blog.html');
    //win.loadFile('test2.html');
    //win.loadURL('http://127.0.0.1:8080/win1.html');
    //win.loadURL('http://127.0.0.1:8080/');
    //win.loadURL('http://127.0.0.1:8080/sbx.html');
    //win.loadURL('http://127.0.0.1:8080/test2.html');
    //pocurl
    //win.loadURL('https://test.p3rr0ipc.com:8080/test2.html');
    //open multiple renderer
    //win.loadURL('https://test.p3rr0ipc.com:8080/win1.html');
    //manual devtools reload
    //win.loadURL('https://test.p3rr0ipc.com:8080/winx.html');

    //win.loadURL('https://google.com/1');
}

app.whenReady().then(() => {
    createWindow();

    app.on('activate', () => {
        if (BrowserWindow.getAllWindows().length === 0) {
            createWindow();
        }
    });
});

app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
        app.quit();
    }
});