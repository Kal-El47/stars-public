// STARS Terminal — Electron Main Process
// Station Terminal Access & Retrieval System
// Wraps the Express server in a standalone desktop app window.
//
// Phase 1: Basic Electron wrapper.
// - Starts the Express server in-process on an available port (3000 preferred)
// - Opens the STARS interface in a BrowserWindow (no browser needed)
// - Minimal menu bar: File > Quit, View > Reload, Help > About
// - System tray and auto-start on boot are Phase 2.

const { app, BrowserWindow, Menu, dialog, shell } = require('electron');
const path = require('path');
const net = require('net');

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const DEFAULT_PORT = 3000;
const MAX_PORT_ATTEMPTS = 10; // Try 3000-3009 before giving up
const WINDOW_WIDTH = 1280;
const WINDOW_HEIGHT = 800;
const WINDOW_MIN_WIDTH = 900;
const WINDOW_MIN_HEIGHT = 600;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

let mainWindow = null;
let serverPort = null;
let httpServer = null;

// ---------------------------------------------------------------------------
// Port finder — try DEFAULT_PORT, then increment until one is free
// ---------------------------------------------------------------------------

function isPortFree(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.once('listening', () => {
      server.close(() => resolve(true));
    });
    server.listen(port, '127.0.0.1');
  });
}

async function findAvailablePort(startPort) {
  for (let i = 0; i < MAX_PORT_ATTEMPTS; i++) {
    const port = startPort + i;
    if (await isPortFree(port)) {
      return port;
    }
  }
  throw new Error(`No available port found in range ${startPort}-${startPort + MAX_PORT_ATTEMPTS - 1}`);
}

// ---------------------------------------------------------------------------
// Server startup — require server.js and start it in-process
// ---------------------------------------------------------------------------

async function startStarsServer() {
  const port = await findAvailablePort(DEFAULT_PORT);
  const { startServer } = require('./server.js');
  httpServer = await startServer(port);
  serverPort = port;
  console.log(`[Electron] STARS server running on port ${port}`);
  return port;
}

// ---------------------------------------------------------------------------
// Window creation
// ---------------------------------------------------------------------------

function createWindow() {
  mainWindow = new BrowserWindow({
    width: WINDOW_WIDTH,
    height: WINDOW_HEIGHT,
    minWidth: WINDOW_MIN_WIDTH,
    minHeight: WINDOW_MIN_HEIGHT,
    title: 'STARS Terminal — Starbase Waypoint',
    backgroundColor: '#0D1B16', // Deep Forest bg — matches STARS theme
    show: false, // Show after content loads to avoid white flash
    webPreferences: {
      nodeIntegration: false, // Security: no Node.js in renderer
      contextIsolation: true, // Security: isolate preload from page
      // No preload script in Phase 1 — the page is a plain web app
    },
  });

  // Load the STARS interface from the local Express server
  const url = `http://localhost:${serverPort}`;
  console.log(`[Electron] Loading ${url}`);
  mainWindow.loadURL(url);

  // Show the window once content is ready (avoids white flash)
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    // Focus the window on launch
    mainWindow.focus();
  });

  // Open external links (e.g. muse.ai from the COMPUTER button) in the
  // user's default browser instead of navigating the STARS window away.
  mainWindow.webContents.setWindowOpenHandler(({ url: targetUrl }) => {
    // Allow same-origin navigation (localhost) in the window itself.
    // External URLs open in the default browser.
    try {
      const parsed = new URL(targetUrl);
      const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
      if (isLocal) {
        return { action: 'allow' };
      }
    } catch (e) {
      // Malformed URL — deny
      return { action: 'deny' };
    }
    shell.openExternal(targetUrl);
    return { action: 'deny' };
  });

  // Handle in-page navigation to external URLs (e.g. <a target="_blank">).
  mainWindow.webContents.on('will-navigate', (event, targetUrl) => {
    try {
      const parsed = new URL(targetUrl);
      const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
      if (!isLocal) {
        event.preventDefault();
        shell.openExternal(targetUrl);
      }
    } catch (e) {
      event.preventDefault();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

// ---------------------------------------------------------------------------
// Menu bar — minimal: File, View, Help
// ---------------------------------------------------------------------------

function buildMenu() {
  const template = [
    {
      label: 'File',
      submenu: [
        {
          label: 'Reload Station Data',
          accelerator: 'CmdOrCtrl+R',
          click: () => {
            if (mainWindow) mainWindow.reload();
          },
        },
        { type: 'separator' },
        {
          label: 'Quit',
          accelerator: 'CmdOrCtrl+Q',
          click: () => app.quit(),
        },
      ],
    },
    {
      label: 'View',
      submenu: [
        {
          label: 'Reload',
          accelerator: 'F5',
          click: () => {
            if (mainWindow) mainWindow.reload();
          },
        },
        {
          label: 'Toggle Developer Tools',
          accelerator: 'F12',
          click: () => {
            if (mainWindow) mainWindow.webContents.toggleDevTools();
          },
        },
        { type: 'separator' },
        { role: 'resetZoom' },
        { role: 'zoomIn' },
        { role: 'zoomOut' },
        { type: 'separator' },
        { role: 'togglefullscreen' },
      ],
    },
    {
      label: 'Help',
      submenu: [
        {
          label: 'About STARS',
          click: () => {
            dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: 'About STARS',
              message: 'STARS Terminal',
              detail: 'Station Terminal Access & Retrieval System\n\nVersion 1.4.1\n\nA LCARS-style terminal for Star Trek communities.\nStarbase Waypoint — "Open to every crew."\n\nBuilt with Electron.',
              buttons: ['OK'],
            });
          },
        },
      ],
    },
  ];

  const menu = Menu.buildFromTemplate(template);
  Menu.setApplicationMenu(menu);
}

// ---------------------------------------------------------------------------
// App lifecycle
// ---------------------------------------------------------------------------

// Single instance lock — prevent multiple STARS windows.
// If a second instance is launched, focus the existing window instead.
const gotTheLock = app.requestSingleInstanceLock();
if (!gotTheLock) {
  console.log('[Electron] Another STARS instance is already running. Exiting.');
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    }
  });
}

// App is ready — start the server, then create the window.
app.whenReady().then(async () => {
  try {
    await startStarsServer();
    buildMenu();
    createWindow();
  } catch (err) {
    console.error('[Electron] Failed to start:', err.message);
    dialog.showErrorBox(
      'STARS Terminal — Startup Error',
      `Could not start the STARS server:\n\n${err.message}\n\nPlease check that port ${DEFAULT_PORT} is not blocked and try again.`
    );
    app.quit();
  }

  // macOS: re-create window when dock icon is clicked and no windows exist.
  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    }
  });
});

// Quit when all windows are closed (except on macOS, where apps stay running).
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});

// Clean shutdown — close the Express server before the app exits.
app.on('before-quit', () => {
  if (httpServer) {
    console.log('[Electron] Shutting down STARS server...');
    httpServer.close();
    httpServer = null;
  }
});

// Handle uncaught errors gracefully (log, don't crash silently).
process.on('uncaughtException', (err) => {
  console.error('[Electron] Uncaught exception:', err);
});
