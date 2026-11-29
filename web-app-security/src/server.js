const path = require('node:path');
const fs = require('node:fs');
const https = require('node:https');
const { openDatabase } = require('./db');
const { createApp } = require('./app');
const { createAuditLog } = require('./audit-files');
const { server: settings } = require('../config');

const host = settings.HOST;
const port = settings.PORT;
const shutdownGraceMs = 5000;

// Initialize storage before creating routes and accepting requests.
let db;
let app;
let auditLog;
function closeDatabase() {
		auditLog?.close();
		if (!db?.open) return;
		try {
				db.close();
		} catch {
				process.exitCode = 1;
				console.error('Unable to close the database cleanly.');
		}
}

try {
		db = openDatabase();
		app = createApp(db, { writeSecurityLog: line => auditLog.write(line) });
} catch {
		closeDatabase();
		console.error('Unable to initialize application. Check the database mount, runtime directory and original storage key. Use npm run db:init only for a new installation.');
		process.exit(1);
}

// Publicly shared development credentials; keep outside the static web folder.
const certDirectory = path.resolve(__dirname, '..', settings.CERTIFICATE_DIRECTORY);
let server;

try {
		server = https.createServer({
				key: fs.readFileSync(path.join(certDirectory, settings.PRIVATE_KEY_FILE)),
				cert: fs.readFileSync(path.join(certDirectory, settings.CERTIFICATE_FILE)),
				minVersion: settings.MIN_TLS_VERSION,
		});
} catch {
		closeDatabase();
		console.error('Unable to load HTTPS certificates. Check the configured paths and certificate files.');
		console.error('Restore the bundled files in certs/dev/ or see README.MD to regenerate them.');
		process.exit(1);
}

let shuttingDown = false;
const sockets = new Set();
server.on('connection', socket => {
		sockets.add(socket);
		socket.once('close', () => sockets.delete(socket));
});
server.on('request', (req, res) => {
		res.once('finish', () => {
				if (shuttingDown) server.closeIdleConnections();
		});
		app(req, res);
});
server.on('close', closeDatabase);

function shutdown(signal) {
		if (shuttingDown) return;
		shuttingDown = true;
		console.log(`Received ${signal}. Shutting down.`);
		const deadline = setTimeout(() => {
				process.exitCode = 1;
				console.error('Shutdown timed out. Closing remaining connections.');
				// Track the underlying sockets so this also ends incomplete TLS handshakes.
				for (const socket of sockets) socket.destroy();
		}, shutdownGraceMs);
		deadline.unref();
		server.close(error => {
				clearTimeout(deadline);
				if (error && error.code !== 'ERR_SERVER_NOT_RUNNING') {
						process.exitCode = 1;
						console.error('Unable to close the HTTPS listener cleanly.');
				}
				// Also close SQLite if a signal arrives before the listener starts.
				if (error) closeDatabase();
				if (!process.exitCode) console.log('Server stopped.');
		});
}

server.on('error', (error) => {
		closeDatabase();
		console.error(error.code === 'EADDRINUSE' ? 'Unable to start server: port is already in use.' : 'Unable to start server. Check host, port, and permissions.');
		process.exit(1);
});

const shutdownSignals = ['SIGINT', 'SIGTERM', 'SIGHUP'];
if (process.platform === 'win32') shutdownSignals.push('SIGBREAK');
for (const signal of shutdownSignals) process.on(signal, () => shutdown(signal));

server.listen(port, host, () => {
		auditLog = createAuditLog();
		console.log(`Server running at https://${host}:${port}`);
});
