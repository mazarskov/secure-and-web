const path = require('node:path');
const fs = require('node:fs');
const https = require('node:https');
const { openDatabase } = require('./db');
const { createApp } = require('./app');
const { server: settings } = require('../config');

const host = settings.HOST;
const port = settings.PORT;

// Initialize storage before creating routes and accepting requests.
let db;
let app;
try {
		db = openDatabase();
		app = createApp(db);
} catch {
		if (db?.open) db.close();
		console.error('Unable to initialize application. Check the database and original server storage key.');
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
		}, app);
} catch {
		db.close();
		console.error('Unable to load HTTPS certificates. Check the configured paths and certificate files.');
		console.error('Restore the bundled files in certs/dev/ or see README.MD to regenerate them.');
		process.exit(1);
}

server.on('close', () => db.close());

server.listen(port, host, () => {
		console.log(`Server running at https://${host}:${port}`);
});

server.on('error', (error) => {
		db.close();
		console.error(error.code === 'EADDRINUSE' ? 'Unable to start server: port is already in use.' : 'Unable to start server. Check host, port, and permissions.');
		process.exit(1);
});
