const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { runtimeDirectory } = require('./runtime-paths');

const initializedConnections = new WeakSet();

function attachSessionAuthority(db, root = runtimeDirectory) {
	if (initializedConnections.has(db)) return;

	const grantFile = prepareGrantFile(root, db.name);
	db.prepare('ATTACH DATABASE ? AS auth_runtime').run(grantFile);
	try {
		const initializeGrants = db.transaction(() => db.exec(GRANT_SETUP_SQL));
		initializeGrants.immediate();
	} catch (error) {
		db.exec('DETACH DATABASE auth_runtime');
		throw error;
	}
	initializedConnections.add(db);
}

function prepareGrantFile(root, vaultFile) {
	const directory = path.join(fs.realpathSync.native(root), 'session-authority');
	fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
	const resolvedDirectory = fs.realpathSync.native(directory);
	if (path.relative(directory, resolvedDirectory) !== '') {
		throw new Error('Invalid session state directory.');
	}

	// Each vault path has its own grant file, including vaults with the same basename.
	const vaultPath = fs.realpathSync.native(vaultFile);
	const vaultPathHash = createHash('sha256').update(vaultPath).digest('hex');
	const grantFile = path.join(directory, vaultPathHash + '.sqlite');
	try {
		const fd = fs.openSync(grantFile, 'wx', 0o600);
		fs.closeSync(fd);
	} catch (error) {
		if (error.code !== 'EEXIST') throw error;
	}

	const stat = fs.lstatSync(grantFile);
	if (!stat.isFile() || stat.nlink !== 1) throw new Error('Invalid session state file.');
	return grantFile;
}

const GRANT_SETUP_SQL = `
	CREATE TABLE IF NOT EXISTS auth_runtime.live_grants (
		session_id_hash TEXT PRIMARY KEY NOT NULL
	) WITHOUT ROWID;

	-- On startup, keep only session IDs present in both databases.
	DELETE FROM main.sessions
	WHERE session_id_hash NOT IN (SELECT session_id_hash FROM auth_runtime.live_grants);

	DELETE FROM auth_runtime.live_grants
	WHERE session_id_hash NOT IN (SELECT session_id_hash FROM main.sessions);

	-- Keep grants in sync with session changes made through this connection.
	CREATE TEMP TRIGGER grant_session AFTER INSERT ON main.sessions BEGIN
		INSERT INTO live_grants (session_id_hash) VALUES (NEW.session_id_hash);
	END;

	CREATE TEMP TRIGGER revoke_session AFTER DELETE ON main.sessions BEGIN
		DELETE FROM live_grants WHERE session_id_hash = OLD.session_id_hash;
	END;
`;

module.exports = { attachSessionAuthority };
