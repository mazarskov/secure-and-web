const fs = require('node:fs');
const path = require('node:path');
const { server: settings } = require('../config');
const { runtimeDirectory } = require('./runtime-paths');

const DAY_MS = 24 * 60 * 60 * 1000;
const CLOCK_TOLERANCE_MS = 5 * 60 * 1000;
const AUDIT_FILENAME = /^audit-\d{4}-\d{2}-\d{2}-(?<sequence>\d{8}|current)\.jsonl$/;
const utcDate = time => new Date(time).toISOString().slice(0, 10);

// Only the runtime-owned logs/audit subtree is created. Reject directory links before
// descending, including a Windows junction pointing into the public web root.
function ensureDirectory(root) {
		let directory = root;
		for (const part of ['logs', 'audit']) {
				directory = path.join(directory, part);
				let stat = fs.lstatSync(directory, { throwIfNoEntry: false });
				if (!stat) {
						try {
								fs.mkdirSync(directory, { mode: 0o700 });
						} catch (error) {
								if (error.code !== 'EEXIST') throw error;
						}
						stat = fs.lstatSync(directory);
				}
				if (!stat.isDirectory()) throw new Error('Invalid audit directory.');
		}
		return directory;
}

function openExisting(filename, flags) {
		const entry = fs.lstatSync(filename);
		if (!entry.isFile() || entry.nlink !== 1) throw new Error('Invalid audit file.');
		const fd = fs.openSync(filename, flags | (fs.constants.O_NOFOLLOW ?? 0));
		try {
				const actual = fs.fstatSync(fd);
				if (!actual.isFile() || actual.nlink !== 1 || actual.dev !== entry.dev || actual.ino !== entry.ino) {
						throw new Error('Audit file changed.');
				}
				return fd;
		} catch (error) {
				fs.closeSync(fd);
				throw error;
		}
}

function isCompleteRecord(bytes) {
		try {
				const record = JSON.parse(bytes.toString('utf8'));
				return record !== null && typeof record === 'object' && !Array.isArray(record);
		} catch {
				return false;
		}
}

// A newline commits a record. The largest allowed record fits in the last 4 KiB.
function repairTail(filename) {
		const fd = openExisting(filename, fs.constants.O_RDWR);
		try {
				const size = fs.fstatSync(fd).size;
				if (!size) return;
				const tail = Buffer.alloc(Math.min(4096, size));
				const offset = size - tail.length;
				if (fs.readSync(fd, tail, 0, tail.length, offset) !== tail.length) throw new Error('Audit file changed.');
				const newline = tail.lastIndexOf(10);
				if (newline === tail.length - 1) return;
				if (newline < 0 && offset) throw new Error('Unrecognized audit file tail.');
				if (isCompleteRecord(tail.subarray(newline + 1))) {
						fs.writeSync(fd, '\n', size);
				} else {
						fs.ftruncateSync(fd, offset + newline + 1);
				}
		} finally {
				fs.closeSync(fd);
		}
}

function appendIfFits(filename, bytes, maxBytes) {
		let fd;
		try {
				fd = openExisting(filename, fs.constants.O_WRONLY | fs.constants.O_APPEND);
		} catch (error) {
				if (error.code === 'ENOENT') return false;
				throw error;
		}
		try {
				if (fs.fstatSync(fd).size + bytes.length > maxBytes) return false;
				fs.writeFileSync(fd, bytes);
				return true;
		} finally {
				fs.closeSync(fd);
		}
}

function archiveCurrentFile(directory, prefix, names) {
		const current = prefix + 'current.jsonl';
		const index = names.indexOf(current);
		if (index === -1) return;

		const latest = names.findLast(name => name.startsWith(prefix) && name !== current);
		const sequence = latest ? Number(AUDIT_FILENAME.exec(latest).groups.sequence) + 1 : 1;
		if (sequence > 99999999) throw new Error('Audit sequence exhausted.');
		const archive = prefix + String(sequence).padStart(8, '0') + '.jsonl';
		const destination = path.join(directory, archive);
		if (fs.lstatSync(destination, { throwIfNoEntry: false })) throw new Error('Archive name in use.');

		// A single rename seals the file. A restart can then create a fresh current file.
		fs.renameSync(path.join(directory, current), destination);
		names[index] = archive;
}

function createAuditLog(root = runtimeDirectory, {
		maxBytes = settings.AUDIT_LOG_MAX_BYTES, maxFiles = settings.AUDIT_LOG_MAX_FILES,
		days = settings.AUDIT_LOG_RETENTION_DAYS, now = Date.now, monotonic = () => performance.now(),
		stdout = line => process.stdout.write(line), warn = line => process.stderr.write(line),
} = {}) {
		let needsTailRepair = true;
		let fileWarningIssued = false;
		let timer;
		let anchorWall = now();
		let anchorElapsed = monotonic();
		let clockWarning = false;

		// A running process has an independent measure of elapsed time. During a
		// large wall-clock step, keep partition dates and deletion on that timeline.
		function retentionTime() {
				const elapsed = monotonic();
				const expected = anchorWall + elapsed - anchorElapsed;
				const wall = now();
				if (Math.abs(wall - expected) > CLOCK_TOLERANCE_MS) {
						if (!clockWarning) {
								clockWarning = true;
								try { warn('Audit clock changed unexpectedly. Retention is using elapsed time.\n'); } catch {}
						}
						return Math.floor(expected);
				}
				clockWarning = false;
				anchorWall = wall;
				anchorElapsed = elapsed;
				return wall;
		}

		function handleFileError() {
				needsTailRepair = true;
				if (fileWarningIssued) return;
				fileWarningIssued = true;
				try { warn('Audit file unavailable. Security events continue on stdout.\n'); } catch {}
		}

		function maintain(directory, time) {
				const names = fs.readdirSync(directory, { withFileTypes: true })
						.filter(entry => entry.isFile() && AUDIT_FILENAME.test(entry.name))
						.map(entry => entry.name).sort();
				// Sorting groups files by UTC date and puts each day's current file last.
				const oldestAllowedPrefix = 'audit-' + utcDate(time - (days - 1) * DAY_MS);
				while (names.length && (names.length > maxFiles || names[0] < oldestAllowedPrefix)) {
						fs.unlinkSync(path.join(directory, names.shift()));
				}
				if (needsTailRepair) {
						for (const name of names) {
								if (name.endsWith('-current.jsonl')) repairTail(path.join(directory, name));
						}
						needsTailRepair = false;
				}
				return names;
		}

		function append(bytes) {
				if (bytes.length > maxBytes) throw new Error('Audit record exceeds file limit.');
				const time = retentionTime();
				const prefix = 'audit-' + utcDate(time) + '-';
				const directory = ensureDirectory(root);
				const filename = path.join(directory, prefix + 'current.jsonl');
				if (needsTailRepair) maintain(directory, time);
				if (appendIfFits(filename, bytes, maxBytes)) return;

				const names = maintain(directory, time);
				archiveCurrentFile(directory, prefix, names);
				if (names.length === maxFiles) fs.unlinkSync(path.join(directory, names[0]));
				const fd = fs.openSync(filename, 'ax', 0o600);
				try {
						fs.writeFileSync(fd, bytes);
				} finally {
						fs.closeSync(fd);
				}
		}

		function housekeeping() {
				const time = retentionTime();
				try {
						maintain(ensureDirectory(root), time);
				} catch {
						handleFileError();
				}
				timer = setTimeout(housekeeping, DAY_MS - (time % DAY_MS));
				timer.unref();
		}
		housekeeping();

		function writeToFile(event) {
				try {
						append(Buffer.from(event));
						fileWarningIssued = false;
				} catch {
						handleFileError();
				}
		}

		return {
				write(line) {
						const event = line + '\n';
						try {
								stdout(event);
						} finally {
								writeToFile(event);
						}
				},
				close() { clearTimeout(timer); },
		};
}

module.exports = { createAuditLog };
