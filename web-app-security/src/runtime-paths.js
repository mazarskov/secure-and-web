const path = require('node:path');
const { server: settings } = require('../config');

const applicationDirectory = path.resolve(__dirname, '..');
const runtimeDirectory = path.resolve(applicationDirectory, settings.RUNTIME_DIRECTORY);
const databaseFile = path.resolve(runtimeDirectory, settings.DATABASE_FILE);
const demoKeyFile = path.resolve(runtimeDirectory, 'secrets', 'server-storage.key');

module.exports = { applicationDirectory, runtimeDirectory, databaseFile, demoKeyFile };
