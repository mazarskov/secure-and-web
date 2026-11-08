// Node imports the CommonJS file; browsers receive its public projection from Express.
import config from '../config.js';

export const {
		VAULT_IDLE_MS, MASTER_PASSWORD_MIN_CHARACTERS, MASTER_PASSWORD_MAX_BYTES,
		EMAIL_MAX_CHARACTERS, MAX_ENTRY_BYTES,
} = config.public;
export const ENTRY_LIMITS = Object.freeze({ ...config.public.ENTRY_LIMITS });
export const KDF_PARAMETERS = Object.freeze({ ...config.protocol.KDF_PARAMETERS });
