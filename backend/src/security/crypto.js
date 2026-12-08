'use strict';

const crypto = require('crypto');
const {
    getMessageEncryptionKey,
    getAttendanceEncryptionKey,
    getAttendanceIntegrityKey,
    getOtpSalt
} = require('../config/env');

const MESSAGE_ENCRYPTION_PREFIX = 'v1:';
const ATTENDANCE_ENCRYPTION_PREFIX = 'att-v1:';
const ATTENDANCE_QR_PREFIX = 'att-qr-v1:';

function getMessageCryptoKeyBuffer() {
    const rawKey = getMessageEncryptionKey();
    return crypto.createHash('sha256').update(String(rawKey).trim()).digest();
}

function encryptMessagePayload(plainText) {
    if (plainText === null || plainText === undefined) return '';
    const textStr = String(plainText);
    const key = getMessageCryptoKeyBuffer();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    let encrypted = cipher.update(textStr, 'utf8', 'hex');
    encrypted += cipher.final('hex');
    const tag = cipher.getAuthTag().toString('hex');
    return `${MESSAGE_ENCRYPTION_PREFIX}${iv.toString('hex')}:${tag}:${encrypted}`;
}

function decryptMessagePayload(storedText) {
    if (!storedText || typeof storedText !== 'string') return '';
    if (!storedText.startsWith(MESSAGE_ENCRYPTION_PREFIX)) {
        return storedText;
    }
    try {
        const parts = storedText.substring(MESSAGE_ENCRYPTION_PREFIX.length).split(':');
        if (parts.length !== 3) return '[Encrypted message unavailable]';
        const [ivHex, tagHex, cipherHex] = parts;
        const key = getMessageCryptoKeyBuffer();
        const iv = Buffer.from(ivHex, 'hex');
        const tag = Buffer.from(tagHex, 'hex');
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        let decrypted = decipher.update(cipherHex, 'hex', 'utf8');
        decrypted += decipher.final('utf8');
        return decrypted;
    } catch {
        return '[Encrypted message - Decryption unavailable]';
    }
}

function hashOtp(identifier, rawOtp, purpose = 'default') {
    const salt = getOtpSalt();
    const cleanId = String(identifier || '').trim().toLowerCase();
    const cleanPurpose = String(purpose || 'default').trim().toLowerCase();
    return crypto
        .createHmac('sha256', salt)
        .update(`${cleanPurpose}:${cleanId}:${String(rawOtp || '').trim()}`)
        .digest('hex');
}

function generateSecureOtp() {
    return crypto.randomInt(100000, 1000000).toString();
}

function sha256Hex(value) {
    return crypto.createHash('sha256').update(String(value || '')).digest('hex');
}

function timingSafeEqualHex(aHex, bHex) {
    if (typeof aHex !== 'string' || typeof bHex !== 'string' || aHex.length === 0 || aHex.length !== bHex.length) {
        return false;
    }
    try {
        const aBuf = Buffer.from(aHex, 'hex');
        const bBuf = Buffer.from(bHex, 'hex');
        return aBuf.length > 0 && aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);
    } catch {
        return false;
    }
}

function timingSafeEqualStr(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') return false;
    const aBuf = Buffer.from(a, 'utf8');
    const bBuf = Buffer.from(b, 'utf8');
    return aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);
}

function buildOdVerificationHash({ referenceId, teamId, rosterSnapshot }) {
    const normalizedRoster = typeof rosterSnapshot === 'string'
        ? rosterSnapshot
        : JSON.stringify(rosterSnapshot || []);
    return crypto
        .createHmac('sha256', getOtpSalt())
        .update(`${referenceId}|${teamId}|${normalizedRoster}`)
        .digest('hex');
}

function deriveAttendanceAesKey(info = 'xploitx-attendance-aes-256-gcm') {
    const masterSecret = Buffer.from(String(getAttendanceEncryptionKey()).trim(), 'utf8');
    const salt = Buffer.from('xploitx-2027-attendance-hkdf-salt', 'utf8');
    return Buffer.from(crypto.hkdfSync('sha256', masterSecret, salt, Buffer.from(info, 'utf8'), 32));
}

/**
 * Encrypts sensitive attendance data or PII using AES-256-GCM with HKDF-SHA256 key derivation.
 * Format: att-v1:<base64url(iv)>:<base64url(authTag)>:<base64url(ciphertext)>
 */
function encryptAttendanceData(payload) {
    if (payload === null || payload === undefined) return '';
    const plainText = typeof payload === 'string' ? payload : JSON.stringify(payload);
    const key = deriveAttendanceAesKey('xploitx-attendance-pii-v1');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(plainText, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ATTENDANCE_ENCRYPTION_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

/**
 * Decrypts AES-256-GCM attendance payload. Returns parsed JSON if valid JSON, otherwise string.
 */
function decryptAttendanceData(storedText) {
    if (!storedText || typeof storedText !== 'string') return null;
    if (!storedText.startsWith(ATTENDANCE_ENCRYPTION_PREFIX)) {
        return storedText;
    }
    const parts = storedText.slice(ATTENDANCE_ENCRYPTION_PREFIX.length).split(':');
    if (parts.length !== 3) {
        throw new Error('Malformed encrypted attendance payload.');
    }
    const [ivB64, tagB64, cipherB64] = parts;
    const key = deriveAttendanceAesKey('xploitx-attendance-pii-v1');
    const iv = Buffer.from(ivB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    const encrypted = Buffer.from(cipherB64, 'base64url');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
    try {
        return JSON.parse(decrypted);
    } catch {
        return decrypted;
    }
}

/**
 * Generates an authenticated, encrypted QR check-in token using AES-256-GCM.
 */
function generateAttendanceQrToken({ teamId, ttlSeconds = 3600 } = {}) {
    const cleanTeamId = String(teamId || '').trim().toUpperCase();
    if (!cleanTeamId) throw new Error('Team ID is required for QR token generation.');
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = JSON.stringify({
        tid: cleanTeamId,
        nonce: crypto.randomBytes(8).toString('hex'),
        iat: nowSec,
        exp: nowSec + Math.max(60, Number(ttlSeconds) || 3600)
    });
    const key = deriveAttendanceAesKey('xploitx-attendance-qr-v1');
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const encrypted = Buffer.concat([cipher.update(payload, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${ATTENDANCE_QR_PREFIX}${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
}

/**
 * Decrypts and verifies an AES-256-GCM attendance QR check-in token.
 */
function verifyAttendanceQrToken(token) {
    if (!token || typeof token !== 'string' || !token.startsWith(ATTENDANCE_QR_PREFIX)) {
        return { valid: false, error: 'Invalid attendance QR token format.' };
    }
    try {
        const parts = token.slice(ATTENDANCE_QR_PREFIX.length).split(':');
        if (parts.length !== 3) {
            return { valid: false, error: 'Malformed attendance QR token.' };
        }
        const [ivB64, tagB64, cipherB64] = parts;
        const key = deriveAttendanceAesKey('xploitx-attendance-qr-v1');
        const iv = Buffer.from(ivB64, 'base64url');
        const tag = Buffer.from(tagB64, 'base64url');
        const encrypted = Buffer.from(cipherB64, 'base64url');
        const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(tag);
        const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]).toString('utf8');
        const parsed = JSON.parse(decrypted);
        const nowSec = Math.floor(Date.now() / 1000);
        if (!parsed || !parsed.tid || !parsed.exp || nowSec > parsed.exp) {
            return { valid: false, error: 'Attendance QR token has expired.' };
        }
        return { valid: true, teamId: parsed.tid, iat: parsed.iat, exp: parsed.exp, nonce: parsed.nonce };
    } catch {
        return { valid: false, error: 'Attendance QR token verification failed.' };
    }
}

/**
 * Computes an HMAC-SHA256 integrity seal for an attendance state transition.
 */
function buildAttendanceIntegrityHash({
    teamId,
    status,
    presentCount,
    totalCount,
    markedBy,
    entryTime,
    previousHash = 'GENESIS'
}) {
    const canonical = [
        String(teamId || '').trim().toUpperCase(),
        String(status || 'ABSENT').trim().toUpperCase(),
        `${Number(presentCount || 0)}/${Number(totalCount || 0)}`,
        String(markedBy || 'SYSTEM').trim(),
        entryTime ? String(entryTime) : 'NULL',
        String(previousHash || 'GENESIS')
    ].join('|');

    return crypto
        .createHmac('sha256', String(getAttendanceIntegrityKey()))
        .update(canonical)
        .digest('hex');
}

function verifyAttendanceIntegrityHash(params, expectedHash) {
    if (!expectedHash) return false;
    const computed = buildAttendanceIntegrityHash(params);
    return timingSafeEqualHex(computed, String(expectedHash));
}

function maskEmail(email) {
    const str = String(email || '').trim();
    const at = str.indexOf('@');
    if (at <= 1) return str ? '***' : '';
    const local = str.slice(0, at);
    const domain = str.slice(at);
    return `${local[0]}${'*'.repeat(Math.min(4, Math.max(2, local.length - 1)))}${domain}`;
}

function maskPhone(phone) {
    const digits = String(phone || '').replace(/\D/g, '');
    if (digits.length < 4) return digits ? '****' : '';
    return `${'*'.repeat(Math.max(4, digits.length - 4))}${digits.slice(-4)}`;
}

function maskRegisterNo(reg) {
    const str = String(reg || '').trim();
    if (str.length <= 4) return str ? '****' : '';
    return `${str.slice(0, 2)}${'*'.repeat(Math.max(2, str.length - 4))}${str.slice(-2)}`;
}

module.exports = {
    MESSAGE_ENCRYPTION_PREFIX,
    ATTENDANCE_ENCRYPTION_PREFIX,
    ATTENDANCE_QR_PREFIX,
    encryptMessagePayload,
    decryptMessagePayload,
    encryptAttendanceData,
    decryptAttendanceData,
    generateAttendanceQrToken,
    verifyAttendanceQrToken,
    buildAttendanceIntegrityHash,
    verifyAttendanceIntegrityHash,
    maskEmail,
    maskPhone,
    maskRegisterNo,
    hashOtp,
    generateSecureOtp,
    sha256Hex,
    timingSafeEqualHex,
    timingSafeEqualStr,
    buildOdVerificationHash
};
