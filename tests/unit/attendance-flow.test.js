'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const tempDbPath = path.join(os.tmpdir(), `xploitx-attendance-test-${process.pid}-${Date.now()}.db`);
process.env.NODE_ENV = 'test';
process.env.DISABLE_RATE_LIMITS_FOR_TEST = 'true';
process.env.SQLITE_DB_PATH = tempDbPath;
process.env.JWT_SECRET = 'test-jwt-secret-key-for-attendance-verification-2027';
process.env.ATTENDANCE_ENCRYPTION_KEY = 'test-attendance-aes-256-gcm-master-key-2027';
process.env.ATTENDANCE_INTEGRITY_KEY = 'test-attendance-hmac-sha256-integrity-key-2027';
process.env.ATTENDANCE_USERNAME = 'att_operator';
process.env.ATTENDANCE_SECURITY_KEY = 'AttStrongPass#2027';

const { initialiseDatabase, getSqliteDb } = require('../../backend/src/config/database');
const { createApp } = require('../../backend/src/app');
const {
    encryptAttendanceData,
    decryptAttendanceData,
    generateAttendanceQrToken,
    verifyAttendanceQrToken,
    buildAttendanceIntegrityHash,
    verifyAttendanceIntegrityHash
} = require('../../backend/src/security/crypto');

async function requestJson(baseUrl, method, urlPath, { body, token } = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    const res = await fetch(`${baseUrl}${urlPath}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => null);
    return { status: res.status, data, headers: res.headers };
}

test('AES-256-GCM attendance encryption, QR token, and HMAC-SHA256 integrity primitives', () => {
    const sample = { email: 'leader@example.com', phone: '9876543210' };
    const encrypted = encryptAttendanceData(sample);
    assert.ok(encrypted.startsWith('att-v1:'));
    assert.deepEqual(decryptAttendanceData(encrypted), sample);

    // Tampered ciphertext must fail authentication tag verification
    const tampered = `${encrypted.slice(0, -2)}AA`;
    assert.throws(() => decryptAttendanceData(tampered));

    const qrToken = generateAttendanceQrToken({ teamId: 'XPLX-101', ttlSeconds: 120 });
    assert.ok(qrToken.startsWith('att-qr-v1:'));
    const qrCheck = verifyAttendanceQrToken(qrToken);
    assert.equal(qrCheck.valid, true);
    assert.equal(qrCheck.teamId, 'XPLX-101');

    const tamperedQr = `${qrToken.slice(0, -2)}BB`;
    assert.equal(verifyAttendanceQrToken(tamperedQr).valid, false);

    const hash = buildAttendanceIntegrityHash({
        teamId: 'XPLX-101',
        status: 'PARTIAL',
        presentCount: 1,
        totalCount: 2,
        markedBy: 'att_operator',
        entryTime: '2027-02-10T09:00:00.000Z',
        previousHash: 'GENESIS'
    });
    assert.equal(hash.length, 64);
    assert.equal(verifyAttendanceIntegrityHash({
        teamId: 'XPLX-101',
        status: 'PARTIAL',
        presentCount: 1,
        totalCount: 2,
        markedBy: 'att_operator',
        entryTime: '2027-02-10T09:00:00.000Z',
        previousHash: 'GENESIS'
    }, hash), true);
    assert.equal(verifyAttendanceIntegrityHash({
        teamId: 'XPLX-101',
        status: 'PRESENT',
        presentCount: 1,
        totalCount: 2,
        markedBy: 'att_operator',
        entryTime: '2027-02-10T09:00:00.000Z',
        previousHash: 'GENESIS'
    }, hash), false);
});

test('End-to-end attendance data flow, security controls, and tamper detection', async () => {
    await initialiseDatabase({ force: true });
    const db = getSqliteDb();

    // Seed one verified team (2 members) and one unverified team (1 member)
    const verifiedTeamRes = await db.run(
        `INSERT INTO teams (team_id, name, email, transaction_id, payment_verified) VALUES (?, ?, ?, ?, ?)`,
        ['XPLX-2001', 'CyberHawks', 'hawks@example.com', 'UTR9988776655', 1]
    );
    await db.run(
        `INSERT INTO members (team_db_id, name, email, phone, register_no, role) VALUES (?, ?, ?, ?, ?, ?)`,
        [verifiedTeamRes.lastID, 'Alice Leader', 'alice@example.com', '9876543210', 'REG2027001', 'LEADER']
    );
    await db.run(
        `INSERT INTO members (team_db_id, name, email, phone, register_no, role) VALUES (?, ?, ?, ?, ?, ?)`,
        [verifiedTeamRes.lastID, 'Bob Member', 'bob@example.com', '9123456789', 'REG2027002', 'MEMBER']
    );
    await db.run(
        `INSERT INTO attendance (team_id, team_name, team_leader_name, team_leader_phone, status) VALUES (?, ?, ?, ?, 'ABSENT')`,
        ['XPLX-2001', 'CyberHawks', 'Alice Leader', '9876543210']
    );

    const unverifiedTeamRes = await db.run(
        `INSERT INTO teams (team_id, name, email, transaction_id, payment_verified) VALUES (?, ?, ?, ?, ?)`,
        ['XPLX-2002', 'UnpaidSquad', 'unpaid@example.com', 'UTR1111111111', 0]
    );
    await db.run(
        `INSERT INTO members (team_db_id, name, email, phone, register_no, role) VALUES (?, ?, ?, ?, ?, ?)`,
        [unverifiedTeamRes.lastID, 'Charlie', 'charlie@example.com', '9000000001', 'REG2027003', 'LEADER']
    );

    const app = createApp();
    const server = http.createServer(app);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
        // 1. Unauthenticated request blocked
        const unauth = await requestJson(baseUrl, 'GET', '/api/attendance/summary');
        assert.equal(unauth.status, 401);

        // 2. Login as attendance operator
        const login = await requestJson(baseUrl, 'POST', '/api/attendance/login', {
            body: { username: 'att_operator', password: 'AttStrongPass#2027' }
        });
        assert.equal(login.status, 200);
        assert.equal(login.data.success, true);
        const token = login.data.token;
        assert.ok(token);

        // 3. Unverified team cannot generate QR token or mark attendance
        const unpaidQr = await requestJson(baseUrl, 'GET', '/api/attendance/qr-token/XPLX-2002', { token });
        assert.equal(unpaidQr.status, 403);

        const unpaidMark = await requestJson(baseUrl, 'POST', '/api/attendance/mark_members', {
            token,
            body: { teamId: 'XPLX-2002', presentMemberIds: [] }
        });
        assert.equal(unpaidMark.status, 403);

        // 4. Verified team QR token generation & scan-qr
        const qrRes = await requestJson(baseUrl, 'GET', '/api/attendance/qr-token/XPLX-2001', { token });
        assert.equal(qrRes.status, 200);
        assert.equal(qrRes.data.algorithm, 'AES-256-GCM');

        const scanRes = await requestJson(baseUrl, 'POST', '/api/attendance/scan-qr', {
            token,
            body: { token: qrRes.data.qrToken }
        });
        assert.equal(scanRes.status, 200);
        assert.equal(scanRes.data.qrVerified, true);
        assert.equal(scanRes.data.team.transaction_id, undefined);
        assert.equal(scanRes.data.members.length, 2);
        assert.ok(scanRes.data.members[0].email.includes('*'));
        assert.ok(scanRes.data.members[0].encryptedPii.startsWith('att-v1:'));

        const aliceId = scanRes.data.members[0].id;
        const bobId = scanRes.data.members[1].id;

        // 5. Mark 1 of 2 -> PARTIAL
        const markPartial = await requestJson(baseUrl, 'POST', '/api/attendance/mark_members', {
            token,
            body: { teamId: 'XPLX-2001', presentMemberIds: [aliceId] }
        });
        assert.equal(markPartial.status, 200);
        assert.equal(markPartial.data.teamStatus, 'PARTIAL');
        assert.equal(markPartial.data.presentCount, 1);
        assert.equal(markPartial.data.totalCount, 2);
        assert.equal(markPartial.data.integrityHash.length, 64);

        // 6. Toggle Bob -> PRESENT
        const togglePresent = await requestJson(baseUrl, 'POST', '/api/attendance/toggle_member', {
            token,
            body: { teamId: 'XPLX-2001', memberId: bobId }
        });
        assert.equal(togglePresent.status, 200);
        assert.equal(togglePresent.data.memberStatus, 'PRESENT');
        assert.equal(togglePresent.data.teamStatus, 'PRESENT');

        // 7. Mark 0 of 2 -> ABSENT (entry_time cleared)
        const markAbsent = await requestJson(baseUrl, 'POST', '/api/attendance/mark_members', {
            token,
            body: { teamId: 'XPLX-2001', presentMemberIds: [] }
        });
        assert.equal(markAbsent.status, 200);
        assert.equal(markAbsent.data.teamStatus, 'ABSENT');
        const attRow = await db.get('SELECT * FROM attendance WHERE team_id = ?', ['XPLX-2001']);
        assert.equal(attRow.entry_time, null);
        assert.equal(attRow.marked_by, 'att_operator');

        // 8. Summary & listAllAttendance (includes verified and pending non-rejected teams)
        const summaryRes = await requestJson(baseUrl, 'GET', '/api/attendance/summary', { token });
        assert.equal(summaryRes.status, 200);
        assert.equal(summaryRes.data.totalTeams, 2);
        assert.equal(summaryRes.data.absentTeams, 2);

        const allRes = await requestJson(baseUrl, 'GET', '/api/attendance/all', { token });
        assert.equal(allRes.status, 200);
        assert.equal(allRes.data.length, 3);
        assert.ok(allRes.data[0].encrypted_pii.startsWith('att-v1:'));

        // 9. Verify HMAC-SHA256 hash chain integrity
        const integrityOk = await requestJson(baseUrl, 'GET', '/api/attendance/verify-integrity/XPLX-2001', { token });
        assert.equal(integrityOk.status, 200);
        assert.equal(integrityOk.data.valid, true);
        assert.equal(integrityOk.data.chainLength, 3);

        // 10. Simulate DB tampering & confirm detection
        await db.run(`UPDATE attendance_audit_logs SET status = 'PRESENT' WHERE id = 1`);
        const integrityTampered = await requestJson(baseUrl, 'GET', '/api/attendance/verify-integrity/XPLX-2001', { token });
        assert.equal(integrityTampered.status, 200);
        assert.equal(integrityTampered.data.valid, false);
        assert.ok(integrityTampered.data.tamperedEntries.length >= 1);

        // 11. Logout revokes JWT
        const logout = await requestJson(baseUrl, 'POST', '/api/attendance/logout', { token });
        assert.equal(logout.status, 200);
        const afterLogout = await requestJson(baseUrl, 'GET', '/api/attendance/summary', { token });
        assert.equal(afterLogout.status, 401);
    } finally {
        await new Promise((resolve) => server.close(resolve));
        await db.close().catch(() => {});
        try { fs.unlinkSync(tempDbPath); } catch {}
    }
});
