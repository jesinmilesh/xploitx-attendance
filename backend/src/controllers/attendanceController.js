'use strict';

const { isDbMongo, getSqliteDb } = require('../config/database');
const { PAYMENT_STATUS, COOKIE_NAMES } = require('../../../shared/constants');
const { getCookieOptions, revokeSessionToken } = require('../security/secrets');
const {
    encryptAttendanceData,
    generateAttendanceQrToken,
    verifyAttendanceQrToken,
    buildAttendanceIntegrityHash,
    verifyAttendanceIntegrityHash,
    maskEmail,
    maskPhone,
    maskRegisterNo
} = require('../security/crypto');
const { authenticateOperator } = require('../services/authService');
const {
    findTeamById,
    getTeamMembers,
    getAllTeamsData,
    getTeamDataWithMembers,
    models
} = require('../services/dataAccess');
const {
    loginSchema,
    attendanceMarkSchema,
    attendanceToggleSchema,
    attendanceScanQrSchema
} = require('../validators/schemas');
const { logActivity } = require('../utils/logger');
const { extractClientIp } = require('../middleware/rateLimiters');
const { resolveAttendanceSession } = require('../middleware/authMiddleware');

function setNoCache(res) {
    res.setHeader('Cache-Control', 'private, no-cache, no-store, must-revalidate, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
}

function projectMemberForTerminal(member) {
    const encryptedPii = encryptAttendanceData({
        email: member.email || '',
        phone: member.phone || '',
        whatsapp: member.whatsapp || '',
        register_no: member.register_no || ''
    });
    return {
        id: member.id,
        name: member.name,
        role: member.role || 'MEMBER',
        college: member.college || '',
        department: member.department || '',
        year: member.year || '',
        email: maskEmail(member.email),
        phone: maskPhone(member.phone),
        register_no: maskRegisterNo(member.register_no),
        status: member.attendance_status || 'ABSENT',
        attendance_status: member.attendance_status || 'ABSENT',
        entry_time: member.entry_time || null,
        encryptedPii
    };
}

function projectTeamForTerminal(team, leader) {
    return {
        id: team.team_id,
        team_id: team.team_id,
        db_id: team.id,
        name: team.name,
        event: team.event,
        day: team.day,
        participation_type: team.participation_type,
        payment_verified: team.payment_verified,
        paymentVerified: team.payment_verified === PAYMENT_STATUS.VERIFIED,
        leaderName: leader ? leader.name : team.name
    };
}

async function attendanceLogin(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    const parsed = loginSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0].message });
    }

    const result = await authenticateOperator({
        username: parsed.data.username,
        password: parsed.data.password,
        ip: extractClientIp(req),
        requiredScope: 'attendance'
    });

    if (!result.success) {
        return res.status(result.statusCode || 401).json({ error: result.error });
    }

    res.cookie(COOKIE_NAMES.ATTENDANCE, result.token, getCookieOptions(2 * 60 * 60 * 1000));
    setNoCache(res);

    return res.json({
        success: true,
        user: result.user,
        role: result.role,
        token: result.token,
        message: 'Attendance terminal access granted.'
    });
}

async function verifyAttendanceSession(req, res) {
    setNoCache(res);
    const resolved = await resolveAttendanceSession(req);
    if (!resolved.session) {
        return res.status(401).json({ authenticated: false, error: resolved.error });
    }
    return res.json({
        authenticated: true,
        user: resolved.session.username,
        role: resolved.session.role
    });
}

async function attendanceLogout(req, res) {
    const resolved = await resolveAttendanceSession(req);
    if (resolved.token) {
        await revokeSessionToken(resolved.token);
    }
    const actor = (resolved.session && resolved.session.username) || 'Operative';
    res.clearCookie(COOKIE_NAMES.ATTENDANCE, { path: '/' });
    await logActivity('ATTENDANCE LOGOUT', `Operative "${actor}" logged out`, {
        actor,
        ip: extractClientIp(req)
    });
    return res.json({ success: true, message: 'Session terminated.' });
}

async function buildScanInfoResponse(teamId) {
    const data = await getTeamDataWithMembers(teamId);
    if (!data) return null;

    const leader = data.members.find((m) => String(m.role || '').toUpperCase() === 'LEADER') || data.members[0];
    const formattedMembers = data.members.map(projectMemberForTerminal);

    return {
        success: true,
        team: projectTeamForTerminal(data.team, leader),
        members: formattedMembers,
        attendance: data.attendance
            ? {
                team_id: data.attendance.team_id,
                status: data.attendance.status || 'ABSENT',
                present_count: data.attendance.present_count || 0,
                total_count: data.attendance.total_count || formattedMembers.length,
                entry_time: data.attendance.entry_time || null,
                marked_by: data.attendance.marked_by || null,
                integrity_hash: data.attendance.integrity_hash || null
            }
            : null
    };
}

async function scanInfo(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const payload = await buildScanInfoResponse(req.params.teamId);
    if (!payload) return res.status(404).json({ error: 'Team not found.' });
    return res.json(payload);
}

/**
 * Deterministic state-machine aggregation + HMAC-SHA256 hash-chained audit trail
 * + AES-256-GCM PII encryption for team attendance.
 */
async function recomputeTeamAttendance(team, markedBy = 'SYSTEM') {
    const members = await getTeamMembers(team);
    const totalCount = members.length;
    const presentMembers = members.filter((m) => String(m.attendance_status || '').toUpperCase() === 'PRESENT');
    const presentCount = presentMembers.length;

    const status = (totalCount === 0 || presentCount === 0)
        ? 'ABSENT'
        : (presentCount === totalCount ? 'PRESENT' : 'PARTIAL');

    const entryTimeIso = status === 'ABSENT' ? null : new Date().toISOString();
    const leader = members.find((m) => String(m.role || '').toUpperCase() === 'LEADER') || members[0];
    const encryptedPii = encryptAttendanceData({
        team_id: team.team_id,
        leader_name: leader ? leader.name : team.name,
        leader_phone: leader ? leader.phone : '',
        leader_email: team.email || ''
    });
    const encryptedSnapshot = encryptAttendanceData({
        team_id: team.team_id,
        status,
        present_member_ids: presentMembers.map((m) => String(m.id)),
        marked_by: markedBy,
        entry_time: entryTimeIso
    });

    let previousHash = 'GENESIS';
    if (isDbMongo()) {
        const lastLog = await models.AttendanceAuditLog
            .findOne({ team_id: team.team_id })
            .sort({ created_at: -1, _id: -1 })
            .lean();
        if (lastLog && lastLog.integrity_hash) {
            previousHash = lastLog.integrity_hash;
        }
    } else {
        const lastLog = await getSqliteDb().get(
            'SELECT integrity_hash FROM attendance_audit_logs WHERE team_id = ? ORDER BY id DESC LIMIT 1',
            [team.team_id]
        );
        if (lastLog && lastLog.integrity_hash) {
            previousHash = lastLog.integrity_hash;
        }
    }

    const integrityHash = buildAttendanceIntegrityHash({
        teamId: team.team_id,
        status,
        presentCount,
        totalCount,
        markedBy,
        entryTime: entryTimeIso,
        previousHash
    });

    if (isDbMongo()) {
        await models.Attendance.updateOne(
            { team_id: team.team_id },
            {
                $set: {
                    team_name: team.name,
                    team_leader_name: leader ? leader.name : team.name,
                    team_leader_phone: leader ? maskPhone(leader.phone) : '',
                    status,
                    present_count: presentCount,
                    total_count: totalCount,
                    entry_time: entryTimeIso ? new Date(entryTimeIso) : null,
                    marked_by: markedBy,
                    encrypted_pii: encryptedPii,
                    integrity_hash: integrityHash
                }
            },
            { upsert: true }
        );
        await models.AttendanceAuditLog.create({
            team_id: team.team_id,
            status,
            present_count: presentCount,
            total_count: totalCount,
            marked_by: markedBy,
            encrypted_snapshot: encryptedSnapshot,
            previous_hash: previousHash,
            integrity_hash: integrityHash,
            created_at: new Date()
        });
    } else {
        const db = getSqliteDb();
        await db.run(
            `INSERT INTO attendance (
                team_id, team_name, team_leader_name, team_leader_phone,
                status, present_count, total_count, entry_time, marked_by, encrypted_pii, integrity_hash
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(team_id) DO UPDATE SET
                team_name = excluded.team_name,
                team_leader_name = excluded.team_leader_name,
                team_leader_phone = excluded.team_leader_phone,
                status = excluded.status,
                present_count = excluded.present_count,
                total_count = excluded.total_count,
                entry_time = excluded.entry_time,
                marked_by = excluded.marked_by,
                encrypted_pii = excluded.encrypted_pii,
                integrity_hash = excluded.integrity_hash`,
            [
                team.team_id,
                team.name,
                leader ? leader.name : team.name,
                leader ? maskPhone(leader.phone) : '',
                status,
                presentCount,
                totalCount,
                entryTimeIso,
                markedBy,
                encryptedPii,
                integrityHash
            ]
        );
        await db.run(
            `INSERT INTO attendance_audit_logs (
                team_id, status, present_count, total_count, marked_by,
                encrypted_snapshot, previous_hash, integrity_hash
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            [
                team.team_id,
                status,
                presentCount,
                totalCount,
                markedBy,
                encryptedSnapshot,
                previousHash,
                integrityHash
            ]
        );
    }

    return { status, presentCount, totalCount, entryTime: entryTimeIso, integrityHash };
}

async function markMembers(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    const parsed = attendanceMarkSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0].message });
    }

    const teamId = parsed.data.teamId || parsed.data.team_id;
    const rawIds = parsed.data.presentMemberIds || parsed.data.memberIds;
    const memberStatuses = parsed.data.memberStatuses || null;

    let presentSet;
    if (Array.isArray(rawIds)) {
        presentSet = new Set(rawIds.map(String));
    } else if (memberStatuses) {
        presentSet = new Set(
            memberStatuses
                .filter((ms) => ms && ms.status === 'PRESENT')
                .map((ms) => String(ms.id))
        );
    } else {
        presentSet = new Set();
    }

    const team = await findTeamById(teamId);
    if (!team) return res.status(404).json({ error: 'Team not found.' });
    if (team.payment_verified !== PAYMENT_STATUS.VERIFIED) {
        return res.status(403).json({ error: 'Attendance check-in denied: team payment is not verified.' });
    }

    const members = await getTeamMembers(team);
    const nowIso = new Date().toISOString();
    const markedBy = (req.user && req.user.username) || 'SYSTEM';
    let summary;

    if (isDbMongo()) {
        for (const m of members) {
            const nextStatus = presentSet.has(String(m.id)) ? 'PRESENT' : 'ABSENT';
            await models.Member.updateOne(
                { _id: m.id, team_id: team.team_id },
                { $set: { attendance_status: nextStatus, entry_time: nextStatus === 'PRESENT' ? new Date(nowIso) : null } }
            );
        }
        summary = await recomputeTeamAttendance(team, markedBy);
    } else {
        const db = getSqliteDb();
        await db.run('BEGIN IMMEDIATE TRANSACTION');
        try {
            for (const m of members) {
                const nextStatus = presentSet.has(String(m.id)) ? 'PRESENT' : 'ABSENT';
                await db.run(
                    `UPDATE members SET attendance_status = ?, entry_time = ? WHERE id = ? AND team_db_id = ?`,
                    [nextStatus, nextStatus === 'PRESENT' ? nowIso : null, m.id, team.id]
                );
            }
            summary = await recomputeTeamAttendance(team, markedBy);
            await db.run('COMMIT');
        } catch (err) {
            await db.run('ROLLBACK').catch(() => {});
            throw err;
        }
    }

    await logActivity('ATTENDANCE MARKED', `Team [${team.team_id}] attendance set to ${summary.status} (${summary.presentCount}/${summary.totalCount}) by ${markedBy}`, {
        actor: markedBy,
        actorRole: req.user && req.user.role,
        ip: extractClientIp(req)
    });

    const updatedMembers = (await getTeamMembers(team)).map(projectMemberForTerminal);
    return res.json({
        success: true,
        teamStatus: summary.status,
        presentCount: summary.presentCount,
        totalCount: summary.totalCount,
        integrityHash: summary.integrityHash,
        members: updatedMembers
    });
}

async function toggleMember(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    const parsed = attendanceToggleSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0].message });
    }

    const teamId = parsed.data.teamId || parsed.data.team_id;
    const memberId = String(parsed.data.memberId !== undefined ? parsed.data.memberId : parsed.data.member_id).trim();
    const requestedStatus = parsed.data.status || '';

    const team = await findTeamById(teamId);
    if (!team) return res.status(404).json({ error: 'Team not found.' });
    if (team.payment_verified !== PAYMENT_STATUS.VERIFIED) {
        return res.status(403).json({ error: 'Attendance check-in denied: team payment is not verified.' });
    }

    let member = null;
    if (isDbMongo()) {
        member = await models.Member.findOne({ _id: memberId, team_id: team.team_id }).lean().catch(() => null);
    } else {
        member = await getSqliteDb().get('SELECT * FROM members WHERE id = ? AND team_db_id = ?', [memberId, team.id]);
    }
    if (!member) {
        return res.status(404).json({ error: 'Member does not belong to the specified team.' });
    }

    const nextStatus = ['PRESENT', 'ABSENT'].includes(requestedStatus)
        ? requestedStatus
        : (String(member.attendance_status || '').toUpperCase() === 'PRESENT' ? 'ABSENT' : 'PRESENT');

    const nowIso = new Date().toISOString();
    const markedBy = (req.user && req.user.username) || 'SYSTEM';
    let summary;

    if (isDbMongo()) {
        await models.Member.updateOne(
            { _id: memberId, team_id: team.team_id },
            { $set: { attendance_status: nextStatus, entry_time: nextStatus === 'PRESENT' ? new Date(nowIso) : null } }
        );
        summary = await recomputeTeamAttendance(team, markedBy);
    } else {
        const db = getSqliteDb();
        await db.run('BEGIN IMMEDIATE TRANSACTION');
        try {
            await db.run(
                `UPDATE members SET attendance_status = ?, entry_time = ? WHERE id = ? AND team_db_id = ?`,
                [nextStatus, nextStatus === 'PRESENT' ? nowIso : null, memberId, team.id]
            );
            summary = await recomputeTeamAttendance(team, markedBy);
            await db.run('COMMIT');
        } catch (err) {
            await db.run('ROLLBACK').catch(() => {});
            throw err;
        }
    }

    await logActivity('ATTENDANCE TOGGLED', `Member "${member.name}" of [${team.team_id}] marked ${nextStatus}`, {
        actor: markedBy,
        actorRole: req.user && req.user.role,
        ip: extractClientIp(req)
    });

    return res.json({
        success: true,
        memberStatus: nextStatus,
        teamStatus: summary.status,
        presentCount: summary.presentCount,
        totalCount: summary.totalCount,
        integrityHash: summary.integrityHash
    });
}

async function listAllAttendance(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const teams = await getAllTeamsData();
    const records = [];
    for (const t of teams) {
        if (t.payment_verified === PAYMENT_STATUS.REJECTED) continue;
        for (const m of (t.members || [])) {
            records.push({
                id: m.id,
                team_id: t.team_id,
                team_name: t.name,
                payment_verified: t.payment_verified,
                member_name: m.name,
                name: m.name,
                role: m.role || 'MEMBER',
                college: m.college || '',
                email: maskEmail(m.email),
                phone: maskPhone(m.phone),
                status: m.attendance_status || 'ABSENT',
                entry_time: m.entry_time || null,
                encrypted_pii: encryptAttendanceData({
                    email: m.email || '',
                    phone: m.phone || '',
                    register_no: m.register_no || ''
                })
            });
        }
    }
    records.sort((a, b) => {
        const teamCmp = String(a.team_id || '').localeCompare(String(b.team_id || ''), undefined, {
            numeric: true,
            sensitivity: 'base'
        });
        if (teamCmp !== 0) return teamCmp;
        const aLeader = String(a.role || '').toUpperCase() === 'LEADER' ? 0 : 1;
        const bLeader = String(b.role || '').toUpperCase() === 'LEADER' ? 0 : 1;
        return aLeader - bLeader;
    });

    return res.json(records);
}

async function getAttendanceSummary(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const teams = await getAllTeamsData();
    let totalTeams = 0;
    let presentTeams = 0;
    let partialTeams = 0;
    let absentTeams = 0;
    let totalMembers = 0;
    let presentMembers = 0;

    for (const t of teams) {
        if (t.payment_verified === PAYMENT_STATUS.REJECTED) continue;
        totalTeams++;
        const members = t.members || [];
        const teamPresent = members.filter((m) => String(m.attendance_status || '').toUpperCase() === 'PRESENT').length;
        totalMembers += members.length;
        presentMembers += teamPresent;

        if (members.length === 0 || teamPresent === 0) absentTeams++;
        else if (teamPresent === members.length) presentTeams++;
        else partialTeams++;
    }

    const absentMembers = Math.max(0, totalMembers - presentMembers);
    const attendanceRate = totalMembers > 0 ? Number(((presentMembers / totalMembers) * 100).toFixed(2)) : 0;

    return res.json({
        success: true,
        totalTeams,
        presentTeams,
        partialTeams,
        absentTeams,
        totalMembers,
        presentMembers,
        absentMembers,
        attendanceRate
    });
}

async function issueAttendanceQrToken(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const team = await findTeamById(req.params.teamId);
    if (!team) return res.status(404).json({ error: 'Team not found.' });
    if (team.payment_verified !== PAYMENT_STATUS.VERIFIED) {
        return res.status(403).json({ error: 'QR token denied: team payment is not verified.' });
    }
    const ttlSeconds = Math.min(86400, Math.max(60, Number(req.query && req.query.ttl) || 3600));
    const qrToken = generateAttendanceQrToken({ teamId: team.team_id, ttlSeconds });
    return res.json({
        success: true,
        teamId: team.team_id,
        algorithm: 'AES-256-GCM',
        ttlSeconds,
        qrToken
    });
}

async function scanAttendanceQr(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const parsed = attendanceScanQrSchema.safeParse(req.body || {});
    if (!parsed.success) {
        return res.status(400).json({ error: parsed.error.issues[0].message });
    }

    const verified = verifyAttendanceQrToken(parsed.data.token);
    if (!verified.valid) {
        return res.status(401).json({ error: verified.error });
    }

    const payload = await buildScanInfoResponse(verified.teamId);
    if (!payload) return res.status(404).json({ error: 'Team not found.' });
    return res.json({
        ...payload,
        qrVerified: true,
        tokenIssuedAt: verified.iat,
        tokenExpiresAt: verified.exp
    });
}

async function verifyAttendanceIntegrity(req, res) {
    if (!isDbMongo() && !getSqliteDb()) return res.status(503).json({ error: 'Database unavailable.' });
    setNoCache(res);
    const team = await findTeamById(req.params.teamId);
    if (!team) return res.status(404).json({ error: 'Team not found.' });

    let logs = [];
    if (isDbMongo()) {
        logs = await models.AttendanceAuditLog
            .find({ team_id: team.team_id })
            .sort({ created_at: 1, _id: 1 })
            .lean();
    } else {
        logs = await getSqliteDb().all(
            'SELECT * FROM attendance_audit_logs WHERE team_id = ? ORDER BY id ASC',
            [team.team_id]
        );
    }

    let previousHash = 'GENESIS';
    const tamperedEntries = [];
    for (let i = 0; i < logs.length; i++) {
        const entry = logs[i];
        let decrypted = null;
        try {
            const { decryptAttendanceData } = require('../security/crypto');
            decrypted = entry.encrypted_snapshot ? decryptAttendanceData(entry.encrypted_snapshot) : null;
        } catch {
            tamperedEntries.push({ index: i, reason: 'AES-256-GCM decryption failed' });
            previousHash = entry.integrity_hash;
            continue;
        }

        const ok = entry.previous_hash === previousHash && verifyAttendanceIntegrityHash({
            teamId: entry.team_id,
            status: entry.status,
            presentCount: entry.present_count,
            totalCount: entry.total_count,
            markedBy: entry.marked_by,
            entryTime: decrypted ? decrypted.entry_time : null,
            previousHash: entry.previous_hash
        }, entry.integrity_hash);

        if (!ok) {
            tamperedEntries.push({ index: i, reason: 'HMAC-SHA256 hash chain mismatch' });
        }
        previousHash = entry.integrity_hash;
    }

    return res.json({
        success: true,
        teamId: team.team_id,
        algorithm: 'HMAC-SHA256 + AES-256-GCM',
        chainLength: logs.length,
        latestHash: previousHash,
        valid: tamperedEntries.length === 0,
        tamperedEntries
    });
}

module.exports = {
    attendanceLogin,
    verifyAttendanceSession,
    attendanceLogout,
    scanInfo,
    markMembers,
    toggleMember,
    listAllAttendance,
    getAttendanceSummary,
    issueAttendanceQrToken,
    scanAttendanceQr,
    verifyAttendanceIntegrity
};
