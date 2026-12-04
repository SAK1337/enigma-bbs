/* jslint node: true */
'use strict';

const userDb = require('./database').dbs.user;
const { getISOTimestampString } = require('./database');
const { Errors } = require('./enig_error');

exports.linkIdentity = linkIdentity;
exports.getUserIdForIdentity = getUserIdForIdentity;
exports.getIdentityForUser = getIdentityForUser;
exports.listIdentitiesForUser = listIdentitiesForUser;
exports.unlinkIdentity = unlinkIdentity;

function identityFromRow(row) {
    if (!row) {
        return null;
    }

    return {
        issuer: row.issuer,
        subject: row.subject,
        userId: row.user_id,
        assurance: row.assurance,
        linkedAt: row.linked_at,
    };
}

function identityLinkError(err) {
    if (
        err.message.includes(
            'user_external_identity.issuer, user_external_identity.subject'
        )
    ) {
        return Errors.Duplicate('identity already linked');
    }
    if (
        err.message.includes(
            'user_external_identity.issuer, user_external_identity.user_id'
        )
    ) {
        return Errors.Duplicate('account already has an identity from this issuer');
    }
    return Errors.General(err.message);
}

function linkIdentity(userId, issuer, subject, assurance, cb) {
    try {
        userDb
            .prepare(
                `INSERT INTO user_external_identity
                    (issuer, subject, user_id, assurance, linked_at)
                VALUES (?, ?, ?, ?, ?);`
            )
            .run(issuer, subject, userId, assurance, getISOTimestampString());
        return cb(null);
    } catch (err) {
        return cb(identityLinkError(err));
    }
}

function getUserIdForIdentity(issuer, subject, cb) {
    try {
        const row = userDb
            .prepare(
                `SELECT user_id FROM user_external_identity
                WHERE issuer = ? AND subject = ?;`
            )
            .get(issuer, subject);
        return cb(null, row ? row.user_id : null);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
}

function getIdentityForUser(userId, issuer, cb) {
    try {
        const row = userDb
            .prepare(
                `SELECT issuer, subject, user_id, assurance, linked_at
                FROM user_external_identity
                WHERE user_id = ? AND issuer = ?;`
            )
            .get(userId, issuer);
        return cb(null, identityFromRow(row));
    } catch (err) {
        return cb(Errors.General(err.message));
    }
}

function listIdentitiesForUser(userId, cb) {
    try {
        const rows = userDb
            .prepare(
                `SELECT issuer, subject, user_id, assurance, linked_at
                FROM user_external_identity
                WHERE user_id = ?
                ORDER BY issuer;`
            )
            .all(userId);
        return cb(null, rows.map(identityFromRow));
    } catch (err) {
        return cb(Errors.General(err.message));
    }
}

function unlinkIdentity(userId, issuer, cb) {
    try {
        const result = userDb
            .prepare(
                `DELETE FROM user_external_identity
                WHERE user_id = ? AND issuer = ?;`
            )
            .run(userId, issuer);
        return cb(null, result.changes > 0);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
}
