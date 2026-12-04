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

//
//  The functions below call |cb| outside their try, so a throw from the
//  caller's callback is not caught and reported back through that same
//  callback as a database error.
//
function linkIdentity(userId, issuer, subject, assurance, cb) {
    try {
        userDb
            .prepare(
                `INSERT INTO user_external_identity
                    (issuer, subject, user_id, assurance, linked_at)
                VALUES (?, ?, ?, ?, ?);`
            )
            .run(issuer, subject, userId, assurance, getISOTimestampString());
    } catch (err) {
        return cb(identityLinkError(err));
    }
    return cb(null);
}

function getUserIdForIdentity(issuer, subject, cb) {
    let row;
    try {
        row = userDb
            .prepare(
                `SELECT user_id FROM user_external_identity
                WHERE issuer = ? AND subject = ?;`
            )
            .get(issuer, subject);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    return cb(null, row ? row.user_id : null);
}

function getIdentityForUser(userId, issuer, cb) {
    let row;
    try {
        row = userDb
            .prepare(
                `SELECT issuer, subject, user_id, assurance, linked_at
                FROM user_external_identity
                WHERE user_id = ? AND issuer = ?;`
            )
            .get(userId, issuer);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    return cb(null, identityFromRow(row));
}

function listIdentitiesForUser(userId, cb) {
    let rows;
    try {
        rows = userDb
            .prepare(
                `SELECT issuer, subject, user_id, assurance, linked_at
                FROM user_external_identity
                WHERE user_id = ?
                ORDER BY issuer;`
            )
            .all(userId);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    return cb(null, rows.map(identityFromRow));
}

function unlinkIdentity(userId, issuer, cb) {
    let result;
    try {
        result = userDb
            .prepare(
                `DELETE FROM user_external_identity
                WHERE user_id = ? AND issuer = ?;`
            )
            .run(userId, issuer);
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    return cb(null, result.changes > 0);
}
