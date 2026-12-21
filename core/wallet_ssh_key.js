/* jslint node: true */
'use strict';

//
//  SSH keys a login wallet has approved: the "remembered terminals" of token
//  login (see core/token_login.js).
//
//  The caller's wallet signs, along with a login, that the SSH key their
//  terminal just offered may log in to the account for a while. From then on
//  the SSH handshake, itself a signature over that very connection, is the
//  proof that the wallet is behind it, with no password and no phone. Whether
//  the wallet still holds the token is asked at each login all the same.
//
//  A key counts only while the wallet that approved it is the account's.
//

//  ENiGMA½
const configModule = require('./config.js');
const UserProps = require('./user_property.js');
const { Errors } = require('./enig_error.js');
const Log = require('./logger.js');

//  deps
const crypto = require('crypto');
const _ = require('lodash');

exports.noteOffered = noteOffered;
exports.getOffered = getOffered;
exports.fingerprintOf = fingerprintOf;
exports.rememberDays = rememberDays;
exports.remember = remember;
exports.findFor = findFor;
exports.isApproved = isApproved;
exports.touch = touch;
exports.list = list;
exports.forget = forget;

//  What core/servers/login/ssh.js can check a signature of
const KeyTypes = [
    'ssh-ed25519',
    'ecdsa-sha2-nistp256',
    'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp521',
    'ssh-rsa',
];

//  An SSH client with many keys offers them all; no use in keeping more
const MaxOffered = 3;

//  An account's keys: with more, the oldest goes
const MaxPerAccount = 10;

//  Per connection, off the client object: what its SSH client offered
const offered = new WeakMap();

const userDb = () => require('./database.js').dbs.user;

const settings = () => _.get(configModule.get(), 'users.tokenLogin') || {};

//  For how long a key is approved; 0: not at all
function rememberDays() {
    const { enabled, rememberKeyDays } = settings();
    return enabled && Number.isFinite(rememberKeyDays) && rememberKeyDays > 0
        ? rememberKeyDays
        : 0;
}

//
//  An SSH client showed |key| ({ algo, data }: the key type and the public key
//  blob), accepted or not. That proves nothing, and need not: approving a key
//  one does not have lets in whoever does have it, not the one who showed it,
//  and the wallet is shown its fingerprint.
//
function noteOffered(client, key) {
    if (!key || !KeyTypes.includes(key.algo) || !Buffer.isBuffer(key.data)) {
        return;
    }
    const keys = offered.get(client) || [];
    if (keys.length < MaxOffered && !keys.some(k => k.data.equals(key.data))) {
        keys.push({ algo: key.algo, data: Buffer.from(key.data) });
        offered.set(client, keys);
    }
}

//  The key to ask about: the one the client offered first
function getOffered(client) {
    return (offered.get(client) || [])[0] || null;
}

//  As ssh-keygen -l shows it
function fingerprintOf(key) {
    const hash = crypto.createHash('sha256').update(key.data).digest('base64');
    return `SHA256:${hash.replace(/=+$/, '')}`;
}

//  |wallet| approved |key| for |userId|, in place of an earlier approval of it
function remember(userId, wallet, key, now = Date.now()) {
    const days = rememberDays();
    if (0 === days) {
        throw Errors.Invalid('SSH keys are not remembered on this board');
    }
    userDb()
        .prepare(
            `REPLACE INTO user_wallet_ssh_key
                (user_id, fingerprint, key_type, key_data, wallet, created_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?);`
        )
        .run(
            userId,
            fingerprintOf(key),
            key.algo,
            key.data.toString('base64'),
            wallet,
            new Date(now).toISOString(),
            new Date(now + days * 24 * 60 * 60 * 1000).toISOString()
        );
    userDb()
        .prepare(
            `DELETE FROM user_wallet_ssh_key
            WHERE user_id = ? AND fingerprint NOT IN (
                SELECT fingerprint FROM user_wallet_ssh_key
                WHERE user_id = ?
                ORDER BY created_at DESC, rowid DESC LIMIT ${MaxPerAccount}
            );`
        )
        .run(userId, userId);
}

//
//  Only an account that has to show a token: the key stands for the wallet, and
//  is worth nothing without the token. For one that does not have to (a
//  sysop), it would be a login that nothing ever takes back.
//
function hasToShowToken(userId) {
    const { mustProve } = require('./token_login.js');
    const groups = userDb()
        .prepare(`SELECT group_name FROM user_group_member WHERE user_id = ?;`)
        .all(userId)
        .map(row => row.group_name);
    return mustProve({ userId, groups });
}

//
//  The approval of |key| for |userId| that counts now, or null: { wallet,
//  fingerprint, lastUsedAt }, the last before now. |properties| are the
//  account's.
//
function findFor(userId, properties, key, now = Date.now()) {
    if (0 === rememberDays() || !key || !Buffer.isBuffer(key.data)) {
        return null;
    }
    const wallet = _.get(properties, UserProps.TokenLoginWallet);
    if (!wallet) {
        return null;
    }
    let row;
    try {
        if (!hasToShowToken(userId)) {
            return null;
        }
        row = userDb()
            .prepare(
                `SELECT fingerprint, key_type, key_data, wallet, expires_at,
                    created_at, last_used_at
                FROM user_wallet_ssh_key
                WHERE user_id = ? AND fingerprint = ?;`
            )
            .get(userId, fingerprintOf(key));
    } catch (err) {
        Log.log.warn({ error: err.message }, 'Remembered SSH keys could not be read');
        return null;
    }
    if (
        !row ||
        row.key_type !== key.algo ||
        !Buffer.from(row.key_data, 'base64').equals(key.data) ||
        row.wallet.toLowerCase() !== wallet.toLowerCase() ||
        !(Date.parse(row.expires_at) > now)
    ) {
        return null;
    }
    return {
        wallet: row.wallet,
        fingerprint: row.fingerprint,
        lastUsedAt: row.last_used_at || row.created_at,
    };
}

//  Is the key with |fingerprint| still approved by |wallet| for |userId|?
function isApproved(userId, wallet, fingerprint, now = Date.now()) {
    const row = userDb()
        .prepare(
            `SELECT wallet, expires_at FROM user_wallet_ssh_key
            WHERE user_id = ? AND fingerprint = ?;`
        )
        .get(userId, fingerprint);
    return (
        !!row &&
        row.wallet.toLowerCase() === wallet.toLowerCase() &&
        Date.parse(row.expires_at) > now
    );
}

//  For the user's own list; no login fails for it
function touch(userId, fingerprint, now = Date.now()) {
    try {
        userDb()
            .prepare(
                `UPDATE user_wallet_ssh_key SET last_used_at = ?
                WHERE user_id = ? AND fingerprint = ?;`
            )
            .run(new Date(now).toISOString(), userId, fingerprint);
    } catch (err) {
        Log.log.warn({ error: err.message }, 'Use of an SSH key could not be noted');
    }
}

//  |userId|'s keys that have not run out, the newest first
function list(userId, now = Date.now()) {
    return userDb()
        .prepare(
            `SELECT fingerprint, key_type AS type, created_at AS createdAt,
                expires_at AS expiresAt, last_used_at AS lastUsedAt
            FROM user_wallet_ssh_key
            WHERE user_id = ? AND expires_at > ?
            ORDER BY created_at DESC, fingerprint;`
        )
        .all(userId, new Date(now).toISOString());
}

//  Forget one key, or all; returns how many there were
function forget(userId, fingerprint) {
    return fingerprint
        ? userDb()
              .prepare(
                  `DELETE FROM user_wallet_ssh_key WHERE user_id = ? AND fingerprint = ?;`
              )
              .run(userId, fingerprint).changes
        : userDb()
              .prepare(`DELETE FROM user_wallet_ssh_key WHERE user_id = ?;`)
              .run(userId).changes;
}
