'use strict';

const { strict: assert } = require('assert');
const async = require('async');
const dbModule = require('../core/database');

const db = dbModule.createUserDatabase();
const UserExternalIdentity = require('../core/user_external_identity');

describe('user external identity schema', function () {
    it('initialises an in-memory user database twice', function () {
        const firstDb = dbModule.createUserDatabase();
        assert.doesNotThrow(() => dbModule.createUserDatabase());

        const table = firstDb
            .prepare(
                `SELECT name FROM sqlite_master
                WHERE type = 'table' AND name = 'user_external_identity';`
            )
            .get();
        assert.ok(table);
    });

    it('removes identity links when a user row is deleted', function () {
        const testDb = dbModule.createUserDatabase();
        const userId = testDb
            .prepare(`INSERT INTO user (user_name) VALUES (?);`)
            .run('linked-user').lastInsertRowid;
        testDb
            .prepare(
                `INSERT INTO user_external_identity
                    (issuer, subject, user_id, assurance, linked_at)
                VALUES (?, ?, ?, ?, ?);`
            )
            .run('https://issuer.example', 'subject', userId, 'orb', '2026-12-04');

        testDb.prepare(`DELETE FROM user WHERE id = ?;`).run(userId);

        const link = testDb
            .prepare(`SELECT * FROM user_external_identity WHERE user_id = ?;`)
            .get(userId);
        assert.equal(link, undefined);
    });
});

describe('userExternalIdentity', function () {
    const issuer = 'https://issuer.example';
    let userId;
    let secondUserId;

    beforeEach(function () {
        db.exec(`DELETE FROM user_external_identity; DELETE FROM user;`);
        userId = db
            .prepare(`INSERT INTO user (user_name) VALUES (?);`)
            .run('first-user').lastInsertRowid;
        secondUserId = db
            .prepare(`INSERT INTO user (user_name) VALUES (?);`)
            .run('second-user').lastInsertRowid;
    });

    function assertFirstLinkUnchanged() {
        const rows = db.prepare(`SELECT * FROM user_external_identity;`).all();
        assert.equal(rows.length, 1);
        assert.equal(rows[0].user_id, userId);
        assert.equal(rows[0].issuer, issuer);
        assert.equal(rows[0].subject, 'first-subject');
        assert.equal(rows[0].assurance, 'orb');
    }

    it('rejects an identity held by another account without changing the link', function (done) {
        UserExternalIdentity.linkIdentity(userId, issuer, 'first-subject', 'orb', err => {
            assert.ifError(err);
            UserExternalIdentity.linkIdentity(
                secondUserId,
                issuer,
                'first-subject',
                'selfie',
                conflictErr => {
                    assert.ok(conflictErr);
                    assert.equal(conflictErr.reason, 'identity already linked');
                    assertFirstLinkUnchanged();
                    done();
                }
            );
        });
    });

    it('rejects a second identity from an issuer without changing the link', function (done) {
        UserExternalIdentity.linkIdentity(userId, issuer, 'first-subject', 'orb', err => {
            assert.ifError(err);
            UserExternalIdentity.linkIdentity(
                userId,
                issuer,
                'second-subject',
                'selfie',
                conflictErr => {
                    assert.ok(conflictErr);
                    assert.equal(
                        conflictErr.reason,
                        'account already has an identity from this issuer'
                    );
                    assertFirstLinkUnchanged();
                    done();
                }
            );
        });
    });

    it('keeps the same subject separate under different issuers', function (done) {
        const productionIssuer = 'https://production.example';
        async.series(
            [
                callback =>
                    UserExternalIdentity.linkIdentity(
                        userId,
                        issuer,
                        'shared-subject',
                        'orb',
                        callback
                    ),
                callback =>
                    UserExternalIdentity.linkIdentity(
                        secondUserId,
                        productionIssuer,
                        'shared-subject',
                        'selfie',
                        callback
                    ),
                callback => {
                    UserExternalIdentity.getUserIdForIdentity(
                        productionIssuer,
                        'shared-subject',
                        (err, linkedUserId) => {
                            assert.ifError(err);
                            assert.equal(linkedUserId, secondUserId);
                            return callback(null);
                        }
                    );
                },
                callback => {
                    UserExternalIdentity.listIdentitiesForUser(
                        userId,
                        (err, identities) => {
                            assert.ifError(err);
                            assert.equal(identities.length, 1);
                            assert.equal(identities[0].issuer, issuer);
                            assert.equal(identities[0].subject, 'shared-subject');
                            return callback(null);
                        }
                    );
                },
            ],
            done
        );
    });

    it('matches subjects with exact letter case', function (done) {
        UserExternalIdentity.linkIdentity(userId, issuer, 'AbC', 'orb', err => {
            assert.ifError(err);
            UserExternalIdentity.getUserIdForIdentity(
                issuer,
                'abc',
                (lookupErr, linkedUserId) => {
                    assert.ifError(lookupErr);
                    assert.equal(linkedUserId, null);
                    done();
                }
            );
        });
    });

    it('returns empty results without errors when nothing is linked', function (done) {
        async.series(
            [
                callback => {
                    UserExternalIdentity.getUserIdForIdentity(
                        issuer,
                        'missing',
                        (err, linkedUserId) => {
                            assert.ifError(err);
                            assert.equal(linkedUserId, null);
                            return callback(null);
                        }
                    );
                },
                callback => {
                    UserExternalIdentity.getIdentityForUser(
                        userId,
                        issuer,
                        (err, identity) => {
                            assert.ifError(err);
                            assert.equal(identity, null);
                            return callback(null);
                        }
                    );
                },
                callback => {
                    UserExternalIdentity.listIdentitiesForUser(
                        userId,
                        (err, identities) => {
                            assert.ifError(err);
                            assert.deepEqual(identities, []);
                            return callback(null);
                        }
                    );
                },
            ],
            done
        );
    });

    it('links an identity to another account after unlinking it', function (done) {
        async.series(
            [
                callback =>
                    UserExternalIdentity.linkIdentity(
                        userId,
                        issuer,
                        'relink-subject',
                        'orb',
                        callback
                    ),
                callback => {
                    UserExternalIdentity.unlinkIdentity(
                        userId,
                        issuer,
                        (err, removed) => {
                            assert.ifError(err);
                            assert.equal(removed, true);
                            return callback(null);
                        }
                    );
                },
                callback =>
                    UserExternalIdentity.linkIdentity(
                        secondUserId,
                        issuer,
                        'relink-subject',
                        'orb',
                        callback
                    ),
                callback => {
                    UserExternalIdentity.getUserIdForIdentity(
                        issuer,
                        'relink-subject',
                        (err, linkedUserId) => {
                            assert.ifError(err);
                            assert.equal(linkedUserId, secondUserId);
                            return callback(null);
                        }
                    );
                },
            ],
            done
        );
    });

    it('links an identity and looks it up in both directions', function (done) {
        UserExternalIdentity.linkIdentity(
            userId,
            issuer,
            'opaque-subject',
            'orb',
            err => {
                assert.ifError(err);
                UserExternalIdentity.getUserIdForIdentity(
                    issuer,
                    'opaque-subject',
                    (lookupErr, linkedUserId) => {
                        assert.ifError(lookupErr);
                        assert.equal(linkedUserId, userId);
                        UserExternalIdentity.getIdentityForUser(
                            userId,
                            issuer,
                            (identityErr, identity) => {
                                assert.ifError(identityErr);
                                assert.equal(identity.subject, 'opaque-subject');
                                assert.equal(identity.assurance, 'orb');
                                assert.ok(!Number.isNaN(Date.parse(identity.linkedAt)));
                                done();
                            }
                        );
                    }
                );
            }
        );
    });
});
