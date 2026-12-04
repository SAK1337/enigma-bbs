'use strict';

const { strict: assert } = require('assert');
const async = require('async');
const dbModule = require('../core/database');

const db = dbModule.createUserDatabase();
const UserExternalIdentity = require('../core/user_external_identity');

describe('user external identity schema', function () {
    it('initialises the same user database twice, keeping its links', function () {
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

        assert.doesNotThrow(() => dbModule.createUserDatabase(testDb));
        assert.equal(dbModule.dbs.user, testDb);

        const table = testDb
            .prepare(
                `SELECT name FROM sqlite_master
                WHERE type = 'table' AND name = 'user_external_identity';`
            )
            .get();
        assert.ok(table);
        const links = testDb.prepare(`SELECT * FROM user_external_identity;`).all();
        assert.deepEqual(links, [
            {
                issuer: 'https://issuer.example',
                subject: 'subject',
                user_id: userId,
                assurance: 'orb',
                linked_at: '2026-12-04',
            },
        ]);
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

    describe('a throw in the callback', function () {
        //  |call(cb)| starts an operation; its callback throws
        function callbackErrorWhenThrowing(call) {
            const errs = [];
            assert.throws(
                () =>
                    call(err => {
                        errs.push(err);
                        throw new Error('downstream');
                    }),
                /downstream/
            );
            assert.equal(errs.length, 1, 'the callback runs once');
            return errs[0];
        }

        const link = cb =>
            UserExternalIdentity.linkIdentity(userId, issuer, 'first-subject', 'orb', cb);

        const OPERATIONS = {
            getUserIdForIdentity: cb =>
                UserExternalIdentity.getUserIdForIdentity(issuer, 'first-subject', cb),
            getIdentityForUser: cb =>
                UserExternalIdentity.getIdentityForUser(userId, issuer, cb),
            listIdentitiesForUser: cb =>
                UserExternalIdentity.listIdentitiesForUser(userId, cb),
            unlinkIdentity: cb => UserExternalIdentity.unlinkIdentity(userId, issuer, cb),
        };

        it('linkIdentity() lets it reach the caller, and calls back once', function () {
            assert.ifError(callbackErrorWhenThrowing(link));
            assertFirstLinkUnchanged();
        });

        it('linkIdentity() does the same when it reports a conflict', function () {
            link(err => assert.ifError(err));
            const err = callbackErrorWhenThrowing(cb =>
                UserExternalIdentity.linkIdentity(
                    secondUserId,
                    issuer,
                    'first-subject',
                    'orb',
                    cb
                )
            );
            assert.equal(err.reason, 'identity already linked');
            assertFirstLinkUnchanged();
        });

        for (const [name, call] of Object.entries(OPERATIONS)) {
            it(`${name}() lets it reach the caller, and calls back once`, function () {
                link(err => assert.ifError(err));
                assert.ifError(callbackErrorWhenThrowing(call));
            });
        }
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
