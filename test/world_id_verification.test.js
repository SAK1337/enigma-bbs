'use strict';

const { strict: assert } = require('assert');

const dbModule = require('../core/database');
const db = dbModule.createUserDatabase();
[
    '../core/user_external_identity',
    '../core/user_group',
    '../core/world_id_verification',
].forEach(modulePath => {
    delete require.cache[require.resolve(modulePath)];
});
const UserGroup = require('../core/user_group');
const WorldIdVerification = require('../core/world_id_verification');

const ISSUER = 'https://auth.world.test';
const CONFIG = { issuer: ISSUER, verifiedGroup: 'humans' };

describe('World ID verification persistence', () => {
    let firstUser;
    let secondUser;
    let originalAdd;
    let originalRemove;

    beforeEach(() => {
        db.exec(
            'DELETE FROM user_external_identity; DELETE FROM user_group_member; DELETE FROM user;'
        );
        firstUser = {
            userId: db
                .prepare('INSERT INTO user (user_name) VALUES (?);')
                .run('first-user').lastInsertRowid,
            groups: ['users'],
        };
        secondUser = {
            userId: db
                .prepare('INSERT INTO user (user_name) VALUES (?);')
                .run('second-user').lastInsertRowid,
            groups: ['users'],
        };
        originalAdd = UserGroup.addUserToGroup;
        originalRemove = UserGroup.removeUserFromGroup;
    });

    afterEach(() => {
        UserGroup.addUserToGroup = originalAdd;
        UserGroup.removeUserFromGroup = originalRemove;
    });

    function link(user, subject = 'opaque-subject') {
        return new Promise((resolve, reject) => {
            WorldIdVerification.linkVerifiedIdentity(
                user,
                { issuer: ISSUER, subject, assurance: 'orb' },
                CONFIG,
                err => (err ? reject(err) : resolve())
            );
        });
    }

    function remove(user) {
        return new Promise((resolve, reject) => {
            WorldIdVerification.removeVerifiedIdentity(user, CONFIG, (err, removed) =>
                err ? reject(err) : resolve(removed)
            );
        });
    }

    function linkCount() {
        return db.prepare('SELECT COUNT(*) AS count FROM user_external_identity;').get()
            .count;
    }

    function hasGroup(user, group = 'humans') {
        return !!db
            .prepare(
                'SELECT 1 FROM user_group_member WHERE user_id = ? AND group_name = ?;'
            )
            .get(user.userId, group);
    }

    it('links a first verification and grants the group in the session', async () => {
        await link(firstUser);

        assert.equal(linkCount(), 1);
        assert.equal(hasGroup(firstUser), true);
        assert.deepEqual(firstUser.groups, ['users', 'humans']);
        const identity = db.prepare('SELECT * FROM user_external_identity;').get();
        assert.equal(identity.user_id, firstUser.userId);
        assert.equal(identity.subject, 'opaque-subject');
        assert.equal(identity.assurance, 'orb');
    });

    it('refuses an identity another account holds and changes nothing', async () => {
        await link(firstUser);
        await assert.rejects(link(secondUser), /identity already linked/);

        assert.equal(linkCount(), 1);
        assert.equal(hasGroup(secondUser), false);
        assert.deepEqual(secondUser.groups, ['users']);
        assert.equal(hasGroup(firstUser), true);
        assert.deepEqual(firstUser.groups, ['users', 'humans']);
    });

    it('rolls back the link when the group write fails', async () => {
        UserGroup.addUserToGroup = (userId, group, cb) => {
            assert.deepEqual(firstUser.groups, ['users']);
            cb(new Error('group write failed'));
        };

        await assert.rejects(link(firstUser), /group write failed/);
        assert.equal(linkCount(), 0);
        assert.equal(hasGroup(firstUser), false);
        assert.deepEqual(firstUser.groups, ['users']);
    });

    it('unlinks and removes the group in one transaction', async () => {
        await link(firstUser);
        const removed = await remove(firstUser);

        assert.equal(removed, true);
        assert.equal(linkCount(), 0);
        assert.equal(hasGroup(firstUser), false);
        assert.deepEqual(firstUser.groups, ['users']);
    });

    it('leaves the link and group intact when group removal fails', async () => {
        await link(firstUser);
        UserGroup.removeUserFromGroup = (userId, group, cb) => {
            cb(new Error('group removal failed'));
        };

        await assert.rejects(remove(firstUser), /group removal failed/);
        assert.equal(linkCount(), 1);
        assert.equal(hasGroup(firstUser), true);
        assert.deepEqual(firstUser.groups, ['users', 'humans']);
    });

    it('reports nothing to remove on a second call', async () => {
        await link(firstUser);
        await remove(firstUser);
        db.prepare(
            'INSERT INTO user_group_member (group_name, user_id) VALUES (?, ?);'
        ).run('humans', firstUser.userId);
        firstUser.groups.push('humans');

        const removed = await remove(firstUser);
        assert.equal(removed, false);
        assert.equal(hasGroup(firstUser), true);
        assert.deepEqual(firstUser.groups, ['users', 'humans']);
    });
});
