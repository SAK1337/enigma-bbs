'use strict';

const { strict: assert } = require('assert');

const WorldIdConfigModule = require('../core/user_world_id_config').getModule;

describe('World ID settings menu', () => {
    function makeModule(options = {}) {
        const mod = Object.create(WorldIdConfigModule.prototype);
        const messages = [];
        const statusView = {
            text: '',
            setText(text) {
                this.text = text;
            },
        };
        mod.client = {
            user: {
                userId: 42,
                authenticated: true,
                properties: {},
                processFailedLogin(userId, cb) {
                    mod.failedLoginCount = (mod.failedLoginCount || 0) + 1;
                    mod.failedLoginUserId = userId;
                    cb(null);
                },
            },
            session: { isSecure: options.secure !== false },
        };
        mod.worldIdConfig = {
            issuer: 'https://auth.world.test',
            verifiedGroup: 'humans',
        };
        mod.worldIdClient = options.worldIdClient || {
            isEnabled: () => true,
            start(userId, cb) {
                mod.startUserId = userId;
                cb(null, { userCode: 'ABCD-EFGH' });
            },
        };
        mod.menuConfig = { config: {} };
        mod.getView = () => statusView;
        mod.statusView = statusView;
        mod.messages = messages;
        mod.displayDetails = (message, cb) => {
            messages.push(message);
            cb(null);
        };
        mod.gotoMenu = (name, options, cb) => {
            mod.waitMenu = name;
            mod.waitOptions = options;
            cb(null);
        };
        return mod;
    }

    it('shows the current verification status and class', done => {
        const mod = makeModule();
        mod.getIdentityForUser = cb => cb(null, { assurance: 'orb-face' });
        mod.updateStatus(err => {
            assert.ifError(err);
            assert.equal(mod.statusView.text, 'Verified with World ID (orb-face).');
            done();
        });
    });

    it('reports when the feature is unavailable', done => {
        const mod = makeModule({
            worldIdClient: {
                isEnabled: () => false,
                start: () => assert.fail('must not start'),
            },
        });
        mod.updateStatus(err => {
            assert.ifError(err);
            assert.equal(mod.statusView.text, 'World ID verification is not available.');
            mod.startVerification(startErr => {
                assert.ifError(startErr);
                assert.deepEqual(mod.messages, [
                    'World ID verification is not available.',
                ]);
                done();
            });
        });
    });

    it('starts a flow and links an approved identity', done => {
        const mod = makeModule();
        const identity = {
            issuer: 'https://auth.world.test',
            subject: 'opaque-subject',
            assurance: 'orb',
        };
        mod.linkVerifiedIdentity = (result, cb) => {
            assert.equal(result, identity);
            cb(null);
        };
        mod.startVerification(err => {
            assert.ifError(err);
            assert.equal(mod.startUserId, 42);
            assert.equal(mod.waitMenu, 'userWorldIdWait');
            assert.equal(mod.waitOptions.extraArgs.flow.userCode, 'ABCD-EFGH');
            mod.waitOptions.extraArgs.onComplete(null, identity);
            assert.deepEqual(mod.messages, ['World ID verification complete (orb).']);
            done();
        });
    });

    it('does not start on an insecure connection', done => {
        let startCount = 0;
        const mod = makeModule({
            secure: false,
            worldIdClient: {
                isEnabled: () => true,
                start: () => ++startCount,
            },
        });
        mod.startVerification(err => {
            assert.ifError(err);
            assert.equal(startCount, 0);
            assert.deepEqual(mod.messages, ['A secure connection is required.']);
            done();
        });
    });

    it('removes verification after the right password', done => {
        const mod = makeModule();
        mod.passwordMatches = (password, cb) => {
            assert.equal(password, 'correct-password');
            cb(null, true);
        };
        mod.removeVerifiedIdentity = cb => cb(null, true);
        mod.removeVerification({ value: { password: 'correct-password' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, undefined);
            assert.deepEqual(mod.messages, ['World ID verification removed.']);
            done();
        });
    });

    it('counts a wrong password toward the account lock and removes nothing', done => {
        const mod = makeModule();
        mod.passwordMatches = (password, cb) => cb(null, false);
        mod.removeVerifiedIdentity = () => assert.fail('must not remove');
        mod.removeVerification({ value: { password: 'wrong-password' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, 1);
            assert.equal(mod.failedLoginUserId, 42);
            assert.deepEqual(mod.messages, [
                'Incorrect password; verification was not removed.',
            ]);
            done();
        });
    });
});
