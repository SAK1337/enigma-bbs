'use strict';

const { strict: assert } = require('assert');

const WorldIdConfigModule = require('../core/user_world_id_config').getModule;
const { MenuModule } = require('../core/menu_module');
const configModule = require('../core/config');
const { getWorldIdClient } = require('../core/world_id');
const FakeWorldIdIssuer = require('./helpers/fake_world_id_issuer');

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
            end() {
                mod.endCount = (mod.endCount || 0) + 1;
            },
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
        mod.getIdentityForUser = cb =>
            cb(
                null,
                options.identity === undefined ? { assurance: 'orb' } : options.identity
            );
        mod.checkAccountLock = cb => cb(null, options.locked === true);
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

    function makeConfiguredModule(userId) {
        const mod = new WorldIdConfigModule({
            menuName: 'userWorldIdConfig',
            menuConfig: { config: {} },
            client: {
                user: { userId, authenticated: true },
                session: { isSecure: true },
            },
        });
        mod.messages = [];
        mod.displayDetails = (message, cb) => {
            mod.messages.push(message);
            cb(null);
        };
        mod.gotoMenu = (name, options, cb) => cb(null);
        return mod;
    }

    function startVerification(mod) {
        return new Promise((resolve, reject) => {
            mod.startVerification(err => (err ? reject(err) : resolve()));
        });
    }

    async function withSharedClient(issuer, worldIdConfig, run) {
        const previousConfig = configModule._pushTestConfig({
            menus: { cls: false },
            users: { worldId: worldIdConfig },
        });
        const client = getWorldIdClient();
        const saved = {
            request: client.request,
            now: client.now,
            startTimes: client.startTimes,
            boardRetryAfter: client.boardRetryAfter,
        };
        client.request = issuer.request.bind(issuer);
        client.startTimes = new Map();
        client.boardRetryAfter = 0;
        try {
            await run(client);
        } finally {
            Object.assign(client, saved);
            configModule._popTestConfig(previousConfig);
        }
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

    it('passes only an error to the menu display waterfall after mciReady', done => {
        const baseMciReady = MenuModule.prototype.mciReady;
        MenuModule.prototype.mciReady = (mciData, cb) => cb(null);
        const mod = makeModule();
        mod.prepViewController = (name, formId, mciData, cb) => cb(null, 'prepared');
        mod.validateMCIByViewIds = (name, viewIds, cb) => cb(null, 'validated');
        mod.updateStatus = cb => cb(null, 'updated');

        mod.mciReady({ menu: {} }, (...args) => {
            try {
                assert.ifError(args[0]);
                assert.equal(args.length, 1);
                done();
            } catch (err) {
                done(err);
            } finally {
                MenuModule.prototype.mciReady = baseMciReady;
            }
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

    it('shares account start limits across module instances and honors config reload', async () => {
        const issuer = new FakeWorldIdIssuer();
        const config = {
            enabled: true,
            issuer: issuer.issuer,
            clientId: issuer.clientId,
            clientSecret: 'test-client-secret',
            clientAuthMethod: 'client_secret_basic',
            acceptedClasses: ['orb'],
            startLimit: { windowMs: 600000, maxRequests: 1 },
        };
        await withSharedClient(issuer, config, async () => {
            const first = makeConfiguredModule(4201);
            const second = makeConfiguredModule(4201);

            await startVerification(first);
            await startVerification(second);
            assert.match(second.messages[0], /try again later/);
            assert.equal(
                issuer.requests.filter(r => r.url.endsWith('/device')).length,
                1
            );

            config.startLimit.maxRequests = 2;
            await startVerification(second);
            assert.equal(
                issuer.requests.filter(r => r.url.endsWith('/device')).length,
                2
            );
        });
    });

    it('shares the board-wide 429 pause across module instances', async () => {
        const issuer = new FakeWorldIdIssuer();
        issuer.queueDeviceResponse(
            429,
            { error: 'too_many_requests' },
            { 'Retry-After': '60' }
        );
        const config = {
            enabled: true,
            issuer: issuer.issuer,
            clientId: issuer.clientId,
            clientSecret: 'test-client-secret',
            clientAuthMethod: 'client_secret_basic',
            acceptedClasses: ['orb'],
            startLimit: { windowMs: 600000, maxRequests: 3 },
        };
        await withSharedClient(issuer, config, async client => {
            client.now = () => 1000000;
            const first = makeConfiguredModule(4202);
            const second = makeConfiguredModule(4203);

            await startVerification(first);
            assert.match(first.messages[0], /try again later/);
            const requestCount = issuer.requests.length;
            await startVerification(second);
            assert.match(second.messages[0], /try again later/);
            assert.equal(issuer.requests.length, requestCount);
        });
    });

    it('does not count an empty removal password as a failed login', done => {
        const mod = makeModule();
        mod.passwordMatches = () => assert.fail('must not check an empty password');
        mod.removeVerifiedIdentity = () => assert.fail('must not remove');
        mod.removeVerification({ value: { password: '' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, undefined);
            assert.equal(mod.endCount, undefined);
            assert.deepEqual(mod.messages, [
                'Enter your password; verification was not removed.',
            ]);
            done();
        });
    });

    it('does not check or count a password when there is nothing to remove', done => {
        const mod = makeModule({ identity: null });
        mod.passwordMatches = () => assert.fail('must not check a password');
        mod.removeVerifiedIdentity = () => assert.fail('must not remove');
        mod.removeVerification({ value: { password: 'wrong-password' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, undefined);
            assert.deepEqual(mod.messages, [
                'There is no World ID verification to remove.',
            ]);
            done();
        });
    });

    it('ends the session without accepting a password when already locked', done => {
        const mod = makeModule({ locked: true });
        mod.passwordMatches = () => assert.fail('must not accept another guess');
        mod.getIdentityForUser = () => assert.fail('must not look up a removal');
        mod.removeVerification({ value: { password: 'wrong-password' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, undefined);
            assert.equal(mod.endCount, 1);
            done();
        });
    });

    it('ends the session when a wrong removal password locks the account', done => {
        const mod = makeModule();
        mod.passwordMatches = (password, cb) => cb(null, false);
        mod.checkAccountLock = cb => cb(null, mod.failedLoginCount > 0);
        mod.removeVerifiedIdentity = () => assert.fail('must not remove');
        mod.removeVerification({ value: { password: 'wrong-password' } }, err => {
            assert.ifError(err);
            assert.equal(mod.failedLoginCount, 1);
            assert.equal(mod.endCount, 1);
            assert.deepEqual(mod.messages, []);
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
