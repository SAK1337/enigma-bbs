'use strict';

//
//  users.tokenLogin.proofFirst over SSH: no password is looked at. A caller
//  without a key that logs in is let in as nobody, to show a token at the
//  proof screen; a public key logs in as ever.
//

const { strict: assert } = require('assert');
const Module = require('module');
const Database = require('better-sqlite3');
const _ = require('lodash');
const ssh2 = require('ssh2');
const { generateKeys } = require('./helpers/ssh_keys.js');

const configModule = require('../core/config.js');
const configDefault = require('../core/config_default.js');
const dbModule = require('../core/database.js');
const Events = require('../core/events.js');

const FreshPaths = [
    '../core/user_group.js',
    '../core/user.js',
    '../core/user_login.js',
    '../core/servers/login/ssh.js',
    '../core/stat_log.js',
].map(p => require.resolve(p));
const UserLoginPath = FreshPaths[2];

function makeLog() {
    const log = { fields: {}, child: () => log };
    ['trace', 'debug', 'info', 'warn', 'error', 'fatal'].forEach(level => {
        log[level] = () => true;
    });
    return log;
}

const answer = (...args) => {
    const cb = args[args.length - 1];
    if ('function' === typeof cb) {
        return cb(null);
    }
};

const userLoginStubs = {
    './theme.js': { setClientTheme: () => {} },
    './client_connections.js': { clientConnections: [] },
    './logger.js': { log: { child: () => makeLog() } },
    './message_area.js': {
        getMessageConferenceByTag: () => ({}),
        getMessageAreaByTag: () => ({}),
        getSuitableMessageConfAndAreaTags: () => [],
    },
    './file_base_area.js': {
        getFileAreaByTag: () => ({}),
        getDefaultFileAreaTag: () => '',
    },
    './stat_log.js': {
        setUserStat: answer,
        incrementUserStat: answer,
        incrementSystemStat: answer,
        incrementNonPersistentSystemStat: answer,
        setNonPersistentSystemStat: answer,
        appendSystemLogEntry: answer,
        now: new Date().toISOString(),
        KeepType: { Max: 'max' },
    },
};

describe('SSH with the token first (users.tokenLogin.proofFirst)', function () {
    this.timeout(15000);

    const RightPass = 'right-pass';

    let saved;
    let previousConfig;
    let config;
    let db;
    let User;
    let UserProps;
    let ssh;
    let server;
    let port;
    let serverClients;
    let passProps;
    let derives;
    let savedDerive;
    let userSeq = 0;
    let onPrivateListener = false; //  which listener the calls come in on

    before(done => {
        config = _.merge(configDefault(), {
            debug: { assertsEnabled: false },
            menus: { cls: false },
            users: {
                failedLogin: { disconnect: 0, lockAccount: 0 },
                tokenLogin: { enabled: true, proofFirst: true },
            },
            loginServers: { ssh: { loginTimeoutSeconds: 0 } },
        });
        previousConfig = configModule._pushTestConfig(config);

        db = new Database(':memory:');
        db.exec(`
            CREATE TABLE user (
                id INTEGER PRIMARY KEY, user_name VARCHAR NOT NULL, UNIQUE(user_name)
            );
            CREATE TABLE user_property (
                user_id INTEGER NOT NULL, prop_name VARCHAR NOT NULL, prop_value VARCHAR,
                UNIQUE(user_id, prop_name)
            );
            CREATE TABLE user_group_member (
                group_name VARCHAR NOT NULL, user_id INTEGER NOT NULL,
                UNIQUE(group_name, user_id)
            );
            CREATE TABLE user_external_identity (
                issuer VARCHAR NOT NULL, subject VARCHAR NOT NULL,
                user_id INTEGER NOT NULL, assurance VARCHAR, linked_at DATETIME NOT NULL,
                UNIQUE(issuer, subject), UNIQUE(issuer, user_id)
            );
            CREATE TABLE user_wallet_ssh_key (
                user_id INTEGER NOT NULL, fingerprint VARCHAR NOT NULL,
                key_type VARCHAR NOT NULL, key_data VARCHAR NOT NULL,
                wallet VARCHAR NOT NULL, created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL, last_used_at DATETIME,
                UNIQUE(user_id, fingerprint)
            );
        `);

        saved = {
            modules: FreshPaths.map(p => require.cache[p]),
            userDb: dbModule.dbs.user,
            emit: Events.emit,
        };
        dbModule.dbs.user = db;
        FreshPaths.forEach(p => delete require.cache[p]);
        Events.emit = () => true;

        const originalLoad = Module._load;
        Module._load = function (request, parent, isMain) {
            if (
                parent &&
                parent.filename === UserLoginPath &&
                Object.prototype.hasOwnProperty.call(userLoginStubs, request)
            ) {
                return userLoginStubs[request];
            }
            return originalLoad(request, parent, isMain);
        };
        try {
            require(FreshPaths[4]);
            require(FreshPaths[0]);
            User = require(FreshPaths[1]);
            require(FreshPaths[2]);
            ssh = require(FreshPaths[3]);
        } finally {
            Module._load = originalLoad;
        }
        UserProps = require('../core/user_property.js');

        serverClients = [];
        server = new ssh2.Server({ hostKeys: [generateKeys('ed25519').private] });
        server.on('connection', (conn, info) => {
            const client = new ssh.SSHClient(conn, info);
            client.isPrivateAccess = onPrivateListener;
            client.log = makeLog();
            client.connectLog = client.log;
            client.session = { id: 1, uniqueId: `session-${serverClients.length}` };
            client.user = new User();
            client.acs = {
                subject: { client, user: client.user },
                hasMessageConfRead: () => true,
                hasMessageAreaRead: () => true,
                hasFileAreaRead: () => true,
            };
            client.on('end', () => client.end());
            client.on('ready', options => (client.firstMenuGiven = options.firstMenu));
            serverClients.push(client);
        });

        User.generatePasswordDerivedKeyAndSalt(RightPass, (err, info) => {
            if (err) {
                return done(err);
            }
            passProps = {
                [UserProps.PassPbkdf2Salt]: info.salt,
                [UserProps.PassPbkdf2Dk]: info.dk,
                [UserProps.PassHashParams]: JSON.stringify(User.PBKDF2),
            };
            server.listen(0, '127.0.0.1', () => {
                port = server.address().port;
                return done();
            });
        });
    });

    after(done => {
        serverClients.forEach(c => c.end());
        FreshPaths.forEach((p, i) => {
            if (saved.modules[i]) {
                require.cache[p] = saved.modules[i];
            } else {
                delete require.cache[p];
            }
        });
        dbModule.dbs.user = saved.userDb;
        Events.emit = saved.emit;
        configModule._popTestConfig(previousConfig);
        server.close(() => {
            db.close();
            return done();
        });
    });

    beforeEach(() => {
        config.users.tokenLogin.proofFirst = true;
        config.general.closedSystem = false;
        derives = 0;
        savedDerive = User.generatePasswordDerivedKey;
        User.generatePasswordDerivedKey = (...args) => {
            ++derives;
            return savedDerive.apply(User, args);
        };
    });

    afterEach(() => {
        User.generatePasswordDerivedKey = savedDerive;
    });

    function addUser({ withKey = false, group = 'users' } = {}) {
        const username = `tfuser${++userSeq}`;
        const keys = withKey ? generateKeys('ed25519') : null;
        const userId = Number(
            db.prepare('INSERT INTO user (user_name) VALUES (?)').run(username)
                .lastInsertRowid
        );
        const props = Object.assign(
            { [UserProps.AccountStatus]: String(User.AccountStatus.active) },
            passProps,
            keys ? { [UserProps.SSHPubKey]: keys.public } : {}
        );
        const stmt = db.prepare(
            'INSERT INTO user_property (user_id, prop_name, prop_value) VALUES (?, ?, ?)'
        );
        _.each(props, (value, name) => stmt.run(userId, name, value));
        db.prepare(
            'INSERT INTO user_group_member (group_name, user_id) VALUES (?, ?)'
        ).run(group, userId);
        return { username, userId, key: keys && ssh2.utils.parseKey(keys.private) };
    }

    //  One connection that tries |methods| in turn, and opens a shell if it
    //  gets in. Resolves with what happened once the connection is closed.
    function call(username, methods) {
        const result = { ready: false, prompted: false, firstMenu: undefined };
        const left = methods.slice();
        const sshClient = new ssh2.Client();
        return new Promise(resolve => {
            sshClient.on('ready', () => {
                result.ready = true;
                sshClient.shell(false, (err, stream) => {
                    if (err) {
                        result.error = err.message;
                        return sshClient.end();
                    }
                    stream.on('data', () => {});
                    //  the server answers the shell request once its client is ready
                    setTimeout(() => sshClient.end(), 100);
                });
            });
            sshClient.on('error', err => (result.error = err.message));
            sshClient.on('close', () => {
                result.serverClient = serverClients[serverClients.length - 1];
                result.firstMenu = result.serverClient.firstMenuGiven;
                return resolve(result);
            });
            sshClient.connect({
                host: '127.0.0.1',
                port,
                username,
                readyTimeout: 10000,
                authHandler: (methodsLeft, partial, cb) => {
                    const method = left.shift();
                    if (!method) {
                        return cb(false);
                    }
                    if ('keyboard-interactive' === method.type) {
                        method.prompt = (name, instructions, lang, prompts, finish) => {
                            result.prompted = prompts.length > 0;
                            return finish(prompts.map(() => 'typed-at-a-prompt'));
                        };
                    }
                    return cb(Object.assign({ username }, method));
                },
            });
        });
    }

    function assertLetInAsNobody(result) {
        assert.equal(result.ready, true, `let in (${result.error})`);
        assert.equal(result.serverClient.user.userId, 0, 'nobody is logged in');
        assert.equal(result.serverClient.user.isAuthenticated(), false);
        assert.equal(result.serverClient.isNotLoggedIn, true);
        assert.equal(derives, 0, 'no password was checked');
        assert.equal(result.firstMenu, 'telnetConnected', 'starts where a login is');
    }

    it('a password is not read: right, wrong, or for nobody at all', async () => {
        const user = addUser();
        for (const [username, password] of [
            [user.username, RightPass],
            [user.username, 'wrong-pass'],
            ['nobody-by-this-name', 'whatever'],
        ]) {
            assertLetInAsNobody(await call(username, [{ type: 'password', password }]));
        }
        assert.equal(
            db
                .prepare(
                    'SELECT COUNT(*) AS n FROM user_property WHERE user_id = ? AND prop_name = ?'
                )
                .get(user.userId, UserProps.FailedLoginAttempts).n,
            0,
            'no failed login is counted against the account'
        );
    });

    it('keyboard-interactive lets the caller in without asking anything', async () => {
        const user = addUser();
        const result = await call(user.username, [{ type: 'keyboard-interactive' }]);
        assertLetInAsNobody(result);
        assert.equal(result.prompted, false, 'no password prompt');
    });

    it('a request with no method is refused with the list, so keys come first', async () => {
        const result = await call('anyone', [{ type: 'none' }]);
        assert.equal(result.ready, false);
        assert.equal(result.serverClient.isNotLoggedIn, undefined);
    });

    it('the menu such a caller starts at can be set', async () => {
        config.loginServers.ssh.firstMenuNotLoggedIn = 'showYourToken';
        try {
            const result = await call('anyone', [{ type: 'password', password: 'x' }]);
            assert.equal(result.firstMenu, 'showYourToken');
        } finally {
            config.loginServers.ssh.firstMenuNotLoggedIn = '';
        }
    });

    it('a public key still logs in: this is how somebody exempt gets in', async () => {
        //  the first account is the sysop, who needs no token
        db.exec(
            'DELETE FROM user; DELETE FROM user_property; DELETE FROM user_group_member;'
        );
        const sysop = addUser({ withKey: true, group: 'sysops' });
        const result = await call(sysop.username, [
            { type: 'publickey', key: sysop.key },
        ]);
        assert.equal(result.ready, true, `logged in (${result.error})`);
        assert.equal(result.serverClient.user.userId, sysop.userId);
        assert.equal(result.serverClient.user.isAuthenticated(), true);
        assert.notEqual(result.serverClient.isNotLoggedIn, true);
        assert.equal(result.firstMenu, 'sshConnected');
        assert.equal(derives, 0);
    });

    it('a key that is not the account’s falls through to being let in as nobody', async () => {
        const user = addUser({ withKey: true });
        const other = ssh2.utils.parseKey(generateKeys('ed25519').private);
        const result = await call(user.username, [
            { type: 'publickey', key: other },
            { type: 'keyboard-interactive' },
        ]);
        assertLetInAsNobody(result);
    });

    it('keys that log in to nothing do not use up the attempts on the way there', async () => {
        config.users.failedLogin.disconnect = 2;
        try {
            const user = addUser({ withKey: true });
            const keys = [1, 2, 3].map(() =>
                ssh2.utils.parseKey(generateKeys('ed25519').private)
            );
            const result = await call(user.username, [
                ...keys.map(key => ({ type: 'publickey', key })),
                { type: 'keyboard-interactive' },
            ]);
            assertLetInAsNobody(result);
            assert.equal(result.serverClient.sessionFailedLoginAttempts, undefined);
        } finally {
            config.users.failedLogin.disconnect = 0;
        }
    });

    it('with the setting off, such keys count as failed attempts, as ever', async () => {
        config.users.tokenLogin.proofFirst = false;
        const user = addUser({ withKey: true });
        const other = ssh2.utils.parseKey(generateKeys('ed25519').private);
        const result = await call(user.username, [{ type: 'publickey', key: other }]);
        assert.equal(result.ready, false);
        assert.equal(result.serverClient.sessionFailedLoginAttempts, 1);
    });

    it('somebody exempt gets nowhere with a password', async () => {
        db.exec(
            'DELETE FROM user; DELETE FROM user_property; DELETE FROM user_group_member;'
        );
        const sysop = addUser({ withKey: true, group: 'sysops' });
        const result = await call(sysop.username, [
            { type: 'password', password: RightPass },
        ]);
        assertLetInAsNobody(result);
    });

    it('a new user name starts the application, as before', async () => {
        const result = await call('new', [{ type: 'password', password: 'x' }]);
        assert.equal(result.ready, true);
        assert.equal(result.firstMenu, 'sshConnectedNewUser');
        assert.notEqual(result.serverClient.isNotLoggedIn, true);
    });

    it('on a closed system a new user name is nobody too, not an applicant', async () => {
        config.general.closedSystem = true;
        const result = await call('new', [{ type: 'password', password: 'x' }]);
        assertLetInAsNobody(result);
    });

    it('with the setting off, a password is checked as ever', async () => {
        config.users.tokenLogin.proofFirst = false;
        const user = addUser();
        const wrong = await call(user.username, [
            { type: 'password', password: 'wrong-pass' },
        ]);
        assert.equal(wrong.ready, false);
        assert.ok(derives > 0, 'the password was checked');
        assert.notEqual(wrong.serverClient.isNotLoggedIn, true);
    });

    describe('with a private listener (loginServers.ssh.private)', () => {
        let sysop;
        const wipe = () =>
            db.exec(
                'DELETE FROM user; DELETE FROM user_property; DELETE FROM user_group_member;'
            );
        const password = { type: 'password', password: RightPass };

        beforeEach(() => {
            config.loginServers.ssh.private.enabled = true;
            onPrivateListener = true;
            wipe();
            sysop = addUser({ withKey: true, group: 'sysops' });
        });

        afterEach(() => {
            config.loginServers.ssh.private.enabled = false;
            config.loginServers.ssh.private.groups = ['sysops'];
            onPrivateListener = false;
        });

        function assertRefused(result) {
            assert.equal(result.ready, false);
            assert.equal(result.serverClient.user.userId, 0);
            assert.equal(result.serverClient.user.isAuthenticated(), false);
        }

        it('is off by default', () => {
            assert.equal(configDefault().loginServers.ssh.private.enabled, false);
        });

        it('there, a sysop logs in by password, with no token', async () => {
            const result = await call(sysop.username, [password]);
            assert.equal(result.ready, true, `logged in (${result.error})`);
            assert.equal(result.serverClient.user.userId, sysop.userId);
            assert.equal(result.serverClient.user.isAuthenticated(), true);
            assert.equal(result.firstMenu, 'sshConnected');
        });

        it('there, a wrong password is refused, and nobody is let in as nobody', async () => {
            assertRefused(
                await call(sysop.username, [{ type: 'password', password: 'wrong' }])
            );
            assert.ok(derives > 0, 'it was checked');
            assertRefused(await call('no-such-name', [password]));
            assertRefused(await call(sysop.username, [{ type: 'none' }]));
        });

        it('there, somebody else is refused with the right password or key', async () => {
            const user = addUser({ withKey: true });
            assertRefused(await call(user.username, [password]));
            assertRefused(
                await call(user.username, [{ type: 'publickey', key: user.key }])
            );
        });

        it('elsewhere, a sysop is refused by key and no password is read', async () => {
            onPrivateListener = false;
            assertRefused(
                await call(sysop.username, [{ type: 'publickey', key: sysop.key }])
            );
            derives = 0;
            assertLetInAsNobody(await call(sysop.username, [password]));
        });

        it('elsewhere, a sysop is refused by password without the token first', async () => {
            onPrivateListener = false;
            config.users.tokenLogin.proofFirst = false;
            assertRefused(await call(sysop.username, [password]));
            //  a second one: not only the first account counts
            const second = addUser({ group: 'sysops' });
            assertRefused(await call(second.username, [password]));
        });

        it('elsewhere, everybody else logs in as ever', async () => {
            onPrivateListener = false;
            config.users.tokenLogin.proofFirst = false;
            config.users.tokenLogin.enabled = false;
            try {
                const user = addUser();
                const result = await call(user.username, [password]);
                assert.equal(result.ready, true, `logged in (${result.error})`);
                assert.equal(result.serverClient.user.userId, user.userId);
            } finally {
                config.users.tokenLogin.enabled = true;
            }
        });

        it('the first account counts whatever its groups, and no groups means sysops', async () => {
            const PrivateAccess = require('../core/private_access.js');
            for (const groups of [['sysops'], [], 'sysops', undefined]) {
                config.loginServers.ssh.private.groups = groups;
                assert.equal(PrivateAccess.isMember({ userId: 1, groups: [] }), true);
                assert.equal(
                    PrivateAccess.isMember({ userId: 2, groups: ['sysops'] }),
                    true
                );
                assert.equal(
                    PrivateAccess.isMember({ userId: 2, groups: ['users'] }),
                    false
                );
            }
        });

        it('the first account is applied for there, and no other', async () => {
            const { refusesApplication } = require('../core/private_access.js');
            const there = { isPrivateAccess: true };
            assertRefused(await call('new', [password]));
            assert.equal(refusesApplication(there), true);
            assert.equal(refusesApplication({}), false);

            wipe();
            const result = await call('new', [password]);
            assert.equal(result.firstMenu, 'sshConnectedNewUser');
            assert.equal(refusesApplication(there), false);
            assert.equal(refusesApplication({}), true);
        });
    });
});
