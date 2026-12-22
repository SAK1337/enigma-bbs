'use strict';

//
//  users.tokenLogin.proofFirst in userLogin(): no password is looked at for
//  an account until a token shown on the connection has led to it
//  (TokenLogin.mayUsePassword()). Refused before the account is read.
//

const { strict: assert } = require('assert');
const Module = require('module');
const { Errors, ErrorReasons } = require('../core/enig_error.js');

let allowed;
const asked = [];

const STUBS = {
    './theme.js': { setClientTheme: () => {} },
    './client_connections.js': { clientConnections: [] },
    './logger.js': { log: { child: () => makeLog() } },
    './events.js': {
        getSystemEvents: () => ({ UserLogin: 'user login' }),
        emit: () => {},
    },
    './user.js': { AuthFactor1Types: { Password: 'password', SSHPubKey: 'sshPubKey' } },
    './token_login.js': {
        mayUsePassword: (client, username) => {
            asked.push(username);
            return allowed;
        },
        isUnfinished: () => false,
        isProofPending: () => false,
    },
    './message_area.js': {
        getMessageConferenceByTag: () => ({}),
        getMessageAreaByTag: () => ({}),
        getSuitableMessageConfAndAreaTags: () => [],
    },
    './file_base_area.js': {
        getFileAreaByTag: () => ({}),
        getDefaultFileAreaTag: () => '',
    },
    './stat_log.js': { now: new Date().toISOString(), KeepType: { Max: 'max' } },
    './config.js': {
        get: () => ({
            users: { badUserNames: ['root'], failedLogin: { disconnect: 3 } },
            statLog: { systemEvents: { loginHistoryMax: 10 } },
        }),
    },
};

function makeLog() {
    const log = { fields: {}, child: () => log };
    ['trace', 'debug', 'info', 'warn', 'error', 'fatal'].forEach(level => {
        log[level] = () => true;
    });
    return log;
}

describe('userLogin() with the token first (users.tokenLogin.proofFirst)', () => {
    let userLogin;

    before(() => {
        const loginModulePath = require.resolve('../core/user_login.js');
        const originalLoad = Module._load;
        Module._load = function (request, parent, isMain) {
            if (
                parent &&
                parent.filename === loginModulePath &&
                Object.prototype.hasOwnProperty.call(STUBS, request)
            ) {
                return STUBS[request];
            }
            return originalLoad(request, parent, isMain);
        };
        const savedCacheEntry = require.cache[loginModulePath];
        delete require.cache[loginModulePath];
        try {
            userLogin = require('../core/user_login.js').userLogin;
        } finally {
            Module._load = originalLoad;
            if (savedCacheEntry) {
                require.cache[loginModulePath] = savedCacheEntry;
            } else {
                delete require.cache[loginModulePath];
            }
        }
    });

    beforeEach(() => {
        allowed = false;
        asked.length = 0;
    });

    //  a client whose account answers every check with |authErr|
    function makeClient(authErr = Errors.BadLogin('Invalid password')) {
        const client = {
            clientEnded: false,
            remoteAddress: '127.0.0.1',
            friendlyRemoteAddress: () => '127.0.0.1',
            log: makeLog(),
            checks: 0,
            user: {
                properties: {},
                authenticateFactor1(authInfo, cb) {
                    ++client.checks;
                    return setImmediate(() => cb(authErr));
                },
            },
        };
        return client;
    }

    const login = (client, username, password, options = {}) =>
        new Promise(resolve => userLogin(client, username, password, options, resolve));

    it('refuses a password before a token is shown, without reading the account', async () => {
        const client = makeClient();
        const err = await login(client, 'alice', 'right or wrong');
        assert.equal(err.code, Errors.BadLogin().code);
        assert.equal(err.reasonCode, ErrorReasons.NotAllowed);
        assert.equal(client.checks, 0, 'the account was not asked');
        assert.deepEqual(asked, ['alice']);
    });

    it('answers later, as every other login does', done => {
        const client = makeClient();
        let answered = false;
        userLogin(client, 'alice', 'x', () => {
            answered = true;
            return done();
        });
        assert.equal(answered, false);
    });

    it('counts it toward the disconnect, as any failed attempt on the connection', async () => {
        const client = makeClient();
        await login(client, 'alice', 'x');
        await login(client, 'bob', 'x');
        assert.equal(client.sessionFailedLoginAttempts, 2);
        const third = await login(client, 'carol', 'x');
        assert.equal(third.reasonCode, ErrorReasons.TooMany);
        assert.equal(client.checks, 0);
    });

    it('answers nobody once the caller is gone', async () => {
        const client = makeClient();
        const answer = login(client, 'alice', 'x');
        client.clientEnded = true;
        assert.equal((await answer).reasonCode, ErrorReasons.ClientEnded);
        assert.equal(client.sessionFailedLoginAttempts, undefined);
    });

    it('checks the password of the account the token led to', async () => {
        allowed = true;
        const client = makeClient();
        const err = await login(client, 'alice', 'wrong');
        assert.equal(client.checks, 1, 'the account was asked');
        assert.match(err.message, /Invalid password/);
    });

    it('leaves a public key login alone: that is not a password', async () => {
        const client = makeClient();
        await login(client, 'alice', undefined, { authType: 'sshPubKey', ctx: {} });
        assert.equal(client.checks, 1);
        assert.deepEqual(asked, [], 'not asked about a password');
    });

    it('a banned name is still answered as one', async function () {
        this.timeout(5000);
        const client = makeClient();
        const err = await login(client, 'root', 'x');
        assert.equal(err.reasonCode, ErrorReasons.NotAllowed);
        assert.match(err.message, /Disallowed username/);
        assert.deepEqual(asked, []);
    });
});
