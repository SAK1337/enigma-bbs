'use strict';

const { strict: assert } = require('assert');

const ConfigModule = require('../core/user_token_login_config').getModule;
const TokenLogin = require('../core/token_login');

describe('token login settings menu', () => {
    const saved = {};
    const Stubbed = ['isEnabled', 'getConfigProblem', 'getLink', 'beginProof'];
    let begun;
    let link;
    let problem;

    beforeEach(() => {
        Stubbed.forEach(name => (saved[name] = TokenLogin[name]));
        begun = [];
        link = { wallet: '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266', tokenId: '18' };
        problem = null;
        TokenLogin.isEnabled = () => true;
        TokenLogin.getConfigProblem = () => problem;
        TokenLogin.getLink = () => link;
        TokenLogin.beginProof = (client, purpose) => begun.push(purpose);
    });

    afterEach(() => Object.assign(TokenLogin, saved));

    function makeModule({ secure = true, matches = true, locked = false } = {}) {
        const mod = Object.create(ConfigModule.prototype);
        Object.assign(mod, { messages: [], menus: [], failures: 0, ends: 0 });
        mod.menuConfig = { config: {} };
        mod.client = {
            user: {
                userId: 2,
                isAuthenticated: () => true,
                processFailedLogin(userId, cb) {
                    ++mod.failures;
                    return cb(null);
                },
            },
            session: { isSecure: secure },
            end: () => ++mod.ends,
        };
        mod.isAccountLocked = () => locked;
        mod.passwordMatches = (password, cb) => cb(null, matches);
        mod.displayDetails = (text, cb) => {
            mod.messages.push(text);
            return cb(null);
        };
        mod.gotoMenu = (name, options, cb) => {
            mod.menus.push(name);
            return cb(null);
        };
        return mod;
    }

    const change = (mod, password = 'secret') =>
        new Promise((resolve, reject) =>
            mod.changeLink({ value: { password } }, err =>
                err ? reject(err) : resolve()
            )
        );

    it('shows the wallet and token, shortened', () => {
        assert.equal(makeModule().statusText(), 'Wallet 0xf39F...2266, token #18');
        link = { wallet: link.wallet, tokenId: null };
        assert.equal(makeModule().statusText(), 'Wallet 0xf39F...2266, token none');
        link = { wallet: null, tokenId: null };
        assert.match(makeModule().statusText(), /No wallet/);
    });

    it('goes to the proof screen once the password is right', async () => {
        const mod = makeModule();
        await change(mod);
        assert.deepEqual(begun, ['change']);
        assert.deepEqual(mod.menus, [TokenLogin.ProofMenu]);
    });

    it('counts a wrong password as a failed login', async () => {
        const mod = makeModule({ matches: false });
        await change(mod);
        assert.equal(mod.failures, 1);
        assert.deepEqual(begun, []);
        assert.match(mod.messages[0], /Incorrect password/);
    });

    it('changes nothing without a password, a secure connection or a set up board', async () => {
        const noPassword = makeModule();
        await change(noPassword, '');
        const open = makeModule({ secure: false });
        await change(open);
        problem = 'no node';
        const broken = makeModule();
        await change(broken);
        [noPassword, open, broken].forEach(mod => assert.deepEqual(mod.menus, []));
        assert.deepEqual(begun, []);
    });

    it('ends the session of a locked account', async () => {
        const mod = makeModule({ locked: true });
        await change(mod);
        assert.equal(mod.ends, 1);
        assert.deepEqual(begun, []);
    });
});
