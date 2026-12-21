'use strict';

const { strict: assert } = require('assert');
const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const paths = require('path');
const Database = require('better-sqlite3');
const ssh2 = require('ssh2');

const configModule = require('../core/config');
const dbModule = require('../core/database');
const WalletSshKey = require('../core/wallet_ssh_key');
const { generateKeys } = require('./helpers/ssh_keys');

const Alice = '0x' + 'aA'.repeat(20);
const Bob = '0x' + 'bB'.repeat(20);
const Day = 24 * 60 * 60 * 1000;

const makeKey = (type = 'ed25519', opts) => {
    const key = ssh2.utils.parseKey(generateKeys(type, opts).public);
    return { algo: key.type, data: key.getPublicSSH() };
};

describe('SSH keys approved by a wallet', () => {
    let config;
    let previousConfig;
    let previousDb;
    let db;

    beforeEach(() => {
        config = {
            users: {
                tokenLogin: {
                    enabled: true,
                    rememberKeyDays: 90,
                    exemptGroups: ['sysops'],
                },
            },
        };
        previousConfig = configModule._pushTestConfig(config);
        previousDb = dbModule.dbs.user;
        db = dbModule.dbs.user = new Database(':memory:');
        db.exec(`
            CREATE TABLE user_wallet_ssh_key (
                user_id INTEGER NOT NULL, fingerprint VARCHAR NOT NULL,
                key_type VARCHAR NOT NULL, key_data VARCHAR NOT NULL,
                wallet VARCHAR NOT NULL, created_at DATETIME NOT NULL,
                expires_at DATETIME NOT NULL, last_used_at DATETIME,
                UNIQUE(user_id, fingerprint)
            );
            CREATE TABLE user_group_member (group_name VARCHAR, user_id INTEGER);
        `);
    });

    afterEach(() => {
        dbModule.dbs.user = previousDb;
        db.close();
        configModule._popTestConfig(previousConfig);
    });

    const props = wallet => ({ token_login_wallet: wallet });

    it('counts for its account, while the wallet is the account\u2019s', () => {
        const key = makeKey();
        WalletSshKey.remember(2, Alice, key);
        const found = WalletSshKey.findFor(2, props(Alice.toLowerCase()), key);
        assert.equal(found.wallet, Alice);
        assert.equal(found.fingerprint, WalletSshKey.fingerprintOf(key));
        assert.equal(WalletSshKey.findFor(3, props(Alice), key), null, 'another account');
        assert.equal(WalletSshKey.findFor(2, props(Bob), key), null, 'another wallet');
        assert.equal(WalletSshKey.findFor(2, {}, key), null, 'no wallet');
        assert.equal(WalletSshKey.findFor(2, props(Alice), makeKey()), null);
        assert.equal(WalletSshKey.findFor(2, props(Alice), null), null);
        assert.equal(WalletSshKey.findFor(2, props(Alice), { algo: key.algo }), null);
        assert.equal(
            WalletSshKey.findFor(2, props(Alice), { algo: 'ssh-rsa', data: key.data }),
            null,
            'the same bytes as another type of key'
        );
    });

    it('counts for nothing for an account that needs no token', () => {
        const key = makeKey();
        WalletSshKey.remember(1, Alice, key);
        WalletSshKey.remember(2, Alice, key);
        assert.equal(
            WalletSshKey.findFor(1, props(Alice), key),
            null,
            'the first account'
        );
        assert.ok(WalletSshKey.findFor(2, props(Alice), key));
        db.exec(`INSERT INTO user_group_member VALUES ('sysops', 2)`);
        assert.equal(WalletSshKey.findFor(2, props(Alice), key), null);
    });

    it('is one of ten at most, the oldest making way', () => {
        const now = Date.now();
        const keys = Array.from({ length: 12 }, () => makeKey());
        keys.forEach((key, i) => WalletSshKey.remember(2, Alice, key, now + i));
        WalletSshKey.remember(3, Alice, keys[0], now);
        assert.equal(WalletSshKey.list(2).length, 10);
        assert.equal(WalletSshKey.findFor(2, props(Alice), keys[1]), null);
        assert.ok(WalletSshKey.findFor(2, props(Alice), keys[2]));
        assert.equal(WalletSshKey.list(3).length, 1);
    });

    it('runs out after the days configured then', () => {
        const key = makeKey();
        const now = Date.now();
        WalletSshKey.remember(2, Alice, key, now);
        const at = when => WalletSshKey.findFor(2, props(Alice), key, when);
        assert.ok(at(now + 90 * Day - 1000));
        assert.equal(at(now + 90 * Day), null);
        assert.equal(WalletSshKey.list(2, now + 90 * Day).length, 0);
        db.exec(`UPDATE user_wallet_ssh_key SET expires_at = 'garbage'`);
        assert.equal(at(now), null);
    });

    it('counts for nothing with the feature, or with token login, off', () => {
        const key = makeKey();
        WalletSshKey.remember(2, Alice, key);
        const { tokenLogin } = config.users;
        for (const off of [
            { enabled: false },
            { rememberKeyDays: 0 },
            { rememberKeyDays: undefined },
            { rememberKeyDays: -1 },
            { rememberKeyDays: '90' },
        ]) {
            config.users.tokenLogin = { ...tokenLogin, ...off };
            assert.equal(WalletSshKey.findFor(2, props(Alice), key), null);
            assert.throws(() => WalletSshKey.remember(2, Alice, makeKey()));
        }
    });

    it('is no key rather than an error when it cannot be read', () => {
        db.exec('DROP TABLE user_wallet_ssh_key');
        assert.equal(WalletSshKey.findFor(2, props(Alice), makeKey()), null);
        WalletSshKey.touch(2, 'SHA256:x');
    });

    it('is approved again in place, listed and forgotten', () => {
        const [first, second] = [makeKey(), makeKey('ecdsa', { bits: 256 })];
        const now = Date.now();
        WalletSshKey.remember(2, Alice, first, now - Day);
        WalletSshKey.remember(2, Alice, second, now);
        WalletSshKey.remember(2, Alice, second, now);
        WalletSshKey.touch(2, WalletSshKey.fingerprintOf(second), now);
        const keys = WalletSshKey.list(2);
        assert.deepEqual(
            keys.map(k => k.type),
            ['ecdsa-sha2-nistp256', 'ssh-ed25519']
        );
        assert.ok(keys[0].lastUsedAt);
        assert.equal(keys[1].lastUsedAt, null);
        assert.equal(WalletSshKey.forget(2, keys[0].fingerprint), 1);
        assert.equal(WalletSshKey.findFor(2, props(Alice), second), null);
        assert.ok(WalletSshKey.findFor(2, props(Alice), first));
        assert.equal(WalletSshKey.forget(2), 1);
    });

    it('has the fingerprint ssh-keygen shows', function () {
        const dir = fs.mkdtempSync(paths.join(os.tmpdir(), 'enigma-fp-'));
        try {
            const { public: text } = generateKeys('ed25519');
            fs.writeFileSync(paths.join(dir, 'key.pub'), `${text}\n`);
            let shown;
            try {
                shown = execFileSync(
                    'ssh-keygen',
                    ['-l', '-f', paths.join(dir, 'key.pub')],
                    {
                        encoding: 'utf8',
                    }
                );
            } catch (err) {
                return this.skip(); //  no OpenSSH here
            }
            const key = ssh2.utils.parseKey(text);
            assert.equal(
                WalletSshKey.fingerprintOf({ data: key.getPublicSSH() }),
                shown.split(' ')[1]
            );
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });

    describe('what a client offers', () => {
        it('is kept per connection, the first one to be asked about', () => {
            const [a, b] = [{}, {}];
            const [first, second] = [makeKey(), makeKey()];
            assert.equal(WalletSshKey.getOffered(a), null);
            WalletSshKey.noteOffered(a, first);
            WalletSshKey.noteOffered(a, first);
            WalletSshKey.noteOffered(a, second);
            assert.ok(WalletSshKey.getOffered(a).data.equals(first.data));
            assert.equal(WalletSshKey.getOffered(b), null);
        });

        it('is left out when it is not a key that can log in', () => {
            const client = {};
            [
                null,
                undefined,
                {},
                { algo: 'ssh-ed25519' },
                { algo: 'ssh-ed25519', data: 'text' },
                { algo: 'ssh-dss', data: Buffer.from('x') },
            ].forEach(key => WalletSshKey.noteOffered(client, key));
            assert.equal(WalletSshKey.getOffered(client), null);
        });
    });
});
