'use strict';

//
//  Token login on a real board: every way in, tried with the right password
//  (or key) and no token. None may get a caller past the proof screen.
//
//  Whether somebody got in is read off the board, not the screen: a completed
//  login is counted (login_count), and the log has every menu they reached.
//

const { strict: assert } = require('assert');
const crypto = require('crypto');
const {
    Board,
    FakeNode,
    Wallet,
    Contract,
    Password,
    until,
} = require('./token_login_board');
const { generateKeys } = require('../helpers/ssh_keys');

const OtpProps = {
    auth_factor2_otp: 'googleAuth',
    auth_factor2_otp_secret: 'JBSWY3DPEHPK3PXP',
};

const MayReach = ['loginTokenProof', 'logoff'];

describe('token login: no way in without a token (live)', function () {
    this.timeout(40000);

    let node;
    let board;

    before(async () => {
        node = new FakeNode();
        await node.start();
        board = new Board({ node });
        await board.start();
        board.addUser('theop', { groups: ['users', 'sysops'] });
    });

    after(async () => {
        await board.stop();
        node.stop();
    });

    function assertNotIn(username) {
        assert.equal(board.loginCount(username), 0, `${username} logged in`);
        const beyond = board.menusOf(username).filter(m => !MayReach.includes(m));
        assert.deepEqual(beyond, [], `${username} got past the proof screen`);
    }

    //  An account linked to a wallet that holds the token
    function addHolder(username, tokenId, options) {
        const wallet = new Wallet();
        board.addUser(username, options);
        board.setLink(username, wallet, tokenId);
        node.owners.set(String(tokenId), wallet.address);
        return wallet;
    }

    describe('SSH', () => {
        it('a password alone', async () => {
            board.addUser('pwonly');
            const caller = board.ssh('pwonly');
            await caller.see(/Number of a token you hold/);
            caller.stream.write('\x1b');
            await caller.hungUp();
            assertNotIn('pwonly');
        });

        it('a wallet that does not hold the token', async () => {
            board.addUser('nothold');
            node.owners.set('5', new Wallet().address);
            const caller = board.ssh('nothold');
            await caller.see(/Number of a token you hold/);
            caller.type('5');
            const refused = await board.sign(caller, new Wallet());
            assert.equal(refused.status, 403);
            assert.match(refused.body.error, /does not hold token #5/);
            //  the code still works, for the wallet that does
            assert.equal(
                (await fetch(board.webUrl + (await caller.codePath()))).status,
                200
            );
            caller.stream.write('\x1b');
            await caller.hungUp();
            assertNotIn('nothold');
        });

        it('a token that does not exist', async () => {
            board.addUser('nosuch');
            const caller = board.ssh('nosuch');
            await caller.see(/Number of a token you hold/);
            caller.type('999999');
            assert.equal((await board.sign(caller, new Wallet())).status, 403);
            caller.hangUp();
            assertNotIn('nosuch');
        });

        it('the public key on file for the account', async () => {
            const keys = generateKeys('ed25519');
            board.addUser('keyonly', { props: { ssh_public_key: keys.public } });
            const caller = board.ssh('keyonly', { key: keys.private });
            await caller.see(/Number of a token you hold/);
            assert.equal(caller.accepted, true, 'the key itself is accepted');
            caller.stream.write('\x1b');
            await caller.hungUp();
            assertNotIn('keyonly');
        });

        it('an application for an account', async () => {
            const before = board.db.prepare('SELECT count(*) n FROM user').get().n;
            const caller = board.ssh('new');
            await caller.see(/any key|\[pause\]|smash|press/i).catch(() => {});
            caller.type('');
            await caller.see(/Number of a token you hold/);
            caller.stream.write('\x1b');
            await caller.hungUp();
            assert.equal(board.db.prepare('SELECT count(*) n FROM user').get().n, before);
        });
    });

    describe('open connections', () => {
        it('telnet, for an account with no wallet yet', async () => {
            board.addUser('telnew');
            const caller = board.telnet();
            await board.loginAt(caller, 'telnew');
            await caller.see(/secure connection/);
            await caller.hungUp();
            assertNotIn('telnew');
        });

        it('telnet, for an account with a wallet: ESC at the code', async () => {
            addHolder('telesc', 21);
            const caller = board.telnet();
            await board.loginAt(caller, 'telesc');
            await caller.codePath();
            caller.stream.write('\x1b');
            await caller.hungUp();
            assertNotIn('telesc');
        });

        it('a WebSocket, for an account with no wallet yet', async () => {
            board.addUser('wsnew');
            const caller = board.webSocket();
            await board.loginAt(caller, 'wsnew');
            await caller.see(/secure connection/);
            await caller.hungUp();
            assertNotIn('wsnew');
        });

        it('an application over telnet', async () => {
            const caller = board.telnet();
            await caller.see(/log off/i);
            await caller.menuSettled();
            caller.stream.write('\x1b[B');
            await caller.menuSettled();
            caller.type('');
            await caller.menuSettled();
            caller.type('');
            await caller.see(/secure connection/);
            await caller.hungUp();
        });
    });

    describe('after a sale', () => {
        it('the buyer, knowing the password, is not let into the account', async () => {
            addHolder('seller1', 31);
            const buyer = new Wallet();
            node.owners.set('31', buyer.address);
            const caller = board.ssh('seller1');
            const refused = await board.sign(caller, buyer);
            assert.equal(refused.status, 403);
            assert.match(refused.body.error, /not the wallet this account logs in with/);
            caller.hangUp();
            assertNotIn('seller1');
        });

        it('the seller is not let in, but keeps the account', async () => {
            const wallet = addHolder('seller2', 32);
            node.owners.set('32', new Wallet().address);
            const caller = board.ssh('seller2');
            await board.signAndConfirm(caller, wallet);
            await caller.see(/does not hold token #32/);
            await caller.see(/Number of another token you hold/);
            caller.stream.write('\x1b');
            await caller.hungUp();
            assertNotIn('seller2');
            assert.equal(board.link('seller2').wallet, wallet.address);
        });

        it('the seller cannot use the number of a token of somebody else', async () => {
            const wallet = addHolder('seller3', 33);
            node.owners.set('33', new Wallet().address);
            addHolder('other3', 34);
            const caller = board.ssh('seller3');
            await board.signAndConfirm(caller, wallet);
            await caller.see(/Number of another token you hold/);
            caller.forget();
            caller.type('34');
            await caller.see(/does not hold token #34/);
            caller.hangUp();
            assertNotIn('seller3');
        });
    });

    describe('the code and the signature', () => {
        it('a wrong number three times', async () => {
            const wallet = addHolder('wrongno', 41);
            const caller = board.ssh('wrongno');
            const signed = await board.sign(caller, wallet);
            assert.equal(signed.status, 200);
            assert.match(signed.body.number, /^\d{4}$/);
            const wrong = '0000' === signed.body.number ? '1111' : '0000';
            for (let i = 0; i < 3; ++i) {
                await caller.see(/Number shown in your browser: /);
                caller.forget();
                caller.type(wrong);
            }
            await caller.hungUp();
            assertNotIn('wrongno');
        });

        it('a signature made for another login', async () => {
            const wallet = addHolder('replay1', 42);
            const first = board.ssh('replay1');
            const firstPath = await first.codePath();
            const asked = await board.post(`${firstPath}/message`, {
                address: wallet.address,
            });
            const signature = wallet.sign(asked.body.message);
            first.hangUp();
            await until(
                () => 'the first code to go',
                async () => 404 === (await fetch(board.webUrl + firstPath)).status
            );

            await until(
                () => 'the node to be free',
                () => board.log().some(e => /Client disconnected/.test(e.msg))
            );
            const second = board.ssh('replay1');
            const secondPath = await second.codePath();
            assert.notEqual(secondPath, firstPath);
            await board.post(`${secondPath}/message`, { address: wallet.address });
            const replayed = await board.post(`${secondPath}/sign`, {
                address: wallet.address,
                signature,
            });
            assert.equal(replayed.status, 403);
            const late = await board.post(`${firstPath}/sign`, {
                address: wallet.address,
                signature,
            });
            assert.equal(late.status, 404);
            second.hangUp();
            assertNotIn('replay1');
        });

        it('a signature by another key, claimed for the right wallet', async () => {
            const wallet = addHolder('forged', 43);
            const caller = board.ssh('forged');
            const path = await caller.codePath();
            const asked = await board.post(`${path}/message`, {
                address: wallet.address,
            });
            const forged = await board.post(`${path}/sign`, {
                address: wallet.address,
                signature: new Wallet().sign(asked.body.message),
            });
            assert.equal(forged.status, 403);
            caller.hangUp();
            assertNotIn('forged');
        });

        it('a page of another site', async () => {
            const wallet = addHolder('crossite', 44);
            const caller = board.ssh('crossite');
            const path = await caller.codePath();
            const cross = await board.post(
                `${path}/message`,
                { address: wallet.address },
                { Origin: 'https://evil.example' }
            );
            assert.equal(cross.status, 403);
            caller.hangUp();
        });
    });

    describe('with only the password', () => {
        it('an OTP account cannot be given a wallet of somebody else', async () => {
            board.addUser('otpvictim', { props: OtpProps });
            const attacker = new Wallet();
            node.owners.set('71', attacker.address);
            const caller = board.ssh('otpvictim');
            await caller.see(/Number of a token you hold/);
            caller.type('71');
            await board.signAndConfirm(caller, attacker);
            await until(
                () => 'the OTP prompt',
                () => board.menusOf('otpvictim').includes('loginTwoFactorAuthOTP')
            );
            assert.deepEqual(board.link('otpvictim'), { wallet: null, tokenId: null });
            await caller.menuSettled();
            caller.type('000000');
            await caller.menuSettled();
            caller.hangUp();
            assert.equal(board.loginCount('otpvictim'), 0);
            assert.deepEqual(board.link('otpvictim'), { wallet: null, tokenId: null });
        });

        it('nobody can keep the owner out by waiting at the proof screen', async () => {
            const wallet = addHolder('owner', 72);
            const squatter = board.ssh('owner');
            await squatter.codePath();
            const caller = board.ssh('owner');
            await board.signAndConfirm(caller, wallet);
            await until(
                () => 'the owner to be in',
                () => 1 === board.loginCount('owner')
            );

            //  one session at a time all the same
            await board.signAndConfirm(squatter, wallet);
            await squatter.see(/already logged in/);
            await squatter.hungUp();
            assert.equal(board.loginCount('owner'), 1);
            assert.equal(caller.ended, false);
            caller.hangUp();
        });

        it('nor by waiting at the one-time password, with a token of their own', async () => {
            const userId = board.addUser('otpowner', { props: OtpProps });
            const [owner, attacker] = [new Wallet(), new Wallet()];
            node.owners.set('74', attacker.address);
            node.owners.set('75', owner.address);
            const atOtp = n =>
                until(
                    () => 'the OTP prompt',
                    () =>
                        n ===
                        board
                            .menusOf('otpowner')
                            .filter(m => 'loginTwoFactorAuthOTP' === m).length
                );
            const login = async (wallet, tokenId, n) => {
                const caller = board.ssh('otpowner');
                await caller.see(/Number of a token you hold/);
                caller.type(tokenId);
                await board.signAndConfirm(caller, wallet);
                await atOtp(n);
                return caller;
            };
            const squatter = await login(attacker, '74', 1);
            const caller = await login(owner, '75', 2);
            await caller.menuSettled();
            assert.equal(squatter.ended, false);
            assert.equal(board.getProp(userId, 'token_login_wallet'), undefined);
            caller.hangUp();
            squatter.hangUp();
        });

        it('nobody is reported as having logged in', async () => {
            const events = board.log().filter(e => /successfully logged in/.test(e.msg));
            const names = events.map(e => e.username);
            assert.ok(names.includes('owner'));
            ['pwonly', 'keyonly', 'otpvictim', 'seller1'].forEach(name =>
                assert.ok(!names.includes(name), name)
            );
        });
    });

    it('an account disabled while the wallet was signing', async () => {
        const wallet = addHolder('disabled', 73);
        const caller = board.ssh('disabled');
        await caller.codePath();
        board.setProp(board.userId('disabled'), 'account_status', 0);
        await board.signAndConfirm(caller, wallet);
        await caller.see(/disabled/);
        await caller.hungUp();
        assertNotIn('disabled');
    });

    describe('while the Ethereum node is down', () => {
        before(() => (node.down = true));
        after(() => (node.down = false));

        it('nobody who needs a token gets in', async () => {
            const wallet = addHolder('nodedown', 51);
            const caller = board.ssh('nodedown');
            await board.signAndConfirm(caller, wallet);
            await caller.see(/cannot be checked right now/);
            await caller.hungUp();
            assertNotIn('nodedown');
        });

        it('a sysop does', async () => {
            const caller = board.ssh('theop');
            await until(
                () => 'the sysop to be in',
                () => 1 === board.loginCount('theop')
            );
            caller.hangUp();
        });

        it('the URL of a node, which can hold a key, is not logged', () => {
            const entries = board.log().filter(e => /Ethereum node/.test(e.msg));
            assert.ok(entries.length > 0);
            assert.ok(!JSON.stringify(board.log()).includes('key-in-url'));
        });
    });

    describe('REST and NNTP', () => {
        const api = '/_enig/api/v1';
        const login = username =>
            board.post(`${api}/auth/login`, { username, password: Password });

        it('a REST login', async () => {
            addHolder('restuser', 61);
            const { status, body } = await login('restuser');
            assert.equal(status, 401);
            assert.equal(body.access_token, undefined);
            assertNotIn('restuser');
        });

        it('a REST login of an account that has OTP gets no code prompt', async () => {
            addHolder('restotp', 62, { props: OtpProps });
            const { status, body } = await login('restotp');
            assert.equal(status, 401);
            assert.equal(body.challenge, undefined);
        });

        it('an API key and a refresh token from before', async () => {
            const id = board.addUser('oldkeys');
            const sysopId = board.userId('theop');
            const hash = text => crypto.createHash('sha256').update(text).digest('hex');
            const add = (userId, name) => {
                board.db
                    .prepare(
                        `INSERT INTO api_keys (user_id, key_hash, label, scope, created_at, revoked)
                        VALUES (?, ?, 'test', 'read', '2026-01-01', 0)`
                    )
                    .run(userId, hash(`key-${name}`));
                board.db
                    .prepare(
                        `INSERT INTO api_refresh_tokens
                            (user_id, token_hash, issued_at, expires_at, revoked)
                        VALUES (?, ?, '2026-01-01', '2999-01-01', 0)`
                    )
                    .run(userId, hash(`refresh-${name}`));
            };
            add(id, 'user');
            add(sysopId, 'sysop');

            const me = name =>
                fetch(`${board.webUrl}${api}/users/me`, {
                    headers: { 'X-Enigma-Api-Key': `key-${name}` },
                }).then(r => r.status);
            assert.equal(await me('sysop'), 200, 'keys work for an exempt user');
            assert.equal(await me('user'), 401);

            const refresh = name =>
                board
                    .post(
                        `${api}/auth/refresh`,
                        {},
                        { Cookie: `enigma_refresh=refresh-${name}` }
                    )
                    .then(r => r.status);
            assert.equal(await refresh('user'), 401);
        });

        it('a news reader', async () => {
            addHolder('newsuser', 63);
            assert.match(await board.nntp('newsuser'), /^481/, 'as a wrong password');
            assert.match(await board.nntp('theop'), /^281/, 'an exempt user can');
        });
    });
});

describe('token login: a board that is not set up for it (live)', function () {
    this.timeout(40000);

    let node;
    const boards = {};

    before(async () => {
        node = new FakeNode();
        await node.start();
        Object.assign(boards, {
            noMenu: new Board({
                node,
                //  as a board whose menus were never updated
                menus: text => text.replace(/loginTokenProof: \{/, 'somethingElse: {'),
            }),
            noContract: new Board({ node, tokenLogin: { contract: '' } }),
            otherChain: new Board({ node, tokenLogin: { chainId: 5 } }),
        });
        await Promise.all(Object.values(boards).map(b => b.start()));
    });

    after(async () => {
        await Promise.all(Object.values(boards).map(b => b.stop()));
        node.stop();
    });

    const cases = {
        noMenu: 'the proof menu is missing',
        noContract: 'a setting is missing',
        otherChain: 'the node is on another chain',
    };
    Object.entries(cases).forEach(([name, what]) => {
        it(`lets in nobody but a sysop when ${what}`, async () => {
            const board = boards[name];
            board.addUser('theop', { groups: ['users', 'sysops'] });
            board.addUser('user');
            const wallet = new Wallet();
            board.setLink('user', wallet, 1);
            node.owners.set('1', wallet.address);

            const caller = board.ssh('user');
            if ('otherChain' === name) {
                await board.signAndConfirm(caller, wallet);
            }
            await caller.hungUp();
            assert.equal(board.loginCount('user'), 0);
            assert.deepEqual(
                board.menusOf('user').filter(m => !MayReach.includes(m)),
                []
            );

            const sysop = board.ssh('theop');
            await until(
                () => 'the sysop to be in',
                () => 1 === board.loginCount('theop')
            );
            sysop.hangUp();
        });
    });

    it('uses a contract address the test knows', () => assert.equal(Contract.length, 42));
});
