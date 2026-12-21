'use strict';

//
//  Token login on a real board: SSH keys the login wallet has approved.
//

const { strict: assert } = require('assert');
const { spawn, spawnSync } = require('child_process');
const fs = require('fs');
const paths = require('path');
const { Board, FakeNode, Wallet, until } = require('./token_login_board');
const { generateKeys } = require('../helpers/ssh_keys');

describe('token login: remembered terminals (live)', function () {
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

    const isIn = (username, count) =>
        until(
            () => `${username} to be in ${count} times`,
            () => count === board.loginCount(username)
        );

    //  When the board has noticed that |username| is gone
    const isGone = username =>
        until(
            () => `${username} to be gone`,
            () => {
                const log = board.log();
                const at = log.findLastIndex(
                    e => e.username === username && /successfully logged in/.test(e.msg)
                );
                return (
                    at > -1 &&
                    log
                        .slice(at)
                        .some(
                            e =>
                                e.nodeId === log[at].nodeId &&
                                /Client disconnected/.test(e.msg)
                        )
                );
            }
        );

    //  An account whose wallet has approved |keys|, by logging in and saying so
    async function remember(username, tokenId, options) {
        const wallet = new Wallet();
        const keys = generateKeys('ed25519');
        board.addUser(username, options);
        board.setLink(username, wallet, tokenId);
        node.owners.set(String(tokenId), wallet.address);
        const caller = board.ssh(username, { offer: keys.private });
        await caller.see(/Remember this terminal\?/);
        caller.stream.write('y');
        const signed = await board.signAndConfirm(caller, wallet);
        return { wallet, keys, caller, signed };
    }

    it('logs in with the key alone, once the wallet has approved it', async () => {
        const { keys, caller, signed } = await remember('regular', 11);
        await isIn('regular', 1);
        assert.match(signed.message, /Also let the SSH key SHA256:\S{43} log in/);
        caller.hangUp();
        await isGone('regular');

        const again = board.ssh('regular', { key: keys.private });
        await isIn('regular', 2);
        assert.ok(!/_enig\/token/.test(again.text), 'no code to sign');
        again.hangUp();
    });

    it('does not remember a key the caller said no to', async () => {
        const wallet = new Wallet();
        const keys = generateKeys('ed25519');
        board.addUser('declines');
        board.setLink('declines', wallet, 12);
        node.owners.set('12', wallet.address);
        const caller = board.ssh('declines', { offer: keys.private });
        await caller.see(/Remember this terminal\?/);
        caller.type('');
        const { message } = await board.signAndConfirm(caller, wallet);
        assert.ok(!/SSH key/.test(message));
        await isIn('declines', 1);
        caller.hangUp();
        await isGone('declines');
        const again = board.ssh('declines', { key: keys.private });
        await until(
            () => 'the key to be refused',
            () => again.ended
        );
        assert.equal(again.accepted, undefined);
    });

    it('lets nobody in after a sale, key or no key', async () => {
        const { keys, caller } = await remember('sold', 13);
        await isIn('sold', 1);
        caller.hangUp();
        await isGone('sold');
        node.owners.set('13', new Wallet().address);
        const again = board.ssh('sold', { key: keys.private });
        await again.see(/does not hold token #13/);
        again.stream.write('\x1b');
        await again.hungUp();
        assert.equal(board.loginCount('sold'), 1);
    });

    it('is refused once it has run out, or its wallet is not the account\u2019s', async () => {
        for (const [name, tokenId, sql] of [
            ['expired', 14, `UPDATE user_wallet_ssh_key SET expires_at = '2020-01-01'`],
            [
                'rewallet',
                15,
                `UPDATE user_property SET prop_value = '0x${'11'.repeat(20)}'
                WHERE prop_name = 'token_login_wallet'`,
            ],
        ]) {
            const { keys, caller } = await remember(name, tokenId);
            await isIn(name, 1);
            caller.hangUp();
            await isGone(name);
            board.db
                .prepare(`${sql} ${/WHERE/.test(sql) ? 'AND' : 'WHERE'} user_id = ?`)
                .run(board.userId(name));
            const again = board.ssh(name, { key: keys.private });
            await until(
                () => 'the key to be refused',
                () => again.ended
            );
            assert.equal(again.accepted, undefined, name);
        }
    });

    it('does not stand in for a one-time password, nor is kept without one', async () => {
        const { caller } = await remember('otpkey', 16, {
            props: {
                auth_factor2_otp: 'googleAuth',
                auth_factor2_otp_secret: 'JBSWY3DPEHPK3PXP',
            },
        });
        await until(
            () => 'the OTP prompt',
            () => board.menusOf('otpkey').includes('loginTwoFactorAuthOTP')
        );
        caller.hangUp();
        assert.equal(board.loginCount('otpkey'), 0);
        const { n } = board.db
            .prepare('SELECT count(*) n FROM user_wallet_ssh_key WHERE user_id = ?')
            .get(board.userId('otpkey'));
        assert.equal(n, 0);
    });

    it('tells a caller who signs that other terminals need not', async () => {
        const { wallet, caller } = await remember('noticed', 18);
        await isIn('noticed', 1);
        caller.hangUp();
        await isGone('noticed');
        const again = board.ssh('noticed');
        await board.signAndConfirm(again, wallet);
        await again.see(/log in without your wallet: 1/);
        assert.equal(board.loginCount('noticed'), 1);
        again.type('');
        await isIn('noticed', 2);
        again.hangUp();
    });

    it('tells a remembered terminal about one added since, once', async () => {
        const { wallet, keys, caller } = await remember('watchful', 20);
        await isIn('watchful', 1);
        caller.hangUp();
        await isGone('watchful');

        //  somebody else's, say: added by a login with the wallet
        const other = board.ssh('watchful', { offer: generateKeys('ed25519').private });
        await other.see(/Remember this terminal\?/);
        other.stream.write('y');
        await board.signAndConfirm(other, wallet);
        await other.see(/ENTER to go on/);
        other.type('');
        await isIn('watchful', 2);
        other.hangUp();
        await isGone('watchful');

        const back = board.ssh('watchful', { key: keys.private });
        await back.see(/Terminals added since this one was last here: 1/);
        back.type('');
        await isIn('watchful', 3);
        back.hangUp();
        await isGone('watchful');

        const again = board.ssh('watchful', { key: keys.private });
        await isIn('watchful', 4);
        assert.ok(!/Terminals added/.test(again.text));
        again.hangUp();
    });

    it('does not work for somebody who has become a sysop', async () => {
        const { keys, caller } = await remember('promoted', 19);
        await isIn('promoted', 1);
        caller.hangUp();
        await isGone('promoted');
        board.db
            .prepare(
                `INSERT INTO user_group_member (group_name, user_id) VALUES ('sysops', ?)`
            )
            .run(board.userId('promoted'));
        const again = board.ssh('promoted', { key: keys.private });
        await until(
            () => 'the key to be refused',
            () => again.ended
        );
        assert.equal(again.accepted, undefined);
    });

    it('works with the OpenSSH client', async function () {
        if (spawnSync('ssh', ['-V']).error) {
            return this.skip();
        }
        const { keys, caller } = await remember('openssh', 17);
        await isIn('openssh', 1);
        caller.hangUp();
        await isGone('openssh');
        const identity = paths.join(board.dir, 'id_ed25519');
        fs.writeFileSync(identity, keys.private, { mode: 0o600 });
        const ssh = spawn(
            'ssh',
            [
                ...['-tt', '-F', 'none', '-p', board.ports.ssh, '-i', identity],
                ...['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes'],
                ...[
                    '-o',
                    'StrictHostKeyChecking=no',
                    '-o',
                    'UserKnownHostsFile=/dev/null',
                ],
                'openssh@127.0.0.1',
            ].map(String),
            { stdio: ['pipe', 'ignore', 'pipe'] }
        );
        let errors = '';
        ssh.stderr.on('data', chunk => (errors += chunk));
        try {
            await isIn('openssh', 2).catch(err => {
                throw new Error(`${err.message}\n${errors}`);
            });
        } finally {
            ssh.kill('SIGKILL');
        }
    });
});
