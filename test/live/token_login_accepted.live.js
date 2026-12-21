'use strict';

//
//  Token login on a real board: the ways in with a token, and a board with the
//  feature off. See token_login_refused.live.js for the ways not to get in.
//

const { strict: assert } = require('assert');
const crypto = require('crypto');
const {
    Board,
    FakeNode,
    Wallet,
    Password,
    delay,
    until,
} = require('./token_login_board');

//  A Google Authenticator code (RFC 6238 with SHA-1)
function googleAuthCode(secret) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const bits = [...secret]
        .map(c => alphabet.indexOf(c).toString(2).padStart(5, '0'))
        .join('');
    const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2)));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
    const mac = crypto.createHmac('sha1', key).update(counter).digest();
    const at = mac[19] & 0xf;
    return String((mac.readUInt32BE(at) & 0x7fffffff) % 1000000).padStart(6, '0');
}

const OtpProps = {
    auth_factor2_otp: 'googleAuth',
    auth_factor2_otp_secret: 'JBSWY3DPEHPK3PXP',
};

describe('token login: the ways in (live)', function () {
    this.timeout(40000);

    let node;
    let board;
    let off;
    let empty;

    before(async () => {
        node = new FakeNode();
        await node.start();
        board = new Board({ node });
        off = new Board({ node, tokenLogin: { enabled: false } });
        empty = new Board({ node });
        await Promise.all([board, off, empty].map(b => b.start()));
        board.addUser('theop', { groups: ['users', 'sysops'] });
    });

    after(async () => {
        await Promise.all([board, off, empty].map(b => b.stop()));
        node.stop();
    });

    const isIn = (username, count = 1, where = board) =>
        until(
            () => `${username} to be in`,
            () => count === where.loginCount(username)
        );

    function addHolder(username, tokenId, options) {
        const wallet = new Wallet();
        board.addUser(username, options);
        board.setLink(username, wallet, tokenId);
        node.owners.set(String(tokenId), wallet.address);
        return wallet;
    }

    //  Fill in the application form, field by field
    async function apply(caller, username) {
        await caller.menuSettled();
        for (const field of [
            username,
            'Real Name',
            '19700101',
            'X',
            'Nowhere',
            '',
            `${username}@example.com`,
            '',
            Password,
            Password,
        ]) {
            caller.stream.write(field);
            await delay(120);
            caller.stream.write('\r');
            await delay(120);
        }
        caller.stream.write('\r');
    }

    it('links an account at its first login, then goes on to the menus', async () => {
        board.addUser('first');
        const wallet = new Wallet();
        node.owners.set('18', wallet.address);
        const caller = board.ssh('first');
        await caller.see(/Number of a token you hold/);
        caller.type('18');
        const { message } = await board.signAndConfirm(caller, wallet);
        assert.match(message, /Link token 18 to the account 'first' on Harness Test/);
        await isIn('first');
        assert.deepEqual(board.link('first'), { wallet: wallet.address, tokenId: '18' });
        await until(
            () => 'the menu after it',
            () => board.menusOf('first').includes('fullLoginSequenceLoginArt')
        );
        assert.equal(board.menusOf('first')[0], 'loginTokenProof');
        caller.hangUp();
    });

    it('logs in a linked account over telnet, with the wallet each time', async () => {
        const wallet = addHolder('telhold', 19);
        const caller = board.telnet();
        await board.loginAt(caller, 'telhold');
        const { message } = await board.signAndConfirm(caller, wallet);
        assert.match(message, /Log in to Harness Test as 'telhold'/);
        await isIn('telhold');
        caller.hangUp();
    });

    it('asks for the one-time password as well, after the token', async () => {
        const wallet = addHolder('withotp', 20, { props: OtpProps });
        const caller = board.ssh('withotp');
        await board.signAndConfirm(caller, wallet);
        await until(
            () => 'the OTP prompt',
            () => board.menusOf('withotp').includes('loginTwoFactorAuthOTP')
        );
        await caller.menuSettled();
        assert.equal(board.loginCount('withotp'), 0, 'not in before the code');
        caller.type(googleAuthCode(OtpProps.auth_factor2_otp_secret));
        await isIn('withotp');
        caller.hangUp();
    });

    it('accepts a wallet the holder delegated the token to', async () => {
        board.addUser('delegate');
        const vault = new Wallet();
        const hot = new Wallet();
        node.owners.set('22', vault.address);
        node.delegate(hot.address, vault.address, 22);
        const caller = board.ssh('delegate');
        await caller.see(/Number of a token you hold/);
        caller.type('22');
        await board.signAndConfirm(caller, hot);
        await isIn('delegate');
        assert.equal(board.link('delegate').wallet, hot.address);
        caller.hangUp();
    });

    it('lets a seller in again with another token, and the buyer with the old one', async () => {
        const seller = addHolder('seller', 23);
        const buyer = new Wallet();
        node.owners.set('23', buyer.address);
        node.owners.set('24', seller.address);

        board.addUser('buyer');
        const buying = board.ssh('buyer');
        await buying.see(/Number of a token you hold/);
        buying.type('23');
        await board.signAndConfirm(buying, buyer);
        await isIn('buyer');
        assert.equal(board.link('buyer').tokenId, '23');
        assert.equal(board.link('seller').tokenId, null, 'the old link is gone');
        buying.hangUp();

        const caller = board.ssh('seller');
        await board.signAndConfirm(caller, seller);
        await caller.see(/Number of another token you hold/);
        caller.type('24');
        await isIn('seller');
        assert.deepEqual(board.link('seller'), { wallet: seller.address, tokenId: '24' });
        caller.hangUp();
    });

    it('takes an application once a token is shown, and links the account', async () => {
        const wallet = new Wallet();
        node.owners.set('25', wallet.address);
        const caller = board.ssh('new');
        await until(
            () => 'the application preamble',
            () => board.log().some(e => 'newUserApplicationPreSsh' === e.menuName)
        );
        await caller.menuSettled();
        caller.type('');
        await caller.see(/Number of a token you hold/);
        caller.type('25');
        const { message } = await board.signAndConfirm(caller, wallet);
        assert.match(
            message,
            /Apply for an account on Harness Test, node \d+, with token 25/
        );
        await until(
            () => 'the application form',
            () => board.log().some(e => 'newUserApplicationSsh' === e.menuName)
        );
        await apply(caller, 'applicant');
        await isIn('applicant');
        assert.deepEqual(board.link('applicant'), {
            wallet: wallet.address,
            tokenId: '25',
        });
        caller.hangUp();
    });

    it('lets a sysop in without a token', async () => {
        const caller = board.ssh('theop');
        await isIn('theop');
        assert.ok(!board.menusOf('theop').includes('loginTokenProof'));
        caller.hangUp();
    });

    it('lets the first account on a new board be made without one', async () => {
        const caller = empty.ssh('new');
        await until(
            () => 'the application preamble',
            () => empty.log().some(e => 'newUserApplicationPreSsh' === e.menuName)
        );
        await caller.menuSettled();
        caller.type('');
        await until(
            () => 'the application form',
            () => empty.log().some(e => 'newUserApplicationSsh' === e.menuName)
        );
        await apply(caller, 'newsysop');
        await isIn('newsysop', 1, empty);
        assert.equal(empty.userId('newsysop'), 1);
        caller.hangUp();
    });

    describe('with the feature off', () => {
        it('a password is enough, over telnet and SSH', async () => {
            off.addUser('theop');
            off.addUser('plain');
            const ssh = off.ssh('plain');
            await isIn('plain', 1, off);
            ssh.hangUp();
            await until(
                () => 'the node to be free',
                () => off.log().some(e => /Client disconnected/.test(e.msg))
            );
            const telnet = off.telnet();
            await off.loginAt(telnet, 'plain');
            await isIn('plain', 2, off);
            telnet.hangUp();
            assert.ok(!off.menusOf('plain').includes('loginTokenProof'));
        });

        it('an account with OTP is asked for its code, and only that', async () => {
            off.addUser('otponly', { props: OtpProps });
            const caller = off.ssh('otponly');
            await until(
                () => 'the OTP prompt',
                () => off.menusOf('otponly').includes('loginTwoFactorAuthOTP')
            );
            await caller.menuSettled();
            assert.equal(off.loginCount('otponly'), 0);
            caller.type(googleAuthCode(OtpProps.auth_factor2_otp_secret));
            await isIn('otponly', 1, off);
            caller.hangUp();
        });

        it('a login at the OTP prompt when it is switched on needs a token too', async () => {
            off.addUser('caught', { props: OtpProps });
            const caller = off.ssh('caught');
            await until(
                () => 'the OTP prompt',
                () => off.menusOf('caught').includes('loginTwoFactorAuthOTP')
            );
            await caller.menuSettled();
            await off.reconfigure(config => (config.users.tokenLogin.enabled = true));
            caller.type(googleAuthCode(OtpProps.auth_factor2_otp_secret));
            await caller.see(/token holders/);
            assert.equal(off.loginCount('caught'), 0);
            caller.hangUp();
        });
    });
});
