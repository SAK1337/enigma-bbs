'use strict';

const { strict: assert } = require('assert');
const { secp256k1 } = require('@noble/curves/secp256k1');
const { keccak_256 } = require('@noble/hashes/sha3');

const {
    TokenChallenges,
    normalizeCode,
    displayCode,
    LifetimeMs,
} = require('../core/token_challenge');
const { hashPersonalMessage, toChecksumAddress } = require('../core/wallet_proof');
const { Errors, ErrorCodes } = require('../core/enig_error');

function makeWallet() {
    const key = secp256k1.utils.randomPrivateKey();
    const hash = keccak_256(secp256k1.getPublicKey(key, false).subarray(1));
    return {
        address: toChecksumAddress(`0x${Buffer.from(hash.subarray(12)).toString('hex')}`),
        sign(message) {
            const sig = secp256k1.sign(hashPersonalMessage(message), key);
            return `0x${sig.toCompactHex()}${(27 + sig.recovery).toString(16)}`;
        },
    };
}

describe('token login challenges', () => {
    let now;
    let challenges;

    beforeEach(() => {
        now = 1700000000000;
        challenges = new TokenChallenges({ now: () => now });
    });

    const create = (owner = {}, options = {}) =>
        challenges.create(owner, {
            purpose: 'login',
            chainId: 1,
            site: {
                domain: 'bbs.example.com',
                uri: 'https://bbs.example.com/_enig/token',
            },
            details: { boardName: 'My Board', username: 'phreak', node: 3 },
            verifyContractSignature: (address, hash, signature, cb) => cb(null, false),
            ...options,
        });

    const message = (code, address) =>
        new Promise((resolve, reject) =>
            challenges.getMessage(code, address, (err, m) =>
                err ? reject(err) : resolve(m)
            )
        );
    const submit = (code, address, signature) =>
        new Promise((resolve, reject) =>
            challenges.submit(code, address, signature, (err, n) =>
                err ? reject(err) : resolve(n)
            )
        );
    const signed = async (challenge, wallet) =>
        submit(
            challenge.code,
            wallet.address,
            wallet.sign(await message(challenge.code, wallet.address))
        );

    it('takes one signature, then the number shown for it, once', async () => {
        const wallet = makeWallet();
        const challenge = create({}, { wallet: wallet.address });
        let ended;
        challenges.wait(challenge, (err, c) => (ended = { err, c }));

        const number = await signed(challenge, wallet);
        assert.match(number, /^\d{4}$/);
        assert.equal(ended.err, null);
        assert.equal(challenge.signedBy, wallet.address);
        assert.equal(challenges.get(challenge.code), null, 'the page is done');

        assert.deepEqual(challenges.confirm(challenge, ` ${number} `), { ok: true });
        assert.deepEqual(challenges.confirm(challenge, number), {
            ok: false,
            triesLeft: 0,
        });
        assert.equal(challenges.byCode.size, 0);
        assert.equal(challenges.byOwner.size, 0);
    });

    it('names the board, the account, the node and the code in what is signed', async () => {
        const wallet = makeWallet();
        const challenge = create();
        const text = await message(challenge.code, wallet.address);
        assert.match(text, /^bbs\.example\.com wants you to sign in/);
        assert.match(text, /Log in to My Board as 'phreak' on node 3\./);
        assert.ok(text.includes(`shows ${displayCode(challenge.code)} now.`));
        assert.match(text, /Expiration Time: 2023-11-14T22:18:20\.000Z/);
        assert.equal(
            await message(challenge.code, wallet.address),
            text,
            'one text each'
        );
    });

    it('keeps the statement to what a wallet can parse', async () => {
        const challenge = create(
            {},
            {
                details: {
                    boardName: 'ENiGMA\u00bd "B"\nURI: https://evil.example',
                    username: 'caf\u00e9^%',
                    node: 1,
                },
            }
        );
        const text = await message(challenge.code, makeWallet().address);
        const statement = text.split('\n')[3];
        assert.match(statement, /^[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;= ]+$/);
        assert.equal(text.match(/^URI: /gm).length, 1);
        assert.match(statement, /'cafe__'/);
    });

    it('accepts no wallet but the one on file for a login', async () => {
        const challenge = create({}, { wallet: makeWallet().address });
        await assert.rejects(
            message(challenge.code, makeWallet().address),
            /not the wallet/
        );
    });

    it('accepts no signature for a text it did not hand out', async () => {
        const wallet = makeWallet();
        const challenge = create();
        await assert.rejects(
            submit(challenge.code, wallet.address, wallet.sign('hello')),
            /Not a signature for this code/
        );
        const text = await message(challenge.code, wallet.address);
        await assert.rejects(
            submit(
                challenge.code,
                wallet.address,
                wallet.sign(text.replace('node 3', 'node 4'))
            ),
            /not from this wallet/
        );
        //  signed by one wallet for the text of another
        const other = makeWallet();
        await message(challenge.code, other.address);
        await assert.rejects(
            submit(challenge.code, other.address, wallet.sign(text)),
            /not from this wallet/
        );
        for (const junk of [undefined, null, {}, 'x', '0x', '0xabc']) {
            await assert.rejects(submit(challenge.code, wallet.address, junk));
        }
    });

    it('is over after a few bad signatures', async () => {
        const wallet = makeWallet();
        const challenge = create();
        let ended;
        challenges.wait(challenge, err => (ended = err));
        const text = await message(challenge.code, wallet.address);
        for (let i = 0; i < 5; ++i) {
            await assert.rejects(
                submit(challenge.code, wallet.address, makeWallet().sign(text))
            );
        }
        assert.equal(ended.code, ErrorCodes.AccessDenied);
        await assert.rejects(
            submit(challenge.code, wallet.address, wallet.sign(text)),
            /not valid any more/
        );
    });

    it('is over after three wrong numbers', async () => {
        const wallet = makeWallet();
        const challenge = create();
        const number = await signed(challenge, wallet);
        const wrong = '0000' === number ? '0001' : '0000';
        assert.deepEqual(challenges.confirm(challenge, wrong), {
            ok: false,
            triesLeft: 2,
        });
        assert.deepEqual(challenges.confirm(challenge, ''), { ok: false, triesLeft: 1 });
        assert.deepEqual(challenges.confirm(challenge, wrong), {
            ok: false,
            triesLeft: 0,
        });
        assert.equal(challenges.confirm(challenge, number).ok, false);
    });

    it('has no number to guess before a signature', () => {
        const challenge = create();
        for (const guess of ['null', '', 'undefined', '0000']) {
            assert.deepEqual(challenges.confirm(challenge, guess), {
                ok: false,
                triesLeft: 0,
            });
        }
    });

    it('runs out, for the page and for the number', async () => {
        const wallet = makeWallet();
        const first = create();
        let ended;
        challenges.wait(first, err => (ended = err));
        now += LifetimeMs;
        assert.equal(challenges.get(first.code), null);
        assert.equal(ended.code, ErrorCodes.Expired);

        const second = create();
        const number = await signed(second, wallet);
        now += LifetimeMs;
        assert.equal(challenges.confirm(second, number).ok, false);
    });

    it('is replaced by the next one for the same connection, and no other', () => {
        const owner = {};
        const other = create({});
        const first = create(owner);
        let ended;
        challenges.wait(first, err => (ended = err));
        const second = create(owner);
        assert.equal(ended.code, ErrorCodes.UserInterrupt);
        assert.equal(challenges.get(first.code), null);
        assert.equal(challenges.get(second.code), second);
        assert.equal(challenges.get(other.code), other);
    });

    it('is not accepted once cancelled while the chain is asked', async () => {
        const wallet = makeWallet();
        const owner = {};
        const challenge = create(owner, {
            checkWallet: (address, cb) => {
                challenges.cancel(owner);
                return cb(null);
            },
        });
        await assert.rejects(signed(challenge, wallet), /not valid any more/);
        assert.equal(challenge.signedBy, null);
    });

    it('looks at one signature at a time, and accepts one', async () => {
        const wallet = makeWallet();
        let release;
        const challenge = create({}, { checkWallet: (address, cb) => (release = cb) });
        const signature = wallet.sign(await message(challenge.code, wallet.address));
        const first = submit(challenge.code, wallet.address, signature);
        await assert.rejects(
            submit(challenge.code, wallet.address, signature),
            err => ErrorCodes.Busy === err.code
        );
        release(null);
        await first;
        await assert.rejects(submit(challenge.code, wallet.address, signature));
    });

    it('lets another wallet try when one does not hold the token', async () => {
        const holder = makeWallet();
        const challenge = create(
            {},
            {
                purpose: 'link',
                tokenId: '18',
                checkWallet: (address, cb) =>
                    cb(
                        address === holder.address
                            ? null
                            : Errors.AccessDenied('no token')
                    ),
            }
        );
        await assert.rejects(signed(challenge, makeWallet()), /no token/);
        assert.match(await signed(challenge, holder), /^\d{4}$/);
    });

    it('is over after ten wallets that do not hold the token', async () => {
        const holder = makeWallet();
        let asked = 0;
        const challenge = create(
            {},
            {
                checkWallet: (address, cb) => {
                    ++asked;
                    return cb(Errors.AccessDenied('no token'));
                },
            }
        );
        for (let i = 0; i < 10; ++i) {
            await assert.rejects(signed(challenge, holder), /no token/);
        }
        await assert.rejects(signed(challenge, holder), /not valid any more/);
        assert.equal(asked, 10);
    });

    describe('a contract wallet', () => {
        const wallet = '0x' + '12'.repeat(20);
        const signature = '0x' + 'ab'.repeat(200);

        it('is accepted when the contract says so', async () => {
            const challenge = create(
                {},
                {
                    verifyContractSignature: (address, hash, sig, cb) => {
                        assert.equal(address, wallet);
                        assert.equal(hash.length, 32);
                        assert.equal(sig, signature);
                        return cb(null, true);
                    },
                }
            );
            await message(challenge.code, wallet);
            assert.match(await submit(challenge.code, wallet, signature), /^\d{4}$/);
        });

        it('is not when it says no, or cannot be asked', async () => {
            for (const answer of [
                [null, false],
                [null, undefined],
                [new Error('down')],
            ]) {
                const challenge = create(
                    {},
                    {
                        verifyContractSignature: (a, h, s, cb) => cb(...answer),
                    }
                );
                await message(challenge.code, wallet);
                await assert.rejects(submit(challenge.code, wallet, signature));
                assert.equal(challenge.signedBy, null);
            }
        });
    });

    it('reads a code however it is typed', () => {
        const { code } = create();
        assert.match(code, /^[0-9A-HJKMNP-TV-Z]{10}$/);
        assert.equal(normalizeCode(displayCode(code).toLowerCase()), code);
        assert.equal(normalizeCode('oil00-ABCDE'), '01100ABCDE');
        assert.ok(challenges.get(displayCode(code)));
    });
});
