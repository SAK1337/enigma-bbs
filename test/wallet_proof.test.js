'use strict';

const { strict: assert } = require('assert');
const { secp256k1 } = require('@noble/curves/secp256k1');

const WalletProof = require('../core/wallet_proof');

describe('wallet proof', () => {
    //
    //  Made with Foundry's cast, not with the code under test:
    //  cast wallet sign --private-key <anvil account 0> "$MSG"
    //
    const Address = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
    const Message =
        'bbs.example.com wants you to sign in with your Ethereum account:\nline two \u00bd';
    const Hash = '3ad23d127eb92d5c29c9937158aa3efae8084d38c863ee0624f61b52a72e7dca';
    const Signature =
        '0x655b633ffb2dffbd6457a90c01fc1a84d2df7542a81018c058009d82888f79c424f1be9034dbf1bc28a3d41d361d6a401d22d2e7c7891113db01af234e782cea1b';

    it('hashes a message as wallets do, by its length in bytes', () => {
        assert.equal(WalletProof.hashPersonalMessage(Message).toString('hex'), Hash);
    });

    it('recovers who signed it', () => {
        assert.equal(WalletProof.recoverSigner(Message, Signature), Address);
    });

    it('takes a recovery id of 0 or 1 as well as 27 or 28', () => {
        assert.equal(
            WalletProof.recoverSigner(Message, Signature.replace(/1b$/, '00')),
            Address
        );
    });

    it('does not recover that address from anything changed', () => {
        [
            [Message + ' ', Signature],
            [Message, Signature.replace(/1b$/, '1c')],
            [Message, Signature.replace('0x65', '0x66')],
        ].forEach(([message, signature]) =>
            assert.notEqual(WalletProof.recoverSigner(message, signature), Address)
        );
    });

    it('recovers nothing from what is not a signature', () => {
        [
            undefined,
            null,
            {},
            '',
            '0x',
            Signature.slice(2),
            Signature.slice(0, -2),
            Signature + '00',
            Signature.replace(/1b$/, '1d'),
            Signature.replace(/1b$/, 'ff'),
            '0x' + '00'.repeat(64) + '1b',
            '0x' + 'ff'.repeat(64) + '1b',
        ].forEach(signature =>
            assert.equal(WalletProof.recoverSigner(Message, signature), null)
        );
    });

    it('refuses the high-s twin of a good signature', () => {
        const s = BigInt('0x' + Signature.slice(66, 130));
        const twin =
            Signature.slice(0, 66) +
            (secp256k1.CURVE.n - s).toString(16).padStart(64, '0') +
            '1c';
        assert.equal(WalletProof.recoverSigner(Message, twin), null);
    });

    it('writes addresses with their EIP-55 checksum', () => {
        //  the examples of the EIP
        [
            '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed',
            '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359',
            '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB',
            '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb',
        ].forEach(address => {
            assert.equal(WalletProof.toChecksumAddress(address.toLowerCase()), address);
        });
        assert.throws(() => WalletProof.toChecksumAddress('0x123'));
        assert.equal(WalletProof.shortAddress(Address), '0xf39F...2266');
    });

    it('compares addresses whatever their case, and nothing else as equal', () => {
        assert.ok(WalletProof.isSameAddress(Address, Address.toLowerCase()));
        assert.ok(!WalletProof.isSameAddress(null, null));
        assert.ok(!WalletProof.isSameAddress('', ''));
        assert.ok(!WalletProof.isSameAddress(Address, undefined));
    });

    describe('the message to sign', () => {
        const options = {
            domain: 'bbs.example.com',
            address: Address.toLowerCase(),
            statement: 'Log in.',
            uri: 'https://bbs.example.com/_enig/token',
            chainId: 1,
            nonce: 'abcdef0123456789',
            issuedAt: new Date('2026-12-21T01:02:03.000Z'),
            expirationTime: new Date('2026-12-21T01:07:03.000Z'),
        };

        it('is an EIP-4361 message', () => {
            assert.equal(
                WalletProof.buildSignInMessage(options),
                [
                    'bbs.example.com wants you to sign in with your Ethereum account:',
                    Address,
                    '',
                    'Log in.',
                    '',
                    'URI: https://bbs.example.com/_enig/token',
                    'Version: 1',
                    'Chain ID: 1',
                    'Nonce: abcdef0123456789',
                    'Issued At: 2026-12-21T01:02:03.000Z',
                    'Expiration Time: 2026-12-21T01:07:03.000Z',
                ].join('\n')
            );
        });

        it('has no room for a field smuggled in through a name', () => {
            const message = WalletProof.buildSignInMessage({
                ...options,
                statement: 'Log in as x\n\nURI: https://evil.example\r\u2028Nonce: 1',
            });
            assert.equal(message.split(/[\r\n\u2028]/).length, 11);
            assert.equal(message.match(/^URI:/gm).length, 1);
        });
    });
});
