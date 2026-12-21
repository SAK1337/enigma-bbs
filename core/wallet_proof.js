/* jslint node: true */
'use strict';

//
//  Proof that a caller controls an Ethereum account: the text a wallet signs
//  (Sign-In with Ethereum, EIP-4361) and who signed it (EIP-191
//  "personal_sign"). Pure functions, nothing here talks to a network.
//
//  A wallet's key is on secp256k1, which SSH does not know, and its
//  signatures name no key: the signer's address is recovered from the
//  signature and compared.
//

//  ENiGMA½
const { Errors } = require('./enig_error.js');

//  deps
const { secp256k1 } = require('@noble/curves/secp256k1');
const { keccak_256 } = require('@noble/hashes/sha3');

exports.isAddress = isAddress;
exports.isSameAddress = isSameAddress;
exports.toChecksumAddress = toChecksumAddress;
exports.shortAddress = shortAddress;
exports.buildSignInMessage = buildSignInMessage;
exports.hashPersonalMessage = hashPersonalMessage;
exports.recoverSigner = recoverSigner;

const keccak = data => Buffer.from(keccak_256(data));

function isAddress(address) {
    return 'string' === typeof address && /^0x[0-9a-fA-F]{40}$/.test(address);
}

function isSameAddress(a, b) {
    return isAddress(a) && isAddress(b) && a.toLowerCase() === b.toLowerCase();
}

//  EIP-55: the case of each letter is a checksum. EIP-4361 asks for it, and
//  some wallets refuse to sign a message without it.
function toChecksumAddress(address) {
    if (!isAddress(address)) {
        throw Errors.Invalid('Not an Ethereum address');
    }
    const hex = address.slice(2).toLowerCase();
    const hash = keccak(Buffer.from(hex, 'ascii')).toString('hex');
    return (
        '0x' +
        [...hex]
            .map((c, i) => (parseInt(hash[i], 16) >= 8 ? c.toUpperCase() : c))
            .join('')
    );
}

//  0x1234...abcd, for a screen
function shortAddress(address) {
    const full = toChecksumAddress(address);
    return `${full.slice(0, 6)}...${full.slice(-4)}`;
}

//
//  The EIP-4361 message. |statement| is one line: a line break in it would let
//  whatever is quoted there (a user name, the board's name) add fields of its
//  own to what the caller signs, so any control character becomes a space.
//
function buildSignInMessage({
    domain,
    address,
    statement,
    uri,
    chainId,
    nonce,
    issuedAt,
    expirationTime,
    resources = [],
}) {
    const lines = [
        `${domain} wants you to sign in with your Ethereum account:`,
        toChecksumAddress(address),
        '',
        //  eslint-disable-next-line no-control-regex
        statement.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]+/g, ' '),
        '',
        `URI: ${uri}`,
        'Version: 1',
        `Chain ID: ${chainId}`,
        `Nonce: ${nonce}`,
        `Issued At: ${issuedAt.toISOString()}`,
        `Expiration Time: ${expirationTime.toISOString()}`,
    ];
    if (resources.length > 0) {
        lines.push('Resources:', ...resources.map(r => `- ${r}`));
    }
    return lines.join('\n');
}

//  What personal_sign signs (EIP-191 version 0x45)
function hashPersonalMessage(message) {
    const body = Buffer.from(message, 'utf8');
    return keccak(
        Buffer.concat([
            Buffer.from(`\x19Ethereum Signed Message:\n${body.length}`, 'utf8'),
            body,
        ])
    );
}

//
//  The address that signed |message|, or null when |signature| is not one an
//  ordinary account makes (65 bytes: r, s and v). null is not a refusal: a
//  smart contract wallet's signature has a form of its own, and only the
//  contract can say whether it is good (ERC-1271, see core/eth_rpc.js).
//
//  Any 65 bytes that parse recover to *some* address, so the result means
//  nothing until it is compared with the address the caller claimed.
//
function recoverSigner(message, signature) {
    if ('string' !== typeof signature || !/^0x[0-9a-fA-F]{130}$/.test(signature)) {
        return null;
    }
    const bytes = Buffer.from(signature.slice(2), 'hex');
    //  27/28 as Ethereum has it, or 0/1 as some hardware wallets give it
    const recovery = bytes[64] >= 27 ? bytes[64] - 27 : bytes[64];
    if (0 !== recovery && 1 !== recovery) {
        return null;
    }
    try {
        const sig = secp256k1.Signature.fromCompact(bytes.subarray(0, 64));
        //  every signature has a twin with a high s; wallets make the low one
        if (sig.hasHighS()) {
            return null;
        }
        const publicKey = sig
            .addRecoveryBit(recovery)
            .recoverPublicKey(hashPersonalMessage(message))
            .toRawBytes(false);
        const address = keccak(publicKey.subarray(1)).subarray(12);
        return toChecksumAddress(`0x${address.toString('hex')}`);
    } catch (e) {
        return null;
    }
}
