/* jslint node: true */
'use strict';

//
//  Wallet proofs in progress. A caller at a terminal has no wallet there, so
//  the terminal shows an address (and a QR code) with a one-time code in it.
//  The page at that address has the wallet sign, and the terminal goes on.
//
//  What keeps a signature from being used for anything but the login it was
//  made for:
//
//  - the board writes the text that is signed, and takes a signature only for
//    exactly that text. It names the board, the account, the node and the
//    code, has a random nonce, and runs out;
//  - a challenge belongs to one connection and is gone with it, with the next
//    one made for that connection, after one good signature, or after a few
//    bad ones;
//  - the page then shows a number that has to be typed at the terminal, so a
//    link sent to a holder by somebody else gets that somebody nothing until
//    the holder also hands over the number.
//
//  What does not: a site that copies this page, or a board that copies the
//  whole login, and passes on what the holder does as they do it. It gets the
//  number along with the signature. Against that there is the holder's own
//  look at the address, the wallet's warning that the text is for another
//  site, and an SSH key the wallet has approved, which cannot be passed on.
//
//  Kept in memory: a restart ends the sessions these are for anyway.
//

//  ENiGMA½
const WalletProof = require('./wallet_proof.js');
const { Errors, ErrorReasons } = require('./enig_error.js');

//  deps
const crypto = require('crypto');

exports.TokenChallenges = TokenChallenges;
exports.normalizeCode = normalizeCode;
exports.displayCode = displayCode;

//  Crockford's base 32: no I, L, O or U to misread
const CodeAlphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const CodeLength = 10; //  50 bits
const LifetimeMs = 5 * 60 * 1000;
const MaxMessages = 20; //  texts handed out for one challenge
const MaxBadSignatures = 5;
const MaxRefusedWallets = 10; //  each costs the board questions to the chain
const MaxRequests = 200; //  of any kind, from the page
const MaxConfirmTries = 3;

exports.LifetimeMs = LifetimeMs;

const randomFrom = (alphabet, length) =>
    Array.from({ length }, () => alphabet[crypto.randomInt(alphabet.length)]).join('');

//  A code as typed or as in a link, to the form it is stored under
function normalizeCode(code) {
    return String(code)
        .toUpperCase()
        .replace(/[\s-]/g, '')
        .replace(/O/g, '0')
        .replace(/[IL]/g, '1');
}

function displayCode(code) {
    return `${code.slice(0, 5)}-${code.slice(5)}`;
}

//
//  An EIP-4361 statement may only hold the characters of a URL and spaces, and
//  a wallet that cannot parse the text shows it without checking that it is
//  for the site asking. Handles and board names have other characters, so
//  those are replaced here; the page shows the names as they are.
//
function statementText(text) {
    return String(text)
        .normalize('NFKD')
        .replace(/[\u0300-\u036f]/g, '')
        .replace(/[^A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;= ]/g, '_');
}

function TokenChallenges({ now = Date.now } = {}) {
    this.now = now;
    this.byCode = new Map();
    this.byOwner = new Map(); //  whom a challenge is for -> code
}

//
//  A new challenge for |owner| (the client), in place of any before it.
//
//  |purpose|    'login' (the wallet on file signs), or 'link', 'apply',
//               'change' or 'identify' (any wallet, which must hold
//               |tokenId|, unless |wallet| names the only one)
//  |wallet|     the only address accepted ('login')
//  |checkWallet(address, cb)|  asked once a signature is good: cb(err) with a
//               message for the page refuses this wallet; the caller may try
//               another
//  |verifyContractSignature(address, hash, signature, cb)|  cb(err, valid),
//               for a signature that is not an ordinary account's
//  |rememberKey|  an SSH key the wallet approves with this (|details.extra|
//               says so)
//  |details|    { boardName, username, node, extra } for the text and page
//  |site|       { domain, uri } of the page
//
TokenChallenges.prototype.create = function (owner, options) {
    this.cancel(owner);

    let code;
    do {
        code = randomFrom(CodeAlphabet, CodeLength);
    } while (this.byCode.has(code));

    const startedAt = this.now();
    const challenge = {
        code,
        owner,
        purpose: options.purpose,
        wallet: options.wallet || null,
        tokenId: options.tokenId,
        rememberKey: options.rememberKey || null,
        checkWallet: options.checkWallet,
        verifyContractSignature: options.verifyContractSignature,
        details: options.details,
        site: options.site,
        chainId: options.chainId,
        startedAt,
        expiresAt: startedAt + LifetimeMs,
        messages: new Map(), //  address -> the text it was given
        messageCount: 0,
        badSignatures: 0,
        refusedWallets: 0,
        requests: 0,
        checking: false,
        signedBy: null,
        confirmNumber: null,
        confirmTries: 0,
        onEnd: null,
    };
    this.byCode.set(code, challenge);
    this.byOwner.set(owner, code);
    return challenge;
};

TokenChallenges.prototype._drop = function (challenge) {
    this.byCode.delete(challenge.code);
    if (this.byOwner.get(challenge.owner) === challenge.code) {
        this.byOwner.delete(challenge.owner);
    }
};

//  End |challenge|, telling whoever waits for it at the terminal
TokenChallenges.prototype._end = function (challenge, err) {
    this._drop(challenge);
    const onEnd = challenge.onEnd;
    challenge.onEnd = null;
    if (onEnd) {
        return onEnd(err);
    }
};

TokenChallenges.prototype.cancel = function (owner) {
    const challenge = this.byCode.get(this.byOwner.get(owner));
    if (challenge) {
        this._end(challenge, Errors.UserInterrupt('Wallet login cancelled'));
    }
};

//  The live challenge with |code|, for the page. null: none, used or expired
TokenChallenges.prototype.get = function (code) {
    const challenge = this.byCode.get(normalizeCode(code));
    if (!challenge || challenge.signedBy) {
        return null;
    }
    if (this.now() >= challenge.expiresAt) {
        this._end(challenge, Errors.Expired('The code has expired'));
        return null;
    }
    return challenge;
};

//  As get(), for a request from the page: a code is good for so many
TokenChallenges.prototype.visit = function (code) {
    const challenge = this.get(code);
    if (challenge && ++challenge.requests > MaxRequests) {
        this._end(challenge, Errors.AccessDenied('Too many requests'));
        return null;
    }
    return challenge;
};

const Statements = {
    login: c => `Log in to ${c.board} as '${c.user}' on node ${c.node}.`,
    link: c =>
        `Link token ${c.token} to the account '${c.user}' on ${c.board}, node ${c.node}. ` +
        'From then on, this wallet logs in to that account.',
    apply: c =>
        `Apply for an account on ${c.board}, node ${c.node}, with token ${c.token}.`,
    change: c =>
        `Use this wallet and token ${c.token} for the account '${c.user}' on ${c.board}. ` +
        'They replace the ones before.',
    //  before any account is named: the token says which one it is
    identify: c =>
        `Show token ${c.token} to ${c.board}, node ${c.node}, to log in to the account it belongs to.`,
};

//
//  The text |address| is to sign for |code|: cb(err, message). One text per
//  address, so asking twice does not make the first one stale while the
//  wallet still shows it.
//
TokenChallenges.prototype.getMessage = function (code, address, cb) {
    const challenge = this.get(code);
    if (!challenge) {
        return cb(Errors.DoesNotExist('This code is not valid any more'));
    }
    if (!WalletProof.isAddress(address)) {
        return cb(Errors.Invalid('Not an Ethereum address'));
    }
    if (challenge.wallet && !WalletProof.isSameAddress(address, challenge.wallet)) {
        return cb(
            Errors.AccessDenied('This is not the wallet this account logs in with')
        );
    }

    const key = address.toLowerCase();
    if (!challenge.messages.has(key)) {
        if (++challenge.messageCount > MaxMessages) {
            this._end(challenge, Errors.AccessDenied('Too many wallets were tried'));
            return cb(
                Errors.AccessDenied('Too many tries: start again', ErrorReasons.TooMany)
            );
        }
        const { details, site } = challenge;
        const statement = Statements[challenge.purpose]({
            board: statementText(details.boardName),
            user: statementText(details.username || ''),
            node: details.node,
            token: challenge.tokenId,
        });
        challenge.messages.set(
            key,
            WalletProof.buildSignInMessage({
                domain: site.domain,
                address,
                statement:
                    `${statement} ${details.extra ? statementText(details.extra) + ' ' : ''}` +
                    `Sign only if your own terminal shows ${displayCode(challenge.code)} now.`,
                uri: site.uri,
                chainId: challenge.chainId,
                nonce: crypto.randomBytes(16).toString('hex'),
                issuedAt: new Date(challenge.startedAt),
                expirationTime: new Date(challenge.expiresAt),
            })
        );
    }
    return cb(null, challenge.messages.get(key));
};

//
//  A signature from the page: cb(err, confirmNumber). Only one is looked at
//  at a time, and only one is ever accepted.
//
TokenChallenges.prototype.submit = function (code, address, signature, cb) {
    const challenge = this.get(code);
    if (!challenge) {
        return cb(Errors.DoesNotExist('This code is not valid any more'));
    }
    const message =
        WalletProof.isAddress(address) && challenge.messages.get(address.toLowerCase());
    if (
        !message ||
        'string' !== typeof signature ||
        !/^0x([0-9a-f]{2})+$/i.test(signature)
    ) {
        return cb(Errors.Invalid('Not a signature for this code'));
    }
    if (challenge.checking) {
        return cb(Errors.Busy('A signature is already being checked'));
    }
    challenge.checking = true;

    const refuse = err => {
        challenge.checking = false;
        return cb(err);
    };

    const refuseSignature = () => {
        if (++challenge.badSignatures >= MaxBadSignatures) {
            this._end(challenge, Errors.AccessDenied('Too many bad signatures'));
        }
        return refuse(Errors.AccessDenied('The signature is not from this wallet'));
    };

    const accept = () => {
        const checkWallet = challenge.checkWallet || ((a, done) => done(null));
        checkWallet(address, err => {
            if (err) {
                if (++challenge.refusedWallets >= MaxRefusedWallets) {
                    this._end(challenge, Errors.AccessDenied('Too many wallets refused'));
                }
                return refuse(err);
            }
            //  hung up, cancelled or expired while the chain was asked
            if (this.get(code) !== challenge) {
                return refuse(Errors.DoesNotExist('This code is not valid any more'));
            }
            challenge.checking = false;
            challenge.signedBy = WalletProof.toChecksumAddress(address);
            challenge.confirmNumber = randomFrom('0123456789', 4);
            const onEnd = challenge.onEnd;
            challenge.onEnd = null;
            cb(null, challenge.confirmNumber);
            if (onEnd) {
                onEnd(null, challenge);
            }
        });
    };

    const signer = WalletProof.recoverSigner(message, signature);
    if (WalletProof.isSameAddress(signer, address)) {
        return accept();
    }

    //
    //  Not that account's own key. A smart contract wallet has none: the
    //  contract is asked. An ordinary account has no contract to say yes.
    //
    challenge.verifyContractSignature(
        address,
        WalletProof.hashPersonalMessage(message),
        signature,
        (err, valid) => {
            if (err) {
                return refuse(
                    Errors.General('The signature could not be checked: try again')
                );
            }
            return true === valid ? accept() : refuseSignature();
        }
    );
};

//
//  Wait for |challenge| at the terminal: cb(err, challenge) once it is signed,
//  cancelled or expired. Returns a function that cancels.
//
TokenChallenges.prototype.wait = function (challenge, cb) {
    const timer = setTimeout(
        () => this.get(challenge.code),
        Math.max(0, challenge.expiresAt - this.now()) + 50
    );
    challenge.onEnd = (err, signed) => {
        clearTimeout(timer);
        return cb(err, signed);
    };
    return () => this.cancel(challenge.owner);
};

//
//  The number typed at the terminal: { ok }, or { triesLeft }. The challenge
//  is over once it is right, or wrong too often.
//
TokenChallenges.prototype.confirm = function (challenge, typed) {
    if (this.byCode.get(challenge.code) !== challenge || !challenge.signedBy) {
        return { ok: false, triesLeft: 0 };
    }
    if (this.now() >= challenge.expiresAt) {
        this._drop(challenge);
        return { ok: false, triesLeft: 0 };
    }
    const given = Buffer.from(String(typed).trim());
    const wanted = Buffer.from(challenge.confirmNumber);
    if (given.length === wanted.length && crypto.timingSafeEqual(given, wanted)) {
        this._drop(challenge);
        return { ok: true };
    }
    const triesLeft = MaxConfirmTries - ++challenge.confirmTries;
    if (triesLeft <= 0) {
        this._drop(challenge);
    }
    return { ok: false, triesLeft };
};
