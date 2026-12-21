/* jslint node: true */
'use strict';

//
//  The proof screen of token login (see core/token_login.js): the caller's
//  wallet signs in a browser, the board looks at the chain, and the caller
//  goes on to the menu they were headed for. MenuStack.goto() brings callers
//  here; this screen has no form and needs no art, so a board only has to have
//  the menu entry.
//
//  Text and prompts are printed line by line, not placed: every caller has to
//  get through here, on whatever terminal.
//

//  ENiGMA½
const { MenuModule } = require('./menu_module.js');
const { WorldIdWaitScreen } = require('./world_id_wait_screen.js');
const TokenLogin = require('./token_login.js');
const { displayCode } = require('./token_challenge.js');
const { pageUrl } = require('./token_login_web.js');
const { loginTokenHolder, logoff } = require('./system_menu_method.js');
const { ErrorCodes, ErrorReasons } = require('./enig_error.js');
const ansi = require('./ansi_term.js');

exports.moduleInfo = {
    name: 'Token Login',
    desc: 'Proof of an ERC-721 token at login',
    author: 'NuSkooler',
};

const MaxChallenges = 3; //  codes for one try at logging in
const MaxTokenTries = 5; //  token numbers for one try

//  For all of it. The idle timeout alone would let somebody who only has a
//  password sit here for as long as they press a key now and then.
const MaxScreenMs = 15 * 60 * 1000;

//  How the screen ended, other than by going on
const Outcome = {
    Back: 'back', //  the caller gave up
    Refused: 'refused', //  told why; hang up
    Gone: 'gone', //  the caller hung up, or is at another menu
};

exports.getModule = class UserTokenLoginModule extends MenuModule {
    constructor(options) {
        super(options);
        this.pendingRead = null;
        this.waitScreen = null;
    }

    //  Somebody not logged in yet is not to be shown messages for the user
    displayQueuedInterruptions(cb) {
        return cb(null);
    }

    initSequence() {
        this.onClientEnd = () => TokenLogin.challenges.cancel(this.client);
        this.client.once('end', this.onClientEnd);
        this.setMenuTimeout(() => {
            this._say();
            this._say('Time is up.');
            return this._leaveWith(Outcome.Refused);
        }, MaxScreenMs);
        this._run().then(
            outcome => this._leaveWith(outcome),
            err => {
                this.client.log.error(
                    { error: err.message, stack: err.stack },
                    'Token login screen failed'
                );
                return this._leaveWith(Outcome.Refused);
            }
        );
    }

    leave() {
        if (this.onClientEnd) {
            this.client.removeListener('end', this.onClientEnd);
        }
        TokenLogin.challenges.cancel(this.client);
        if (this.pendingRead) {
            this.pendingRead(null);
        }
        return super.leave();
    }

    //  loginTokenHolder() sends the caller on through this, as any login step
    nextMenu(cb) {
        const { name, options } = this.wanted;
        return this.client.menuStack.goto(name, options, cb);
    }

    //
    //  A login that fails here is over. The menu before would only lead back:
    //  the login still needs its token there, and the wallet is proven, so the
    //  caller would go round without touching a key.
    //
    prevMenu(cb) {
        if ('login' === this.purpose) {
            return logoff(this, {}, {}, cb);
        }
        return super.prevMenu(cb);
    }

    //  see loginTokenHolder()
    loginRefused(err) {
        this.client.log.warn({ error: err.message }, 'Token login refused');
        this._say(`|12${err.reason || 'This login could not be completed'}|07`);
    }

    _isGone() {
        return this.client.clientEnded || this.hasLeftMenu();
    }

    _say(text = '') {
        this.client.term.pipeWrite(`|07${text}\n`);
    }

    async _run() {
        const { client } = this;
        const proof = TokenLogin.getProof(client);
        if (!proof || !proof.purpose) {
            return Outcome.Refused;
        }
        this.purpose = proof.purpose;
        this.wanted = proof.wanted;

        client.term.rawWrite(ansi.resetScreen());
        this._say('|15This board is for token holders.|07');
        this._say();

        const problem = TokenLogin.getConfigProblem();
        if (problem) {
            client.log.error({ problem }, 'Token login is enabled but not set up');
            this._say('It cannot check tokens right now. Please tell the sysop.');
            return Outcome.Refused;
        }

        const link =
            'login' === this.purpose
                ? TokenLogin.getLink(client.user.userId)
                : { wallet: null, tokenId: null };
        let tokenId = link.tokenId;

        if (!TokenLogin.getProvenWallet(client)) {
            if (!link.wallet) {
                //  whoever is on the way of an open connection could swap the
                //  code for one of theirs, and have the holder link the
                //  account, or the token, to them for good
                if (!client.session.isSecure) {
                    this._say('To link a token, call back on a secure connection:');
                    this._say('SSH, or the web terminal.');
                    return Outcome.Refused;
                }
                tokenId = await this._askTokenId('Number of a token you hold: ');
                if (!tokenId) {
                    return Outcome.Back;
                }
            }
            const outcome = await this._proveWallet(link.wallet, tokenId);
            if (outcome) {
                return outcome;
            }
        } else {
            tokenId = tokenId || proof.tokenId;
        }

        return this._proveToken(tokenId);
    }

    //  The wallet step: null once a wallet is proven
    async _proveWallet(wallet, tokenId) {
        const { client } = this;
        for (let i = 0; i < MaxChallenges; ++i) {
            const challenge = TokenLogin.startChallenge(client, { wallet, tokenId });
            const err = await this._waitForSignature(challenge);
            if (this._isGone()) {
                return Outcome.Gone;
            }

            client.term.rawWrite(ansi.resetScreen());
            if (!err) {
                return this._confirm(challenge);
            }
            if (ErrorCodes.UserInterrupt === err.code) {
                return Outcome.Back;
            }
            this._say(`${err.reason || err.message}.`);
            if (ErrorCodes.Expired !== err.code) {
                return Outcome.Refused;
            }
            if (i + 1 < MaxChallenges) {
                this._say();
                if (
                    null ===
                    (await this._readLine('ENTER for a new code, ESC to stop: ', 0))
                ) {
                    return this._isGone() ? Outcome.Gone : Outcome.Back;
                }
            }
        }
        return Outcome.Refused;
    }

    _waitForSignature(challenge) {
        return new Promise(resolve => {
            this.waitScreen = new WorldIdWaitScreen({
                client: this.client,
                worldIdClient: {
                    poll: (flow, cb) => TokenLogin.challenges.wait(challenge, cb),
                },
                flow: {
                    userCode: displayCode(challenge.code),
                    verificationUri: pageUrl(challenge),
                    expiresAt: challenge.expiresAt,
                },
                text: {
                    title: 'Sign with your wallet: scan this, or open the address.',
                    warning: 'Sign only for a login you started yourself.',
                    approved: 'Signed.',
                    cancelled: 'Wallet login cancelled',
                },
            });
            this.waitScreen.start(err => resolve(err || null));
        });
    }

    //  The number the page showed once it had the signature
    async _confirm(challenge) {
        const { client } = this;
        this._say('|10Signed.|07');
        this._say();
        for (;;) {
            const number = await this._readLine('Number shown in your browser: ', 4);
            if (this._isGone()) {
                return Outcome.Gone;
            }
            if (null === number) {
                return Outcome.Back;
            }
            const { ok, triesLeft } = TokenLogin.challenges.confirm(challenge, number);
            if (ok) {
                return TokenLogin.walletProven(client, challenge)
                    ? null
                    : Outcome.Refused;
            }
            client.log.warn(
                { username: client.user.username, triesLeft },
                'Wrong number for a wallet signature'
            );
            if (triesLeft <= 0) {
                this._say('|12That is not it.|07 Please start again.');
                return Outcome.Refused;
            }
            this._say('|12That is not it.|07');
        }
    }

    //  The token step
    async _proveToken(tokenId) {
        const { client } = this;
        for (let i = 0; i < MaxTokenTries; ++i) {
            if (tokenId) {
                this._say(`Checking token #${tokenId}...`);
                const err = await new Promise(resolve =>
                    TokenLogin.verifyHolding(client, tokenId, resolve)
                );
                if (this._isGone()) {
                    return Outcome.Gone;
                }
                if (!err) {
                    return null;
                }
                client.log.info(
                    { username: client.user.username, tokenId, error: err.message },
                    'Token login: token not accepted'
                );
                if (
                    ErrorReasons.DoesNotExist !== err.reasonCode &&
                    ErrorCodes.Duplicate !== err.code
                ) {
                    this._say('|12The token cannot be checked right now.|07 Try later.');
                    return Outcome.Refused;
                }
                this._say(`|12${err.reason}.|07`);
            } else {
                this._say('No token is linked to your account.');
            }

            this._say();
            tokenId = await this._askTokenId('Number of another token you hold: ');
            if (!tokenId) {
                return this._isGone() ? Outcome.Gone : Outcome.Back;
            }
        }
        return Outcome.Refused;
    }

    async _askTokenId(prompt) {
        for (;;) {
            const text = await this._readLine(prompt, 78);
            if (null === text) {
                return null;
            }
            const tokenId = TokenLogin.parseTokenId(text);
            if (null !== tokenId) {
                return tokenId;
            }
        }
    }

    //  Digits up to ENTER, or null for ESC (or the caller leaving)
    _readLine(prompt, maxLength) {
        const { client } = this;
        if (this._isGone()) {
            return Promise.resolve(null);
        }
        client.term.pipeWrite(`|07${prompt}|15`);
        return new Promise(resolve => {
            let text = '';
            const done = result => {
                client.removeListener('key press', onKey);
                client.removeListener('end', onEnd);
                this.pendingRead = null;
                if (!this._isGone()) {
                    client.term.pipeWrite('|07\n');
                }
                return resolve(result);
            };
            const onEnd = () => done(null);
            const onKey = (ch, key) => {
                const name = key && key.name;
                if ('escape' === name) {
                    return done(null);
                }
                if ('return' === name || 'enter' === name || 'line feed' === name) {
                    return done(text);
                }
                if ('backspace' === name || 'delete' === name) {
                    if (text.length > 0) {
                        text = text.slice(0, -1);
                        client.term.write('\b \b');
                    }
                    return;
                }
                if (
                    'string' === typeof ch &&
                    /^[0-9]$/.test(ch) &&
                    text.length < maxLength
                ) {
                    text += ch;
                    client.term.write(ch);
                }
            };
            this.pendingRead = done;
            client.on('key press', onKey);
            client.once('end', onEnd);
        });
    }

    _leaveWith(outcome) {
        const { client } = this;
        if (this.isLeaving || Outcome.Gone === outcome || this._isGone()) {
            return;
        }
        this.isLeaving = true;

        const hangUpOnError = err => {
            if (err && !client.clientEnded) {
                client.log.warn({ error: err.message }, 'Token login: no menu to go to');
                return logoff(this, {}, {}, () => {});
            }
        };

        if (!outcome) {
            if ('login' === this.purpose) {
                return loginTokenHolder(this, {}, {}, hangUpOnError);
            }
            if ('change' === this.purpose) {
                const err = TokenLogin.commitHolding(client);
                if (err) {
                    client.log.warn({ error: err.message }, 'Token not changed');
                }
                return this.prevMenu(hangUpOnError);
            }
            return this.nextMenu(hangUpOnError);
        }

        //
        //  A login or application over SSH has nowhere to go back to, and one
        //  that was refused is over. Otherwise back: to the settings, or to
        //  the matrix a new user came from.
        //
        if (
            'change' === this.purpose ||
            ('apply' === this.purpose && Outcome.Back === outcome && !client.isNewUser)
        ) {
            TokenLogin.endProof(client);
            if (Outcome.Refused === outcome) {
                return this.setMenuTimeout(() => this.prevMenu(hangUpOnError), 2500);
            }
            return this.prevMenu(hangUpOnError);
        }
        TokenLogin.endProof(client);
        return logoff(this, {}, {}, () => {});
    }
};
