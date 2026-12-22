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
//  With users.tokenLogin.proofFirst this is also where a caller starts who
//  has named no account yet (the 'identify' purpose): the token shown says
//  which account it is, and the login form comes after.
//

//  ENiGMA½
const { LinePromptMenu } = require('./line_prompt_menu.js');
const { WorldIdWaitScreen } = require('./world_id_wait_screen.js');
const TokenLogin = require('./token_login.js');
const WalletSshKey = require('./wallet_ssh_key.js');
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
    NoAccount: 'noAccount', //  a token with no account: back, what is proven kept
};

exports.getModule = class UserTokenLoginModule extends LinePromptMenu {
    constructor(options) {
        super(options);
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
            this.say();
            this.say('Time is up.');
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
        this.say(`|12${err.reason || 'This login could not be completed'}|07`);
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
        this.say('|15This board is for token holders.|07');
        this.say();

        const problem = TokenLogin.getConfigProblem();
        if (problem) {
            client.log.error({ problem }, 'Token login is enabled but not set up');
            this.say('It cannot check tokens right now. Please tell the sysop.');
            return Outcome.Refused;
        }

        const link =
            'login' === this.purpose
                ? TokenLogin.getLink(client.user.userId)
                : { wallet: null, tokenId: null };
        let tokenId = link.tokenId;

        if ('identify' === this.purpose) {
            return this._runIdentify(proof);
        }

        if (!TokenLogin.getProvenWallet(client)) {
            if (!link.wallet) {
                //  whoever is on the way of an open connection could swap the
                //  code for one of theirs, and have the holder link the
                //  account, or the token, to them for good
                if (!client.session.isSecure) {
                    this.say('To link a token, call back on a secure connection:');
                    this.say('SSH, or the web terminal.');
                    return Outcome.Refused;
                }
                tokenId = await this._askTokenId('Number of a token you hold: ');
                if (!tokenId) {
                    return Outcome.Back;
                }
            }
            const walletOutcome = await this._proveWallet(link.wallet, tokenId);
            if (walletOutcome) {
                return walletOutcome;
            }
        } else {
            tokenId = tokenId || proof.tokenId;
        }

        const outcome = await this._proveToken(tokenId);
        if (!outcome) {
            await this._showTerminals();
        }
        return outcome || (this.isGone() ? Outcome.Gone : null);
    }

    //
    //  users.tokenLogin.proofFirst: no account is named yet. The caller says
    //  which token, a wallet that holds it signs, and the account is the one
    //  that wallet logs in to. Then on to the login form, for its password.
    //
    async _runIdentify(proof) {
        const { client } = this;
        let tokenId = proof.tokenId;

        if (!TokenLogin.getProvenWallet(client) || !tokenId) {
            tokenId = await this._askTokenId('Number of a token you hold: ');
            if (!tokenId) {
                return this.isGone() ? Outcome.Gone : Outcome.Back;
            }
        }
        if (!TokenLogin.getProvenWallet(client)) {
            //
            //  On a connection anyone on the way can change, only the wallet
            //  already on file for the token's account may sign, as at any
            //  login there. A token with no account would be linked by what
            //  comes next: see the same check for a login.
            //
            let wallet = null;
            if (!client.session.isSecure) {
                wallet = TokenLogin.walletOnFileFor(tokenId);
                if (!wallet) {
                    this.say('This token has no account here yet. To link it, call back');
                    this.say('on a secure connection: SSH, or the web terminal.');
                    return Outcome.Refused;
                }
            }
            const walletOutcome = await this._proveWallet(wallet, tokenId);
            if (walletOutcome) {
                return walletOutcome;
            }
        }

        for (let i = 0; i < MaxTokenTries; ++i) {
            this.say(`Checking token #${tokenId}...`);
            const [err, account] = await new Promise(resolve =>
                TokenLogin.identify(client, tokenId, (...args) => resolve(args))
            );
            if (this.isGone()) {
                return Outcome.Gone;
            }
            if (!err && account) {
                this.say();
                this.say(`This token belongs to the account |15${account.username}|07.`);
                this.say('Its password is asked next.');
                this.say();
                if (null === (await this.readLine('ENTER to go on, ESC to stop: ', 0))) {
                    return this.isGone() ? Outcome.Gone : Outcome.Back;
                }
                return null;
            }
            if (!err) {
                this.say();
                this.say('This token has no account here yet.');
                this.say('To make one, pick the application for a new account next.');
                this.say();
                await this.readLine('ENTER to go on: ', 0);
                return this.isGone() ? Outcome.Gone : Outcome.NoAccount;
            }

            client.log.info(
                { tokenId, error: err.message },
                'Token login: token not accepted before login'
            );
            if (
                ErrorReasons.DoesNotExist !== err.reasonCode &&
                ErrorCodes.Duplicate !== err.code
            ) {
                this.say('|12The token cannot be checked right now.|07 Try later.');
                return Outcome.Refused;
            }
            this.say(`|12${err.reason}.|07`);
            this.say();
            tokenId = await this._askTokenId('Number of another token you hold: ');
            if (!tokenId) {
                return this.isGone() ? Outcome.Gone : Outcome.Back;
            }
        }
        return Outcome.Refused;
    }

    //  The wallet step: null once a wallet is proven
    async _proveWallet(wallet, tokenId) {
        const { client } = this;
        const rememberKey = await this._askToRemember();
        if (null === rememberKey) {
            return this.isGone() ? Outcome.Gone : Outcome.Back;
        }
        for (let i = 0; i < MaxChallenges; ++i) {
            const challenge = TokenLogin.startChallenge(client, {
                wallet,
                tokenId,
                rememberKey,
            });
            const err = await this._waitForSignature(challenge);
            if (this.isGone()) {
                return Outcome.Gone;
            }

            client.term.rawWrite(ansi.resetScreen());
            if (!err) {
                return this._confirm(challenge);
            }
            if (ErrorCodes.UserInterrupt === err.code) {
                return Outcome.Back;
            }
            this.say(`${err.reason || err.message}.`);
            if (ErrorCodes.Expired !== err.code) {
                return Outcome.Refused;
            }
            if (i + 1 < MaxChallenges) {
                this.say();
                if (
                    null ===
                    (await this.readLine('ENTER for a new code, ESC to stop: ', 0))
                ) {
                    return this.isGone() ? Outcome.Gone : Outcome.Back;
                }
            }
        }
        return Outcome.Refused;
    }

    //
    //  Over SSH, with a client that has a key: may the wallet approve it for
    //  the next logins? Asked before signing, as it is part of what is signed.
    //  The key, undefined for no, or null when the caller gives up.
    //
    async _askToRemember() {
        const key = WalletSshKey.getOffered(this.client);
        const days = WalletSshKey.rememberDays();
        //  no use to somebody who needs no token: see findFor()
        if (!key || 0 === days || !TokenLogin.mustProve(this.client.user)) {
            return undefined;
        }
        this.say('Your terminal has an SSH key:');
        this.say(`|11${WalletSshKey.fingerprintOf(key)}|07`);
        this.say(`It can log you in without password or phone for ${days} days, as long`);
        this.say('as you hold your token. Say no on a computer that is not yours.');
        const answer = await this.readYesNo('Remember this terminal?');
        return null === answer ? null : answer ? key : undefined;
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
        this.say('|10Signed.|07');
        this.say();
        for (;;) {
            const number = await this.readLine('Number shown in your browser: ', 4);
            if (this.isGone()) {
                return Outcome.Gone;
            }
            if (null === number) {
                return Outcome.Back;
            }
            const { ok, triesLeft } = TokenLogin.challenges.confirm(challenge, number);
            if (ok) {
                this.hasSigned = true;
                return TokenLogin.walletProven(client, challenge)
                    ? null
                    : Outcome.Refused;
            }
            client.log.warn(
                { username: client.user.username, triesLeft },
                'Wrong number for a wallet signature'
            );
            if (triesLeft <= 0) {
                this.say('|12That is not it.|07 Please start again.');
                return Outcome.Refused;
            }
            this.say('|12That is not it.|07');
        }
    }

    //
    //  Somebody who got this caller to sign once could have had their own key
    //  approved with it. So say which terminals can do without the wallet: at
    //  a login with it, and at one with a remembered key when another was added
    //  since that key's last.
    //
    async _showTerminals() {
        if ('login' !== this.purpose) {
            return;
        }
        const { userId, walletKey } = this.client.user;
        //  with the token shown before the login, the wallet signed there
        const hasSigned = this.hasSigned || TokenLogin.signedBeforeLogin(this.client);
        const keys = WalletSshKey.list(userId).filter(
            key =>
                hasSigned ||
                (walletKey &&
                    walletKey.fingerprint !== key.fingerprint &&
                    key.createdAt > walletKey.lastUsedAt)
        );
        if (0 === keys.length) {
            return;
        }
        const added = keys[0].createdAt.slice(0, 10);
        this.say();
        this.say(
            hasSigned
                ? `|14Terminals that log in without your wallet: ${keys.length}|07`
                : `|14Terminals added since this one was last here: ${keys.length}|07`
        );
        this.say(`The last one was added on ${added}. To see or forget them, use TOKEN`);
        this.say('in the main menu.');
        await this.readLine('ENTER to go on: ', 0);
    }

    //  The token step
    async _proveToken(tokenId) {
        const { client } = this;
        for (let i = 0; i < MaxTokenTries; ++i) {
            if (tokenId) {
                this.say(`Checking token #${tokenId}...`);
                const err = await new Promise(resolve =>
                    TokenLogin.verifyHolding(client, tokenId, resolve)
                );
                if (this.isGone()) {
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
                    this.say('|12The token cannot be checked right now.|07 Try later.');
                    return Outcome.Refused;
                }
                this.say(`|12${err.reason}.|07`);
            } else {
                this.say('No token is linked to your account.');
            }

            this.say();
            tokenId = await this._askTokenId('Number of another token you hold: ');
            if (!tokenId) {
                return this.isGone() ? Outcome.Gone : Outcome.Back;
            }
        }
        return Outcome.Refused;
    }

    async _askTokenId(prompt) {
        for (;;) {
            const text = await this.readLine(prompt, 78);
            if (null === text) {
                return null;
            }
            const tokenId = TokenLogin.parseTokenId(text);
            if (null !== tokenId) {
                return tokenId;
            }
        }
    }

    _leaveWith(outcome) {
        const { client } = this;
        if (this.isLeaving || Outcome.Gone === outcome || this.isGone()) {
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
        //  A token shown before login that has no account: back to where the
        //  caller came from, to apply. What is proven stays, for that.
        //
        if (Outcome.NoAccount === outcome) {
            return this.prevMenu(hangUpOnError);
        }

        //
        //  A login or application over SSH has nowhere to go back to, and one
        //  that was refused is over. Otherwise back: to the settings, or to
        //  the matrix a new user, or somebody yet to say who they are, came
        //  from.
        //
        if (
            'change' === this.purpose ||
            ('apply' === this.purpose && Outcome.Back === outcome && !client.isNewUser) ||
            ('identify' === this.purpose && Outcome.Back === outcome)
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
