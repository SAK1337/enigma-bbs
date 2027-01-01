/* jslint node: true */
'use strict';

//
//  Token login: with users.tokenLogin enabled, a login is complete only once
//
//    1. the account's *login wallet* has signed for it (the 'wallet' step), and
//    2. that wallet holds the account's ERC-721 token now (the 'token' step).
//
//  The first is who the caller is, the second is that they may come in. They
//  are apart on purpose: a token can be sold, and whoever buys it must not get
//  the seller's account with it, not even knowing the password.
//
//  Both are steps of a login after its password or key, as a one-time
//  password is (see User.pendingSteps). Until they are done the user is not
//  authenticated, and MenuStack.goto() sends the caller to the proof screen
//  (core/user_token_login.js) whatever menu they are headed for, so nothing
//  depends on what a board's own menus check.
//
//  Whatever cannot be decided is refused: settings that are missing or wrong,
//  a node that does not answer, a menu that is not there. Members of
//  users.tokenLogin.exemptGroups are the way back in.
//
//  With users.tokenLogin.proofFirst the order is the other way round: the
//  token comes before the password. A caller who goes to a login form is
//  sent to the proof screen first, with no account yet (the 'identify'
//  purpose); the wallet that signs and holds the token says which account it
//  is, and only that account's password is then looked at, on this
//  connection (mayUsePassword()). Nobody who holds no token gets to try a
//  password at all. The login that follows takes its two steps from what was
//  proven for it, as the login after an application does.
//

//  ENiGMA½
const configModule = require('./config.js');
const Log = require('./logger.js');
const UserProps = require('./user_property.js');
const WalletProof = require('./wallet_proof.js');
const { EthRpc, isAllowedRpcUrl } = require('./eth_rpc.js');
const { TokenChallenges } = require('./token_challenge.js');
const WalletSshKey = require('./wallet_ssh_key.js');
const TokenTiers = require('./token_tiers.js');
const PrivateAccess = require('./private_access.js');
const { getBaseUrl } = require('./web_util.js');
const { Errors, ErrorReasons } = require('./enig_error.js');

//  deps
const _ = require('lodash');

exports.isEnabled = isEnabled;
exports.getConfigProblem = getConfigProblem;
exports.getIssuer = getIssuer;
exports.isTokenIssuer = isTokenIssuer;
exports.isExempt = isExempt;
exports.mustProve = mustProve;
exports.stepsFor = stepsFor;
exports.isProofPending = isProofPending;
exports.isUnfinished = isUnfinished;
exports.isGated = isGated;
exports.isProofFirst = isProofFirst;
exports.isLoginForm = isLoginForm;
exports.needsIdentityProof = needsIdentityProof;
exports.walletOnFileFor = walletOnFileFor;
exports.identify = identify;
exports.getIdentified = getIdentified;
exports.signedBeforeLogin = signedBeforeLogin;
exports.noteApplication = noteApplication;
exports.mayUsePassword = mayUsePassword;
exports.needsApplicationProof = needsApplicationProof;
exports.beginProof = beginProof;
exports.getProof = getProof;
exports.endProof = endProof;
exports.refuseConnection = refuseConnection;
exports.getLink = getLink;
exports.clearLink = clearLink;
exports.startChallenge = startChallenge;
exports.walletProven = walletProven;
exports.getProvenWallet = getProvenWallet;
exports.verifyHolding = verifyHolding;
exports.beginApplication = beginApplication;
exports.endApplication = endApplication;
exports.finishLogin = finishLogin;
exports.commitHolding = commitHolding;
exports.watchSession = watchSession;
exports.parseTokenId = parseTokenId;

const WebPath = '/_enig/token';
exports.WebPath = WebPath;

const Steps = { Wallet: 'wallet', Token: 'token' };
exports.Steps = Steps;

const ProofMenu = 'loginTokenProof';
exports.ProofMenu = ProofMenu;

//  Where a caller with a proof still to come may go besides the proof screen:
//  the screens that say goodbye
const UngatedMenus = [ProofMenu, 'logoff', 'idleLogoff', 'timeUpLogoff'];

//  How long a wallet proven on a connection counts there: the time a new user
//  has to fill in the application
const ProvenForMs = 30 * 60 * 1000;

//  How long an answer from the chain counts for the login it was for
const HoldingForMs = 10 * 60 * 1000;

//  A session goes on when the node does not answer a recheck, but it is asked
//  again soon rather than at the next regular one
const RecheckRetryMs = 60 * 1000;

const challenges = new TokenChallenges();
exports.challenges = challenges;

//
//  Per connection: { purpose, wanted, wallet, provenAt, userId, tokenId,
//  holding, watch, identified, applied }. Off the client object, so it never
//  ends up in a log line or an event with it.
//
const proofs = new WeakMap();

const log = () => Log.log;

//  Read at each use: config.js replaces |get| when the config is created, and
//  the config itself on a hot reload
const settings = () => _.get(configModule.get(), 'users.tokenLogin') || {};

//  Anything but a plain "off" is on: a typo must not open the board
function isEnabled() {
    return !!settings().enabled;
}

const isValidChainId = id => Number.isSafeInteger(id) && id > 0;

//  Why nobody can prove anything on this board, or null when all is set up
function getConfigProblem() {
    const { chainId, contract, rpcUrls, delegateRegistry } = settings();
    if (!isValidChainId(chainId)) {
        return 'users.tokenLogin.chainId is not a chain ID';
    }
    if (!WalletProof.isAddress(contract)) {
        return 'users.tokenLogin.contract is not a contract address';
    }
    if (!Array.isArray(rpcUrls) || 0 === rpcUrls.length) {
        return 'users.tokenLogin.rpcUrls names no Ethereum node';
    }
    if (!rpcUrls.every(isAllowedRpcUrl)) {
        return 'users.tokenLogin.rpcUrls has an entry that is not an https URL';
    }
    if (delegateRegistry && !WalletProof.isAddress(delegateRegistry)) {
        return 'users.tokenLogin.delegateRegistry is not a contract address';
    }

    const web = _.get(configModule.get(), 'contentServers.web');
    if (!_.get(web, 'http.enabled') && !_.get(web, 'https.enabled')) {
        return 'the web server (contentServers.web) is not enabled';
    }
    let base;
    try {
        base = new URL(getBaseUrl(configModule.get()));
    } catch (e) {
        return 'the web server has no valid public address';
    }
    //  over plain http, anyone on the way could change what gets signed
    if (
        'https:' !== base.protocol &&
        !['localhost', '127.0.0.1', '[::1]'].includes(base.hostname)
    ) {
        return 'the public address of the web server is not https';
    }
    return null;
}

//  The collection as an identity issuer (a CAIP-19 asset type)
function getIssuer() {
    const { chainId, contract } = settings();
    return `eip155:${chainId}/erc721:${String(contract).toLowerCase()}`;
}

function isTokenIssuer(issuer) {
    return /^eip155:\d+\/erc721:0x[0-9a-f]{40}$/.test(issuer);
}

function isExempt(user) {
    const { exemptGroups } = settings();
    if (!Array.isArray(exemptGroups)) {
        return false;
    }
    return (
        exemptGroups.some(group => (user.groups || []).includes(group)) ||
        //  the first account is the board's sysop, whatever its groups say
        (1 === user.userId && exemptGroups.includes('sysops'))
    );
}

//  Does |user| (its userId and groups) have to prove a token to log in?
function mustProve(user) {
    return isEnabled() && !isExempt(user);
}

//  The steps this adds to |user|'s login
function stepsFor(user) {
    return mustProve(user) ? [Steps.Wallet, Steps.Token] : [];
}

function isProofPending(user) {
    const steps = _.get(user, 'pendingSteps');
    return (
        !!steps &&
        true !== user.authenticated &&
        (steps.has(Steps.Wallet) || steps.has(Steps.Token))
    );
}

//
//  Is |user| somebody who has yet to complete a login that takes a token? They
//  may have no more than a password, so they are not the user to anyone: not
//  to keep the user out, nor to be sent what is meant for the user.
//
function isUnfinished(user) {
    return !!user && true !== user.authenticated && mustProve(user);
}

//  May |client| not go to the menu |name| yet? See MenuStack.goto()
function isGated(client, name) {
    return isProofPending(client.user) && !UngatedMenus.includes(name);
}

const userDb = () => require('./database.js').dbs.user;

//  The token before the password? As for |enabled|, anything but a plain
//  "off" is on: a typo must not bring the password prompt back.
function isProofFirst() {
    return isEnabled() && !!settings().proofFirst;
}

const LoginAction = '@systemMethod:login';

//  Does a menu (its config) take a username and password? It does if anything
//  in it submits to the login method, whatever the menu is called.
function isLoginForm(menuConfig) {
    const has = value =>
        LoginAction === value ||
        (_.isObject(value) && Object.values(value).some(inner => has(inner)));
    return has(_.get(menuConfig, 'form')) || has(_.get(menuConfig, 'submit'));
}

const sameName = (a, b) =>
    _.isString(a) && _.isString(b) && a.toLowerCase() === b.toLowerCase();

//
//  The account a token shown on |client|'s connection led to, while that
//  proof lasts: { userId, username, tokenId }, or null.
//
function getIdentified(client) {
    const proof = proofs.get(client);
    return proof && proof.identified && isProvenNow(proof) ? proof.identified : null;
}

//
//  users.tokenLogin.proofFirst: does |client| have to show a token before
//  the menu with |menuConfig|, a login form? Not somebody who is logged in,
//  or half way: what they still need is asked by the gate (isGated()).
//
function needsIdentityProof(client, menuConfig) {
    return (
        isProofFirst() &&
        isLoginForm(menuConfig) &&
        !(_.get(client, 'user.userId', 0) > 0) &&
        !getIdentified(client)
    );
}

//
//  An account was just made on |client|'s connection, with the password its
//  maker chose: that one may log in to it there (see mayUsePassword()). This
//  is how the first account of a board, which has no token to show, gets in.
//
function noteApplication(client, newUser) {
    const proof = proofs.get(client) || { userId: 0 };
    proof.applied = { userId: newUser.userId, username: newUser.username };
    proofs.set(client, proof);
}

//
//  users.tokenLogin.proofFirst: may a password be looked at for |username|
//  on |client|'s connection? Only for the account a token shown there led
//  to, or one made there. Asked before the password is checked, so that
//  nobody without a token gets an answer about any password, or locks an
//  account with wrong ones. On the private SSH listener any may be: see
//  core/private_access.js.
//
function mayUsePassword(client, username) {
    if (!isProofFirst() || PrivateAccess.isPrivate(client)) {
        return true;
    }
    const proof = proofs.get(client);
    const identified = getIdentified(client);
    return (
        (!!identified && sameName(identified.username, username)) ||
        (!!proof && !!proof.applied && sameName(proof.applied.username, username))
    );
}

//
//  Does |client| have to show a token before filling in an application? Not
//  on a board with no accounts: the first one is the sysop's, and there may
//  be no token to show yet.
//
function needsApplicationProof(client) {
    if (!isEnabled()) {
        return false;
    }
    const proof = proofs.get(client);
    if (proof && 'apply' === proof.purpose && proof.holding && isProvenNow(proof)) {
        return false;
    }
    try {
        return !!userDb().prepare('SELECT 1 FROM user LIMIT 1;').get();
    } catch (e) {
        return true;
    }
}

const isProvenNow = proof => !!proof.wallet && Date.now() - proof.provenAt < ProvenForMs;

//
//  Remember what |client| is to prove, and the menu they go on to afterwards
//  (|wanted|: { name, options } for MenuStack.goto()). A wallet proven on this
//  connection for the same account and purpose is kept; so is the one a new
//  user applied with, for the login that follows.
//
function beginProof(client, purpose, wanted) {
    const before = proofs.get(client) || {};
    const userId = _.get(client, 'user.userId', 0);
    const identified = isProvenNow(before) ? before.identified : null;
    const keep =
        'change' !== purpose &&
        ((before.userId === userId &&
            (before.purpose === purpose ||
                ('apply' === before.purpose && 'login' === purpose))) ||
            //  a token shown before any account was named: it counts for the
            //  login of the account it led to, and for an application if it
            //  led to none
            ('identify' === before.purpose &&
                (('login' === purpose && !!identified && identified.userId === userId) ||
                    ('apply' === purpose &&
                        !before.identified &&
                        0 === userId &&
                        0 === before.userId))));

    //  what a login is held to: see commitHolding()
    let walletOnFile;
    try {
        walletOnFile = 'login' === purpose ? getLink(userId).wallet : null;
    } catch (err) {
        client.log.warn({ error: err.message }, 'Login wallet could not be read');
    }

    //  an SSH key the wallet approved, which this login was made with
    const walletKey = 'login' === purpose ? _.get(client, 'user.walletKey') : null;
    proofs.set(client, {
        walletOnFile,
        purpose,
        wanted,
        userId,
        wallet: walletKey ? walletKey.wallet : keep ? before.wallet : null,
        provenAt: walletKey ? Date.now() : keep ? before.provenAt : 0,
        tokenId: keep ? before.tokenId : null,
        rememberKey: keep ? before.rememberKey : null,
        holding: null,
        watch: before.watch,
        identified: keep && 'identify' === purpose ? before.identified || null : null,
        //  the wallet signed on this connection, when a token was shown
        //  before the login: the login is one made with the wallet then,
        //  and says so (see signedBeforeLogin())
        signedBefore:
            keep && 'identify' === before.purpose && 'login' === purpose
                ? !!before.signed
                : false,
        applied: before.applied,
    });
}

function getProof(client) {
    return proofs.get(client);
}

//  Give up on what |client| was proving
function endProof(client) {
    challenges.cancel(client);
    const proof = proofs.get(client);
    if (proof) {
        proofs.set(client, { userId: 0, watch: proof.watch, applied: proof.applied });
    }
}

//  The proof screen cannot be shown: nobody gets past it that way
function refuseConnection(client, err) {
    client.log.error(
        { error: err.message, menuName: ProofMenu },
        'Token login screen could not be shown; ending the connection'
    );
    client.term.write('\nThis board cannot check your token right now. Goodbye!\n');
    return client.end();
}

//  What an account is linked to: { wallet, tokenId }, each null if there is none
function getLink(userId) {
    const db = userDb();
    const wallet = db
        .prepare(
            `SELECT prop_value FROM user_property WHERE user_id = ? AND prop_name = ?;`
        )
        .get(userId, UserProps.TokenLoginWallet);
    const identity = db
        .prepare(
            `SELECT subject FROM user_external_identity WHERE user_id = ? AND issuer = ?;`
        )
        .get(userId, getIssuer());
    return {
        wallet: (wallet && wallet.prop_value) || null,
        tokenId: identity ? identity.subject : null,
    };
}

//
//  Forget an account's wallet and tokens, for a sysop: the next login links
//  again. cb(err, wasLinked)
//
function clearLink(userId, cb) {
    const db = userDb();
    let changes = 0;
    try {
        db.transaction(() => {
            changes += db
                .prepare(
                    `DELETE FROM user_external_identity
                    WHERE user_id = ? AND issuer LIKE 'eip155:%/erc721:%';`
                )
                .run(userId).changes;
            changes += db
                .prepare(`DELETE FROM user_property WHERE user_id = ? AND prop_name = ?;`)
                .run(userId, UserProps.TokenLoginWallet).changes;
            WalletSshKey.forget(userId);
        })();
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    return cb(null, changes > 0);
}

//  A token number as typed, to the form it is stored and compared in; or null
function parseTokenId(text) {
    const digits = String(text).trim().replace(/^#/, '');
    if (!/^\d{1,78}$/.test(digits)) {
        return null;
    }
    const n = BigInt(digits);
    return n < 1n << 256n ? n.toString() : null;
}

let sharedRpc;
let sharedRpcKey;

//  Kept while the settings stay the same, for what it knows about its nodes
function getRpc() {
    const { rpcUrls, chainId, delegateRegistry } = settings();
    const key = JSON.stringify([rpcUrls, chainId, delegateRegistry]);
    if (!sharedRpc || sharedRpcKey !== key) {
        sharedRpc = new EthRpc({ urls: rpcUrls, chainId, delegateRegistry });
        sharedRpcKey = key;
    }
    return sharedRpc;
}

//  cb(err, holds): does |wallet| hold |tokenId| now? Never "yes" on an error
function checkHolding(wallet, tokenId, cb) {
    const problem = getConfigProblem();
    if (problem) {
        return cb(Errors.MissingConfig(problem));
    }
    return getRpc().holdsToken(wallet, settings().contract, tokenId, (err, holds) =>
        err ? cb(err) : cb(null, true === holds)
    );
}

//  The account |tokenId| is linked to, or null
function getHolder(tokenId) {
    const row = userDb()
        .prepare(
            `SELECT user_id FROM user_external_identity
            WHERE issuer = ? AND subject = ?;`
        )
        .get(getIssuer(), tokenId);
    return row ? row.user_id : null;
}

const takenError = tokenId =>
    Errors.Duplicate(`Token #${tokenId} already belongs to another account`);

//
//  May |userId| have |tokenId|? Not while another account has it and that
//  account's wallet still holds it. Once it does not (the token was sold),
//  the link is a leftover. cb(err) refuses; otherwise cb(null, displaces),
//  the account with the leftover link, or null.
//
function checkNotTaken(userId, tokenId, cb) {
    let holder;
    let wallet;
    try {
        holder = getHolder(tokenId);
        wallet = null === holder ? null : getLink(holder).wallet;
    } catch (err) {
        return cb(Errors.General(err.message));
    }
    if (null === holder || holder === userId) {
        return cb(null, null);
    }
    if (!wallet) {
        return cb(null, holder);
    }
    checkHolding(wallet, tokenId, (err, holds) => {
        if (err) {
            return cb(err);
        }
        return holds ? cb(takenError(tokenId)) : cb(null, holder);
    });
}

//
//  Link |userId| to |wallet| and |tokenId|, in place of any link of either.
//  |displaces| is the only other account that may lose the token by it: if
//  another got it since checkNotTaken(), this throws.
//
function persistLink(userId, { wallet, tokenId, displaces }) {
    const db = userDb();
    const { getISOTimestampString } = require('./database.js');
    const issuer = getIssuer();
    db.transaction(() => {
        const holder = getHolder(tokenId);
        if (null !== holder && holder !== userId && holder !== displaces) {
            throw takenError(tokenId);
        }
        db.prepare(
            `DELETE FROM user_external_identity
            WHERE issuer = ? AND (subject = ? OR user_id = ?);`
        ).run(issuer, tokenId, userId);
        db.prepare(
            `INSERT INTO user_external_identity
                (issuer, subject, user_id, assurance, linked_at)
            VALUES (?, ?, ?, ?, ?);`
        ).run(issuer, tokenId, userId, 'holder', getISOTimestampString());
        db.prepare(
            `REPLACE INTO user_property (user_id, prop_name, prop_value)
            VALUES (?, ?, ?);`
        ).run(userId, UserProps.TokenLoginWallet, wallet);
        //  what another wallet approved ends with it, for good
        db.prepare(
            `DELETE FROM user_wallet_ssh_key
            WHERE user_id = ? AND wallet <> ? COLLATE NOCASE;`
        ).run(userId, wallet);
    }).immediate();
}

//
//  A challenge for what |client| has to prove. For a login of an account that
//  has a login wallet only that wallet is accepted, and whether it holds the
//  token is looked at afterwards; otherwise any wallet that holds |tokenId|.
//
function startChallenge(client, { wallet, tokenId, rememberKey }) {
    const config = configModule.get();
    const base = new URL(getBaseUrl(config));
    const { purpose } = proofs.get(client);
    return challenges.create(client, {
        purpose: 'login' === purpose && !wallet ? 'link' : purpose,
        wallet,
        tokenId,
        rememberKey,
        chainId: settings().chainId,
        site: { domain: base.host, uri: `${base.origin}${WebPath}` },
        details: {
            boardName: _.get(config, 'general.boardName', 'this board'),
            username: client.user.username,
            node: client.node,
            extra: rememberKey
                ? `Also let the SSH key ${WalletSshKey.fingerprintOf(rememberKey)} ` +
                  `log in to the account without this wallet, for ` +
                  `${WalletSshKey.rememberDays()} days.`
                : null,
        },
        verifyContractSignature: (address, hash, signature, cb) =>
            getRpc().isValidContractSignature(address, hash, signature, cb),
        checkWallet: (address, cb) => {
            if (wallet) {
                return cb(null);
            }
            return checkHolding(address, tokenId, (err, holds) => {
                if (err) {
                    return cb(
                        Errors.General(
                            'The chain could not be reached to check the token: try again'
                        )
                    );
                }
                if (!holds) {
                    return cb(
                        Errors.AccessDenied(`This wallet does not hold token #${tokenId}`)
                    );
                }
                //  whose token it is, is what this is to find out: identify()
                if ('identify' === purpose) {
                    return cb(null);
                }
                return checkNotTaken(client.user.userId, tokenId, takenErr =>
                    cb(takenErr)
                );
            });
        },
    });
}

//
//  The terminal has confirmed |challenge|: its wallet is proven on this
//  connection, for the account the connection had then.
//
function walletProven(client, challenge) {
    const proof = proofs.get(client);
    if (!proof || proof.userId !== client.user.userId) {
        return false;
    }
    proof.wallet = challenge.signedBy;
    proof.provenAt = Date.now();
    proof.signed = true;
    proof.tokenId = challenge.tokenId || null;
    proof.rememberKey = challenge.rememberKey || null;
    client.log.info(
        { username: client.user.username, wallet: proof.wallet, purpose: proof.purpose },
        'Wallet proven'
    );
    return true;
}

//
//  users.tokenLogin.proofFirst: did the wallet sign on |client|'s connection
//  for the token shown before this login? Then this is a login with the
//  wallet, though the proof screen of the login itself asks for no signature.
//
function signedBeforeLogin(client) {
    const proof = proofs.get(client);
    return !!proof && 'login' === proof.purpose && true === proof.signedBefore;
}

//  The wallet proven on |client|'s connection for the account it has now
function getProvenWallet(client) {
    const proof = proofs.get(client);
    return proof && proof.userId === client.user.userId && isProvenNow(proof)
        ? proof.wallet
        : null;
}

//
//  Does the wallet proven on this connection hold |tokenId| now, and may the
//  account have it? cb(err) when not. Nothing is linked yet: that waits until
//  the login is complete, a one-time password included (commitHolding()).
//  Otherwise whoever has just the password of an account without a wallet
//  could put theirs on it, and keep its owner out.
//
function verifyHolding(client, tokenId, cb) {
    const proof = proofs.get(client);
    const userId = client.user.userId;
    if (!proof || !isProvenNow(proof) || proof.userId !== userId) {
        return cb(Errors.AccessDenied('No wallet is proven on this connection'));
    }
    const { wallet } = proof;

    //  still the same connection, account and proof after an answer?
    const isStale = () =>
        client.clientEnded ||
        proofs.get(client) !== proof ||
        client.user.userId !== userId ||
        proof.wallet !== wallet;
    const stale = () =>
        Errors.General('The connection ended during login', ErrorReasons.ClientEnded);

    checkHolding(wallet, tokenId, (err, holds) => {
        if (isStale()) {
            return cb(stale());
        }
        if (err) {
            return cb(err);
        }
        if (!holds) {
            return cb(
                Errors.AccessDenied(
                    `Your wallet does not hold token #${tokenId}`,
                    ErrorReasons.DoesNotExist
                )
            );
        }
        checkNotTaken(userId, tokenId, (takenErr, displaces) => {
            if (isStale()) {
                return cb(stale());
            }
            if (takenErr) {
                return cb(takenErr);
            }
            proof.holding = { userId, wallet, tokenId, displaces, at: Date.now() };
            return cb(null);
        });
    });
}

//  The login wallet of the account |tokenId| is linked to, or null
function walletOnFileFor(tokenId) {
    try {
        const holder = getHolder(tokenId);
        return null === holder ? null : getLink(holder).wallet;
    } catch (err) {
        return null;
    }
}

//
//  The account that logs in with |wallet|: { userId, username }, or null. A
//  wallet with tokens for several accounts names the one |tokenId| is linked
//  to; if it is linked to none of them, there is no telling, and this throws.
//
function findAccount(wallet, tokenId) {
    const accounts = userDb()
        .prepare(
            `SELECT u.id AS userId, u.user_name AS username
            FROM user_property p JOIN user u ON u.id = p.user_id
            WHERE p.prop_name = ? AND p.prop_value = ? COLLATE NOCASE
            ORDER BY u.id;`
        )
        .all(UserProps.TokenLoginWallet, wallet);
    if (accounts.length <= 1) {
        return accounts[0] || null;
    }
    const holder = getHolder(tokenId);
    const linked = accounts.find(account => account.userId === holder);
    if (!linked) {
        throw Errors.AccessDenied(
            'This wallet logs in to more than one account: give the token of the one you want',
            ErrorReasons.DoesNotExist
        );
    }
    return linked;
}

//
//  users.tokenLogin.proofFirst: whose is the token shown on this connection?
//  The wallet proven there has to hold |tokenId| now; the account is the one
//  that logs in with that wallet. cb(err), or cb(null, account) with
//  { userId, username, tokenId }, or cb(null, null): a holder with no account
//  yet, who may apply for one with what is proven here.
//
function identify(client, tokenId, cb) {
    const proof = proofs.get(client);
    const userId = _.get(client, 'user.userId', 0);
    if (
        !proof ||
        'identify' !== proof.purpose ||
        !isProvenNow(proof) ||
        proof.userId !== userId
    ) {
        return cb(Errors.AccessDenied('No wallet is proven on this connection'));
    }
    const { wallet } = proof;
    proof.identified = null;

    const isStale = () =>
        client.clientEnded ||
        proofs.get(client) !== proof ||
        _.get(client, 'user.userId', 0) !== userId ||
        proof.wallet !== wallet;
    const stale = () =>
        Errors.General('The connection ended during login', ErrorReasons.ClientEnded);

    checkHolding(wallet, tokenId, (err, holds) => {
        if (isStale()) {
            return cb(stale());
        }
        if (err) {
            return cb(err);
        }
        if (!holds) {
            return cb(
                Errors.AccessDenied(
                    `Your wallet does not hold token #${tokenId}`,
                    ErrorReasons.DoesNotExist
                )
            );
        }

        let account;
        try {
            account = findAccount(wallet, tokenId);
        } catch (findErr) {
            return cb(findErr.reasonCode ? findErr : Errors.General(findErr.message));
        }
        proof.tokenId = tokenId;
        if (!account) {
            return cb(null, null);
        }

        //  not while another account has it, and that one's wallet holds it too
        checkNotTaken(account.userId, tokenId, takenErr => {
            if (isStale()) {
                return cb(stale());
            }
            if (takenErr) {
                return cb(takenErr);
            }
            proof.identified = {
                userId: account.userId,
                username: account.username,
                tokenId,
            };
            client.log.info(
                { username: account.username, wallet, tokenId },
                'Token shown before login: account found'
            );
            return cb(null, proof.identified);
        });
    });
}

//  Is |client|'s user logged in on another connection? See userLogin(), which
//  asks at the password, when others may not have completed theirs yet
function isLoggedInElsewhere(client) {
    const { clientConnections } = require('./client_connections.js');
    return clientConnections.some(
        cc =>
            cc !== client &&
            cc.user.userId === client.user.userId &&
            !isUnfinished(cc.user)
    );
}

const alreadyLoggedIn = user =>
    Errors.BadLogin(
        `User ${user.username} already logged in.`,
        ErrorReasons.AlreadyLoggedIn
    );

//
//  What was verified on |client|'s connection takes effect, everything else a
//  login needs being done: the account is linked to the wallet and token,
//  unless it is already, and the token is watched from here on. Returns an
//  error, or null.
//
//  After an error nothing proven so far counts any more. The caller may be
//  sent back to the proof screen (from a one-time password), which would
//  otherwise take the same wallet again, by what is on file by then.
//
function commitHolding(client) {
    const err = takeHolding(client);
    const proof = proofs.get(client);
    if (err && proof) {
        Object.assign(proof, {
            wallet: null,
            provenAt: 0,
            holding: null,
            rememberKey: null,
        });
    }
    return err;
}

function takeHolding(client) {
    const { user } = client;
    const proof = proofs.get(client);
    const holding = proof && proof.holding;
    if (
        !holding ||
        holding.userId !== user.userId ||
        Date.now() - holding.at >= HoldingForMs
    ) {
        return Errors.AccessDenied('Token login requires a proof of the token');
    }

    try {
        const link = getLink(user.userId);
        const isSameWallet = WalletProof.isSameAddress(link.wallet, holding.wallet);
        if ('login' === proof.purpose) {
            //
            //  A login never changes the wallet of an account that has one.
            //  The challenge took no other, but the account may have got its
            //  first one since, from another connection.
            //
            if (link.wallet && !isSameWallet) {
                return Errors.AccessDenied('Not the wallet of this account');
            }
            //
            //  Nor does it bring one back: a sysop who has cleared it since
            //  (a stolen wallet, say) meant this one too.
            //
            if (null !== proof.walletOnFile && !link.wallet) {
                return Errors.AccessDenied('The wallet of this account was removed');
            }
            //  the same for an SSH key it approved, and this login was made with
            if (
                user.walletKey &&
                !WalletSshKey.isApproved(
                    user.userId,
                    holding.wallet,
                    user.walletKey.fingerprint
                )
            ) {
                return Errors.AccessDenied('The SSH key is not approved any more');
            }
            //  one session at a time: the first to complete a login has it
            if (isLoggedInElsewhere(client)) {
                return alreadyLoggedIn(user);
            }
        }
        if (!isSameWallet || link.tokenId !== holding.tokenId) {
            persistLink(user.userId, holding);
            user.properties[UserProps.TokenLoginWallet] = holding.wallet;
            client.log.info(
                {
                    username: user.username,
                    wallet: holding.wallet,
                    tokenId: holding.tokenId,
                },
                'Account linked to wallet and token'
            );
        }
        if (proof.rememberKey) {
            WalletSshKey.remember(user.userId, holding.wallet, proof.rememberKey);
            client.log.info(
                {
                    username: user.username,
                    fingerprint: WalletSshKey.fingerprintOf(proof.rememberKey),
                },
                'SSH key approved by the login wallet'
            );
            proof.rememberKey = null;
        }
    } catch (err) {
        return err.reasonCode || err.reason ? err : Errors.General(err.message);
    }

    proof.holding = null;
    watchSession(client, holding);
    //  a login that did not go through finishLogin() (a one-time code last,
    //  say), or another wallet: the tier now rather than at the first check
    if (TokenTiers.isEnabled() && !TokenTiers.hasTierFor(client, holding.wallet)) {
        refreshTier(client, holding.wallet, () => {});
    }
    return null;
}

//  Tokens an account is being made for right now, and by whom
const applying = new Map(); //  token id -> client

//
//  |client| has sent in the application form: may an account be made for the
//  token shown before it? cb(err) refuses. If not, the token is kept from
//  other applications until endApplication(), so there is never an account
//  made that then turns out to have no token.
//
function beginApplication(client, cb) {
    if (!needsApplicationProof(client) && !_.get(proofs.get(client), 'holding')) {
        return cb(null); //  not in use, or the first account
    }
    const proof = proofs.get(client);
    const holding = proof && proof.holding;
    if (needsApplicationProof(client)) {
        return cb(Errors.AccessDenied('An application requires a proof of the token'));
    }
    const other = applying.get(holding.tokenId);
    if (other && !other.clientEnded) {
        return cb(takenError(holding.tokenId));
    }

    //  filling in the form can take a while: asked again
    const { wallet, tokenId } = holding;
    applying.set(tokenId, client);
    return verifyHolding(client, tokenId, err => {
        if (err || !WalletProof.isSameAddress(proof.wallet, wallet)) {
            applying.delete(tokenId);
            return cb(err || Errors.AccessDenied('Not the wallet shown before'));
        }
        proof.applyingFor = tokenId;
        return cb(null);
    });
}

//
//  The application has become |newUser|, or nothing (null) if the account
//  could not be made. Links the account; the login that follows on this
//  connection finds its wallet proven. One application per proof. Returns an
//  error, or null.
//
function endApplication(client, newUser) {
    const proof = proofs.get(client);
    if (!proof || !proof.applyingFor) {
        return null;
    }
    applying.delete(proof.applyingFor);
    proof.applyingFor = null;
    if (!newUser) {
        return null;
    }

    const { holding } = proof;
    proof.holding = null;
    try {
        persistLink(newUser.userId, holding);
    } catch (err) {
        return err;
    }
    newUser.properties[UserProps.TokenLoginWallet] = holding.wallet;
    proof.userId = newUser.userId;
    return null;
}

//
//  Both steps are done: the login goes on, or completes if nothing else is
//  pending. Nothing is taken from the caller: what was verified on this
//  connection, for the account now logging in, is looked up here.
//
function finishLogin(client, cb) {
    const { completeLogin } = require('./user_login.js');
    const User = require('./user.js');
    const user = client.user;
    const proof = proofs.get(client);

    const isAwaiting = () =>
        proofs.get(client) === proof &&
        !!_.get(proof, 'holding') &&
        proof.holding.userId === user.userId &&
        User.AuthFactors.Factor1 === user.authFactor &&
        isProofPending(user);
    const notAwaiting = () =>
        Errors.AccessDenied('Token login requires a proof of the token');

    if (!isAwaiting()) {
        return cb(notAwaiting());
    }

    //
    //  The account as it is now: a sysop may have disabled it, or wrong
    //  passwords locked it, while the wallet was signing.
    //
    const fresh = User.refreshLockProperties(user.userId, user.properties);
    const statusErr =
        fresh instanceof Error ? fresh : User.accountStatusError(user.properties);
    if (statusErr) {
        return cb(statusErr);
    }

    if (isLoggedInElsewhere(client)) {
        return cb(alreadyLoggedIn(user));
    }

    const isTokenStep = step => [Steps.Wallet, Steps.Token].includes(step);
    if (![...user.pendingSteps].every(isTokenStep)) {
        user.pendingSteps.delete(Steps.Wallet);
        user.pendingSteps.delete(Steps.Token);
        return cb(null);
    }

    return user.clearFailedLogins(err => {
        if (err) {
            client.log.warn({ error: err.message }, 'Failed to unlock account');
        }
        if (!isAwaiting()) {
            return cb(notAwaiting());
        }
        //  the caller's tier, if tiers are set up: before the menus, which it opens
        return refreshTier(client, proof.holding.wallet, () => {
            if (!isAwaiting()) {
                return cb(notAwaiting());
            }
            const commitErr = commitHolding(client);
            if (commitErr) {
                return cb(commitErr);
            }
            user.pendingSteps.clear();
            user.authFactor = User.AuthFactors.Factor2;
            user.authenticated = true;
            return completeLogin(client, cb);
        });
    });
}

//
//  Works out the caller's tier (users.tokenLogin.tiers) and keeps it with the
//  session; then cb(). Not being able to is no reason to stop a login: the
//  caller gets the areas that need no tier, or keeps the tier they had.
//
function refreshTier(client, wallet, cb) {
    if (!TokenTiers.isEnabled()) {
        return cb();
    }
    TokenTiers.refresh(
        client,
        { rpc: getRpc(), contract: settings().contract, wallet },
        (err, tier) => {
            if (err) {
                client.log.warn(
                    { error: err.message },
                    'Token tier could not be worked out'
                );
            } else {
                client.log.debug({ tier }, 'Token tier of the caller');
            }
            return cb();
        }
    );
}

//
//  From here on, and as long as the session lasts, |holding|'s wallet has to
//  hold the token: asked every users.tokenLogin.recheckMinutes. A caller whose
//  token has gone is told and hung up on. No answer is not a "no".
//
function watchSession(client, holding) {
    const proof = proofs.get(client);
    if (proof.watch) {
        clearTimeout(proof.watch.timer);
    } else {
        client.once('end', () => {
            const current = proofs.get(client);
            if (current && current.watch) {
                clearTimeout(current.watch.timer);
            }
        });
    }
    const watch = { holding, timer: null };
    proof.watch = watch;

    const isOver = () =>
        client.clientEnded ||
        _.get(proofs.get(client), 'watch') !== watch ||
        client.user.userId !== holding.userId;

    const schedule = ms => {
        watch.timer = setTimeout(recheck, ms);
        watch.timer.unref();
    };
    const regularMs = () => {
        const minutes = settings().recheckMinutes;
        return (Number.isFinite(minutes) && minutes >= 1 ? minutes : 15) * 60 * 1000;
    };

    const recheck = () => {
        if (isOver()) {
            return;
        }
        if (!mustProve(client.user)) {
            return schedule(regularMs());
        }
        checkHolding(holding.wallet, holding.tokenId, (err, holds) => {
            if (isOver()) {
                return;
            }
            if (err) {
                client.log.warn(
                    { error: err.message },
                    'Token could not be checked during a session; asking again'
                );
                return schedule(Math.min(RecheckRetryMs, regularMs()));
            }
            if (holds) {
                return refreshTier(client, holding.wallet, () => {
                    if (!isOver()) {
                        schedule(regularMs());
                    }
                });
            }
            client.log.info(
                { username: client.user.username, tokenId: holding.tokenId },
                'Token has left the wallet of a caller; ending the session'
            );
            client.term.write(
                `\nToken #${holding.tokenId} is not in your wallet any more. Goodbye!\n`
            );
            return client.end();
        });
    };
    watch.recheck = recheck; //  for tests
    return schedule(regularMs());
}

//  At startup: say in the log what would keep everyone out
exports.logConfigProblem = () => {
    const problem = isEnabled() && getConfigProblem();
    if (problem) {
        log().error(
            { problem },
            'Token login is enabled but not set up: only exempt groups can log in'
        );
    }
    const tierProblem = isEnabled() && TokenTiers.getConfigProblem();
    if (tierProblem) {
        log().error(
            { problem: tierProblem },
            'Token tiers are not set up: no caller gets a tier'
        );
    }
};
