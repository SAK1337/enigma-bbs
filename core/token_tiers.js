/* jslint node: true */
'use strict';

//
//  Token tiers (users.tokenLogin.tiers): with token login, the collection's
//  contract can also tell each token's tier, a number from a view such as
//  levelOf(uint256). A caller's tier is the lowest tier among all the tokens
//  their wallet holds, itself or through delegate.xyz: lower is rarer. The
//  TK[n] ACS check passes for a tier of n or lower, so an area guarded with
//  TK[2] is open to holders of tier 0, 1 and 2.
//
//  The tier is worked out when a login completes and again at every recheck
//  of the session (users.tokenLogin.recheckMinutes). It is kept with the
//  session only: without one (NNTP, the REST API) TK never passes.
//
//  A token's tier is read once and kept: tiers are taken to be fixed once the
//  view answers. Until it does (it reverts, say, before a reveal) the token
//  has no tier, and a caller whose tokens all have none has no tier either.
//

//  ENiGMA½
const configModule = require('./config.js');
const { Errors } = require('./enig_error.js');
const { Reverted, uintWord } = require('./eth_rpc.js');

//  deps
const _ = require('lodash');
const { keccak_256 } = require('@noble/hashes/sha3');

exports.isEnabled = isEnabled;
exports.getConfigProblem = getConfigProblem;
exports.tierOf = tierOf;
exports.hasTierFor = hasTierFor;
exports.refresh = refresh;
exports.lowestTier = lowestTier;
exports.forget = forget;
exports.clearCache = clearCache;

const MaxTokens = 10000; //  tokens in the range: every one is asked its owner
exports.MaxTokens = MaxTokens;
const MaxTier = Number.MAX_SAFE_INTEGER;

const DelegationType = { All: 1, Contract: 2, Erc721: 3 };

const settings = () => _.get(configModule.get(), 'users.tokenLogin.tiers');

//  Tiers set up (whether token login itself is on is not asked here)
function isEnabled() {
    return !!settings() && !getConfigProblem();
}

//  What is wrong with users.tokenLogin.tiers, or null. Not set: nothing.
function getConfigProblem() {
    const tiers = settings();
    if (!tiers) {
        return null;
    }
    if (
        !_.isString(tiers.function) ||
        !/^[A-Za-z_$][A-Za-z0-9_$]*\(uint256\)$/.test(tiers.function)
    ) {
        return 'users.tokenLogin.tiers.function is not a view taking one uint256, such as levelOf(uint256)';
    }
    const { firstTokenId: first, lastTokenId: last } = tiers;
    if (
        !Number.isSafeInteger(first) ||
        !Number.isSafeInteger(last) ||
        first < 0 ||
        last < first
    ) {
        return 'users.tokenLogin.tiers needs firstTokenId and lastTokenId, the first no more than the last';
    }
    if (last - first + 1 > MaxTokens) {
        return `users.tokenLogin.tiers covers more than ${MaxTokens} tokens`;
    }
    return null;
}

const selectorOf = signature =>
    Buffer.from(keccak_256(Buffer.from(signature, 'utf8')))
        .toString('hex')
        .slice(0, 8);

//  ---- the session's tier ---------------------------------------------------

const sessions = new WeakMap(); //  client -> { tier, wallet }

//  The caller's tier: a number, or null for none (or no session)
function tierOf(client) {
    const entry = client && sessions.get(client);
    return entry && Number.isSafeInteger(entry.tier) ? entry.tier : null;
}

//  Was the session's tier worked out for |wallet|?
function hasTierFor(client, wallet) {
    const entry = client && sessions.get(client);
    return !!entry && !!wallet && entry.wallet === wallet.toLowerCase();
}

function forget(client) {
    if (client) {
        sessions.delete(client);
    }
}

//
//  Works out the tier of |wallet| for |client|, and keeps it: cb(err, tier).
//  On an error the tier the session had is kept, except for another wallet.
//
function refresh(client, { rpc, contract, wallet }, cb) {
    if (!isEnabled()) {
        forget(client);
        return cb(null, null);
    }
    lowestTier({ rpc, contract, wallet }, (err, tier) => {
        if (err) {
            const entry = sessions.get(client);
            if (entry && entry.wallet !== wallet.toLowerCase()) {
                forget(client);
            }
            return cb(err, tierOf(client));
        }
        sessions.set(client, { tier, wallet: wallet.toLowerCase() });
        return cb(null, tier);
    });
}

//  ---- the chain -------------------------------------------------------------

//  Tiers read so far: key -> Map(token id -> tier)
const cache = new Map();

function clearCache() {
    cache.clear();
}

const rangeOf = ({ firstTokenId, lastTokenId }) => _.range(firstTokenId, lastTokenId + 1);

//
//  cb(err, tier): the lowest tier among the tokens of the range that |wallet|
//  holds, or null when it holds none with a tier.
//
function lowestTier({ rpc, contract, wallet }, cb) {
    const tiers = settings();
    const problem = getConfigProblem();
    if (!tiers || problem) {
        return cb(Errors.MissingConfig(problem || 'Token tiers are not set up'));
    }
    const me = wallet.toLowerCase();
    const ids = rangeOf(tiers);

    rpc.ownersOf(contract, ids, (err, owners) => {
        if (err) {
            return cb(err);
        }
        rpc.incomingDelegations(me, (delegErr, delegations) => {
            if (delegErr) {
                return cb(delegErr);
            }
            const target = contract.toLowerCase();
            const full = d => /^0{64}$/.test(d.rights); //  no rights named: all of them
            const vaults = new Set(
                delegations
                    .filter(full)
                    .filter(
                        d =>
                            DelegationType.All === d.type ||
                            (DelegationType.Contract === d.type && d.contract === target)
                    )
                    .map(d => d.from)
            );
            const single = new Set(
                delegations
                    .filter(full)
                    .filter(
                        d => DelegationType.Erc721 === d.type && d.contract === target
                    )
                    .map(d => `${d.from}:${d.tokenId}`)
            );
            const held = ids.filter((id, i) => {
                const owner = owners[i];
                return (
                    owner &&
                    (owner === me ||
                        vaults.has(owner) ||
                        single.has(`${owner}:${uintWord(id)}`))
                );
            });
            return tiersOf({ rpc, contract, tiers }, held, (tierErr, found) => {
                if (tierErr) {
                    return cb(tierErr);
                }
                const known = found.filter(t => null !== t);
                return cb(null, known.length ? Math.min(...known) : null);
            });
        });
    });
}

//  cb(err, tiers): the tier of each of |ids|, null where the view has none yet
function tiersOf({ rpc, contract, tiers }, ids, cb) {
    const key = JSON.stringify([rpc.chainId, contract.toLowerCase(), tiers.function]);
    if (!cache.has(key)) {
        cache.set(key, new Map());
    }
    const known = cache.get(key);
    const missing = ids.filter(id => !known.has(id));
    const selector = selectorOf(tiers.function);

    rpc.callMany(
        contract,
        missing.map(id => selector + uintWord(id)),
        (err, results) => {
            if (err) {
                return cb(err);
            }
            for (let i = 0; i < missing.length; ++i) {
                const result = results[i];
                if (Reverted === result || '0x' === result) {
                    continue; //  no tier yet
                }
                if (!/^0x[0-9a-f]{64}$/.test(result)) {
                    return cb(Errors.Invalid('The tier view gave no uint256'));
                }
                const tier = BigInt(result);
                known.set(missing[i], tier > BigInt(MaxTier) ? MaxTier : Number(tier));
            }
            return cb(
                null,
                ids.map(id => (known.has(id) ? known.get(id) : null))
            );
        }
    );
}
