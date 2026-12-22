/* jslint node: true */
'use strict';

//
//  The few things the board asks an Ethereum chain, over JSON-RPC: who owns an
//  ERC-721 token, whether that owner delegated it (delegate.xyz), and whether
//  a smart contract wallet stands by a signature (ERC-1271). For token tiers
//  (see token_tiers.js) also many calls at once, and a wallet's delegations.
//
//  What a node answers decides who holds a token, so:
//
//  - with two or more nodes configured, an answer counts only once two of
//    them agree;
//  - a node on another chain than the configured one is not asked;
//  - no answer is an error, never a "no" (or a "yes").
//

//  ENiGMA½
const { Errors } = require('./enig_error.js');
const Log = require('./logger.js');

//  deps
const http = require('http');
const https = require('https');

exports.EthRpc = EthRpc;
exports.isAllowedRpcUrl = isAllowedRpcUrl;
exports.uintWord = n => uintWord(n);

const DefaultTimeoutMs = 5000;
const BatchSize = 100; //  calls in one JSON-RPC batch; some nodes take no more
const MaxDelegations = 100; //  more than this many for one wallet is refused
const MaxResponseBytes = 64 * 1024;

//  Function selectors: the first four bytes of keccak256 of the signature
const Selectors = {
    ownerOf: '6352211e', //  ownerOf(uint256)
    isValidSignature: '1626ba7e', //  isValidSignature(bytes32,bytes)
    //  checkDelegateForERC721(address to, address from, address contract_,
    //  uint256 tokenId, bytes32 rights): |to| is the delegate, |from| the
    //  vault that issued the delegation (IDelegateRegistry.sol)
    checkDelegateForERC721: 'b9f36874',
    //  getIncomingDelegations(address to): every delegation |to| was given
    getIncomingDelegations: '42f87c25',
};
exports.Selectors = Selectors;

//  ERC-1271: a contract returns this function's own selector for "yes"
const ValidSignatureMagic = '0x' + Selectors.isValidSignature.padEnd(64, '0');

//  What a call gives when the contract itself refused it
const Reverted = 'reverted';
exports.Reverted = Reverted;

const word = hex => hex.replace(/^0x/, '').toLowerCase().padStart(64, '0');
const uintWord = n => word(BigInt(n).toString(16));

function isLoopback(hostname) {
    return ['localhost', '127.0.0.1', '[::1]'].includes(hostname);
}

//  https, or http to this machine (a node of one's own, a test chain)
function isAllowedRpcUrl(url) {
    try {
        const { protocol, hostname } = new URL(url);
        return 'https:' === protocol || ('http:' === protocol && isLoopback(hostname));
    } catch (e) {
        return false;
    }
}

//  A node's URL often carries an API key: only its host is ever logged
function hostOf(url) {
    try {
        return new URL(url).host;
    } catch (e) {
        return 'invalid URL';
    }
}

function EthRpc({ urls, chainId, delegateRegistry, timeoutMs, post }) {
    this.urls = urls;
    this.chainId = chainId;
    this.delegateRegistry = delegateRegistry;
    this.timeoutMs = timeoutMs || DefaultTimeoutMs;
    this.post = post || postJson;
    this.chainChecked = new Set(); //  URLs known to be on |chainId|
}

function postJson(url, body, timeoutMs, cb) {
    let finished = false;
    let req;
    let deadline;
    const done = (err, result) => {
        if (finished) {
            return;
        }
        finished = true;
        clearTimeout(deadline);
        return cb(err, result);
    };

    if (!isAllowedRpcUrl(url)) {
        return done(Errors.Invalid('An Ethereum node URL must use https'));
    }

    const text = JSON.stringify(body);
    const target = new URL(url);
    try {
        req = ('https:' === target.protocol ? https : http).request(
            target,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': Buffer.byteLength(text),
                    Accept: 'application/json',
                },
            },
            res => {
                const chunks = [];
                let size = 0;
                res.on('data', chunk => {
                    size += chunk.length;
                    if (size > MaxResponseBytes) {
                        done(Errors.General('Ethereum node answer is too large'));
                        return req.destroy();
                    }
                    chunks.push(chunk);
                });
                res.on('error', () => done(Errors.General('Ethereum node failed')));
                res.on('end', () => {
                    let parsed;
                    try {
                        parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
                    } catch (e) {
                        return done(
                            Errors.General(
                                `Ethereum node returned no JSON (HTTP ${res.statusCode})`
                            )
                        );
                    }
                    return done(null, parsed);
                });
            }
        );
    } catch (e) {
        return done(Errors.General('Ethereum node request failed'));
    }

    //  for the whole exchange: a node that trickles its answer is cut off too
    deadline = setTimeout(() => {
        done(Errors.Timeout('Ethereum node timed out'));
        req.destroy();
    }, timeoutMs);
    req.on('error', () => done(Errors.General('Ethereum node request failed')));
    return req.end(text);
}

EthRpc.prototype._request = function (url, method, params, cb) {
    this.post(
        url,
        { jsonrpc: '2.0', id: 1, method, params },
        this.timeoutMs,
        (err, response) => {
            if (err) {
                return cb(err);
            }
            if (response && response.error) {
                //  3 is "execution reverted" (geth and those that follow it);
                //  others say so in words only
                if (
                    3 === response.error.code ||
                    /revert/i.test(String(response.error.message))
                ) {
                    return cb(null, Reverted);
                }
                return cb(Errors.General('Ethereum node returned an error'));
            }
            if (!response || 'string' !== typeof response.result) {
                return cb(Errors.General('Ethereum node returned no result'));
            }
            return cb(null, response.result.toLowerCase());
        }
    );
};

//  A contract call on one node, once that node is known to be on our chain
EthRpc.prototype._callOne = function (url, to, data, cb) {
    const call = () =>
        this._request(url, 'eth_call', [{ to, data: `0x${data}` }, 'latest'], cb);

    if (this.chainChecked.has(url)) {
        return call();
    }
    this._request(url, 'eth_chainId', [], (err, chainId) => {
        if (err) {
            return cb(err);
        }
        if (!/^0x[0-9a-f]{1,16}$/.test(chainId) || Number(chainId) !== this.chainId) {
            return cb(Errors.Invalid('Ethereum node is on another chain'));
        }
        this.chainChecked.add(url);
        return call();
    });
};

//
//  A contract call: cb(err, result), |result| lower case hex or Reverted. All
//  nodes are asked at once. One node: its answer. More: the first answer two
//  of them give.
//
EthRpc.prototype._call = function (to, data, cb) {
    this._vote((url, done) => this._callOne(url, to, data, done), cb);
};

//
//  |ask|(url, cb) on every node at once; cb(err, answer) with the first answer
//  two of them give (one node: its answer). Answers are compared as JSON.
//
EthRpc.prototype._vote = function (ask, cb) {
    const needed = Math.min(2, this.urls.length);
    if (0 === needed) {
        return cb(Errors.MissingConfig('No Ethereum node is configured'));
    }

    const votes = new Map();
    let waiting = this.urls.length;
    let finished = false;

    this.urls.forEach(url => {
        ask(url, (err, result) => {
            --waiting;
            if (err && Log.log) {
                Log.log.warn(
                    { node: hostOf(url), error: err.message },
                    'Ethereum node gave no usable answer'
                );
            }
            if (finished) {
                return;
            }
            if (!err) {
                const key = JSON.stringify(result);
                const count = (votes.get(key) || 0) + 1;
                votes.set(key, count);
                if (count >= needed) {
                    finished = true;
                    return cb(null, result);
                }
            }
            if (0 === waiting) {
                finished = true;
                if (err && 1 === this.urls.length) {
                    return cb(err);
                }
                return cb(
                    votes.size > 1
                        ? Errors.General('Ethereum nodes disagree')
                        : Errors.General('Too few Ethereum nodes answered')
                );
            }
        });
    });
};

//
//  Many calls to |to| on one node, as JSON-RPC batches of BatchSize: cb(err,
//  results) in the order of |datas|, each lower case hex or Reverted. Any
//  other error in any of them fails the lot.
//
EthRpc.prototype._callManyOne = function (url, to, datas, cb) {
    const results = [];
    const next = from => {
        if (from >= datas.length) {
            return cb(null, results);
        }
        const chunk = datas.slice(from, from + BatchSize);
        const body = chunk.map((data, i) => ({
            jsonrpc: '2.0',
            id: i,
            method: 'eth_call',
            params: [{ to, data: `0x${data}` }, 'latest'],
        }));
        this.post(url, body, this.timeoutMs, (err, response) => {
            if (err) {
                return cb(err);
            }
            if (!Array.isArray(response) || response.length !== chunk.length) {
                return cb(Errors.General('Ethereum node answered no batch'));
            }
            const byId = new Map(response.map(r => [r && r.id, r]));
            for (let i = 0; i < chunk.length; ++i) {
                const r = byId.get(i);
                if (!r) {
                    return cb(Errors.General('Ethereum node answered no batch'));
                }
                if (r.error) {
                    if (3 === r.error.code || /revert/i.test(String(r.error.message))) {
                        results.push(Reverted);
                        continue;
                    }
                    return cb(Errors.General('Ethereum node returned an error'));
                }
                if ('string' !== typeof r.result) {
                    return cb(Errors.General('Ethereum node returned no result'));
                }
                results.push(r.result.toLowerCase());
            }
            return next(from + BatchSize);
        });
    };

    if (this.chainChecked.has(url)) {
        return next(0);
    }
    this._request(url, 'eth_chainId', [], (err, chainId) => {
        if (err) {
            return cb(err);
        }
        if (!/^0x[0-9a-f]{1,16}$/.test(chainId) || Number(chainId) !== this.chainId) {
            return cb(Errors.Invalid('Ethereum node is on another chain'));
        }
        this.chainChecked.add(url);
        return next(0);
    });
};

//  Many calls to |to|, voted on as a whole like _call(): cb(err, results)
EthRpc.prototype.callMany = function (to, datas, cb) {
    if (0 === datas.length) {
        return cb(null, []);
    }
    this._vote((url, done) => this._callManyOne(url, to, datas, done), cb);
};

//  cb(err, owners): ownerOf() of each of |tokenIds|, null for no such token
EthRpc.prototype.ownersOf = function (contract, tokenIds, cb) {
    const datas = tokenIds.map(id => Selectors.ownerOf + uintWord(id));
    this.callMany(contract, datas, (err, results) => {
        if (err) {
            return cb(err);
        }
        const owners = [];
        for (const result of results) {
            if (Reverted === result) {
                owners.push(null);
                continue;
            }
            if (!/^0x0{24}[0-9a-f]{40}$/.test(result)) {
                return cb(Errors.Invalid('No ERC-721 contract answers at this address'));
            }
            const owner = `0x${result.slice(-40)}`;
            owners.push(/^0x0{40}$/.test(owner) ? null : owner);
        }
        return cb(null, owners);
    });
};

//
//  cb(err, delegations): the delegate.xyz v2 delegations |wallet| was given
//  and that are in force, as { type, from, rights, contract, tokenId }:
//  addresses lower case, rights and tokenId hex without 0x. type is
//  1 everything, 2 a contract, 3 one ERC-721 token (4, 5: ERC-20, ERC-1155).
//  No registry configured: none.
//
EthRpc.prototype.incomingDelegations = function (wallet, cb) {
    if (!this.delegateRegistry) {
        return cb(null, []);
    }
    const data = Selectors.getIncomingDelegations + word(wallet);
    this._call(this.delegateRegistry, data, (err, result) => {
        if (err) {
            return cb(err);
        }
        if (Reverted === result || '0x' === result) {
            return cb(null, []); //  no registry on this chain
        }
        const hex = result.replace(/^0x/, '');
        const at = i => hex.slice(i * 64, i * 64 + 64);
        const num = i => parseInt(at(i), 16);
        if (hex.length % 64 !== 0 || hex.length < 128 || 32 !== num(0)) {
            return cb(Errors.Invalid('Delegate registry answer is not understood'));
        }
        const count = num(1);
        if (count > MaxDelegations) {
            return cb(Errors.General('Too many delegations to this wallet'));
        }
        if (hex.length !== (2 + count * 7) * 64) {
            return cb(Errors.Invalid('Delegate registry answer is not understood'));
        }
        const delegations = [];
        for (let k = 0; k < count; ++k) {
            const w = 2 + k * 7; //  type_, to, from, rights, contract_, tokenId, amount
            delegations.push({
                type: num(w),
                from: `0x${at(w + 2).slice(24)}`,
                rights: at(w + 3),
                contract: `0x${at(w + 4).slice(24)}`,
                tokenId: at(w + 5),
            });
        }
        return cb(null, delegations);
    });
};

//  cb(err, owner): the owner's address, or null when there is no such token
EthRpc.prototype.ownerOf = function (contract, tokenId, cb) {
    this._call(contract, Selectors.ownerOf + uintWord(tokenId), (err, result) => {
        if (err) {
            return cb(err);
        }
        if (Reverted === result) {
            return cb(null, null); //  ERC-721: ownerOf() throws for no such token
        }
        if (!/^0x0{24}[0-9a-f]{40}$/.test(result)) {
            //  no contract there gives "0x"
            return cb(Errors.Invalid('No ERC-721 contract answers at this address'));
        }
        const owner = `0x${result.slice(-40)}`;
        return cb(null, /^0x0{40}$/.test(owner) ? null : owner);
    });
};

//
//  Does |wallet| hold the token: as its owner, or because the owner delegated
//  the token, its contract or everything to it (delegate.xyz), as with a
//  vault that is never connected to anything. cb(err, holds)
//
EthRpc.prototype.holdsToken = function (wallet, contract, tokenId, cb) {
    this.ownerOf(contract, tokenId, (err, owner) => {
        if (err) {
            return cb(err);
        }
        if (!owner) {
            return cb(null, false);
        }
        if (owner === wallet.toLowerCase()) {
            return cb(null, true);
        }
        if (!this.delegateRegistry) {
            return cb(null, false);
        }
        const data =
            Selectors.checkDelegateForERC721 +
            word(wallet) +
            word(owner) +
            word(contract) +
            uintWord(tokenId) +
            word('0');
        this._call(this.delegateRegistry, data, (callErr, result) => {
            if (callErr) {
                return cb(callErr);
            }
            //  a chain without the registry gives "0x": not delegated
            return cb(null, /^0x0{63}1$/.test(result));
        });
    });
};

//  ERC-1271: does the contract at |wallet| accept |signature| for |hash|?
EthRpc.prototype.isValidContractSignature = function (wallet, hash, signature, cb) {
    const sig = signature.replace(/^0x/, '');
    const data =
        Selectors.isValidSignature +
        word(hash.toString('hex')) +
        uintWord(64) +
        uintWord(sig.length / 2) +
        sig.padEnd(Math.ceil(sig.length / 64) * 64, '0');
    this._call(wallet, data, (err, result) => {
        if (err) {
            return cb(err);
        }
        return cb(null, result === ValidSignatureMagic);
    });
};
