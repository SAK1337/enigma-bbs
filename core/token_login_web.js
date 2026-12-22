/* jslint node: true */
'use strict';

//
//  /_enig/token/<code>: the page a caller opens in a browser with a wallet to
//  sign for the login waiting at their terminal. See core/token_challenge.js
//  for what is signed and why.
//
//    GET  /_enig/token/<code>          the page
//    POST /_enig/token/<code>/message  { address } -> { message }
//    POST /_enig/token/<code>/sign     { address, signature } -> { number }
//

//  ENiGMA½
const TokenLogin = require('./token_login.js');
const { displayCode, normalizeCode } = require('./token_challenge.js');
const { getServer } = require('./listening_server.js');
const configModule = require('./config.js');
const { getBaseUrl, getUrlPath } = require('./web_util.js');
const { readTextBody, isTooLarge, closeAfterResponse } = require('./http_body.js');
const { ErrorCodes } = require('./enig_error.js');
const Log = require('./logger.js');

//  deps
const crypto = require('crypto');
const fs = require('graceful-fs');
const _ = require('lodash');

exports.startup = startup;
exports.handlePage = handlePage;
exports.handleMessage = handleMessage;
exports.handleSign = handleSign;
exports.pageUrl = pageUrl;

const Code = '[0-9A-Za-z-]{10,16}';
//  a link opened through another app can come with parameters of its own
const PageRoute = new RegExp(`^${TokenLogin.WebPath}/${Code}(\\?.*)?$`);
const MessageRoute = new RegExp(`^${TokenLogin.WebPath}/${Code}/message$`);
const SignRoute = new RegExp(`^${TokenLogin.WebPath}/${Code}/sign$`);

//  An ordinary signature is 65 bytes; a contract wallet's can be a few KB
const MaxBodyBytes = 32 * 1024;

//
//  Per visitor address, and only for codes that are not good: a good one has a
//  limit of its own (TokenChallenges.visit()). Behind a proxy that is not in
//  trustedProxies every visitor has the same address, and somebody making up
//  codes must not use up the budget of those who have one. A code is 50 random
//  bits and lives five minutes, so this is about load, not about guessing.
//
const PageRate = { maxRequests: 60, windowMs: 60 * 1000 };
const PostRate = { maxRequests: 30, windowMs: 60 * 1000 };

function pageUrl(challenge) {
    const { origin } = new URL(getBaseUrl(configModule.get()));
    return `${origin}${TokenLogin.WebPath}/${displayCode(challenge.code)}`;
}

function startup(cb) {
    TokenLogin.logConfigProblem();

    const webServerPackageName = require('./servers/content/web.js').moduleInfo
        .packageName;
    const webServer = _.get(getServer(webServerPackageName), 'instance');
    if (!webServer || !webServer.isEnabled()) {
        return cb(null);
    }

    //  added whether or not token login is enabled now: that can change with
    //  a config reload. Until then there are no codes, so all of it is a 404.
    [
        { method: 'GET', path: PageRoute, handler: handlePage },
        { method: 'POST', path: MessageRoute, handler: handleMessage },
        { method: 'POST', path: SignRoute, handler: handleSign },
    ].forEach(route => {
        webServer.addRoute({
            method: route.method,
            path: route.path,
            handler: (req, resp) => route.handler(webServer, req, resp),
        });
    });
    return cb(null);
}

const codeOf = req => normalizeCode(getUrlPath(req.url).split('/')[3] || '');

const escapeHtml = text =>
    String(text).replace(
        /[&<>"']/g,
        c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]
    );

const CommonHeaders = {
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
};

const Actions = {
    login: 'Log in',
    link: 'Link your token and log in',
    apply: 'Apply for an account',
    change: 'Change wallet or token',
    identify: 'Show your token to log in',
};

function handlePage(webServer, req, resp) {
    const challenge = TokenLogin.challenges.visit(codeOf(req));
    if (!challenge) {
        return (
            webServer.checkRateLimit(req, resp, 'token:page', PageRate) &&
            webServer.fileNotFound(resp)
        );
    }

    const templatePath = _.get(configModule.get(), 'users.tokenLogin.pageTemplate');
    fs.readFile(templatePath, 'utf8', (err, template) => {
        if (err) {
            return webServer.internalServerError(resp, err);
        }
        //  scripts and styles of the page itself only: see the header below
        const nonce = crypto.randomBytes(16).toString('base64');
        const { details, tokenId, purpose } = challenge;
        const url = pageUrl(challenge);
        const values = {
            BOARDNAME: details.boardName,
            ACTION: Actions[purpose],
            USERNAME:
                details.username ||
                ('identify' === purpose ? '(the account of this token)' : '(new user)'),
            NODE: details.node,
            TOKEN: tokenId ? `#${tokenId}` : 'the one linked to the account',
            CODE: displayCode(challenge.code),
            EXTRA: details.extra || '',
            EXTRA_HIDDEN: details.extra ? '' : 'hidden',
            URL: url,
            //  the only wallet whose way to open a page in its own browser is
            //  documented; for others there is the address to copy
            METAMASK_URL: `https://link.metamask.io/dapp/${url.replace(/^https?:\/\//, '')}`,
            NONCE: nonce,
        };
        const page = Buffer.from(
            template.replace(/%([A-Z_]+)%/g, (match, name) =>
                Object.prototype.hasOwnProperty.call(values, name)
                    ? escapeHtml(values[name])
                    : match
            ),
            'utf8'
        );
        resp.writeHead(
            200,
            Object.assign({}, CommonHeaders, {
                'Content-Type': 'text/html; charset=utf-8',
                'Content-Length': page.length,
                'Content-Security-Policy': [
                    "default-src 'none'",
                    `script-src 'nonce-${nonce}'`,
                    `style-src 'nonce-${nonce}'`,
                    "connect-src 'self'",
                    "base-uri 'none'",
                    "form-action 'none'",
                    "frame-ancestors 'none'",
                ].join('; '),
            })
        );
        return resp.end(page);
    });
}

function respondJson(resp, status, body) {
    const text = Buffer.from(JSON.stringify(body), 'utf8');
    resp.writeHead(
        status,
        Object.assign({}, CommonHeaders, {
            'Content-Type': 'application/json; charset=utf-8',
            'Content-Length': text.length,
        })
    );
    return resp.end(text);
}

const StatusOf = {
    [ErrorCodes.DoesNotExist]: 404,
    [ErrorCodes.AccessDenied]: 403,
    [ErrorCodes.Invalid]: 400,
    [ErrorCodes.Busy]: 409,
    [ErrorCodes.Duplicate]: 409,
};

const respondError = (resp, err) =>
    respondJson(resp, StatusOf[err.code] || 502, { error: err.reason || err.message });

//  The JSON body of a post from the page itself: cb(body). Anything else is
//  answered here.
function readPost(webServer, req, resp, cb) {
    if (
        !TokenLogin.challenges.visit(codeOf(req)) &&
        !webServer.checkRateLimit(req, resp, 'token:post', PostRate)
    ) {
        return;
    }
    //  Another site cannot post JSON here without asking first (and is not
    //  given leave); a browser that names the origin is held to it as well.
    const { origin } = new URL(getBaseUrl(configModule.get()));
    if (
        !/^application\/json\b/i.test(req.headers['content-type'] || '') ||
        (req.headers.origin && req.headers.origin !== origin)
    ) {
        closeAfterResponse(resp);
        return respondJson(resp, 403, { error: 'Not from this page' });
    }
    readTextBody(req, MaxBodyBytes, (err, text) => {
        if (err) {
            if (isTooLarge(err)) {
                closeAfterResponse(resp);
                return respondJson(resp, 413, { error: 'Too large' });
            }
            return; //  gone
        }
        let body;
        try {
            body = JSON.parse(text);
        } catch (e) {
            body = null;
        }
        if (!_.isPlainObject(body)) {
            return respondJson(resp, 400, { error: 'Not a valid request' });
        }
        return cb(body);
    });
}

function handleMessage(webServer, req, resp) {
    readPost(webServer, req, resp, body => {
        TokenLogin.challenges.getMessage(codeOf(req), body.address, (err, message) =>
            err ? respondError(resp, err) : respondJson(resp, 200, { message })
        );
    });
}

function handleSign(webServer, req, resp) {
    readPost(webServer, req, resp, body => {
        TokenLogin.challenges.submit(
            codeOf(req),
            body.address,
            body.signature,
            (err, number) => {
                if (err) {
                    Log.log.info(
                        { error: err.message, ip: webServer.getClientAddress(req) },
                        'Wallet signature refused'
                    );
                    return respondError(resp, err);
                }
                return respondJson(resp, 200, { number });
            }
        );
    });
}
