/* jslint node: true */
'use strict';

//
//  Settings for token login (see core/token_login.js): shows the wallet and
//  token an account logs in with, and changes them. The password is asked for
//  again, as the new wallet is then the one that gets into the account.
//

//  ENiGMA½
const { MenuModule, MenuFlags } = require('./menu_module.js');
const TokenLogin = require('./token_login.js');
const { shortAddress } = require('./wallet_proof.js');
const User = require('./user.js');
const UserProps = require('./user_property.js');

//  deps
const async = require('async');
const crypto = require('crypto');
const iconv = require('iconv-lite');
const _ = require('lodash');

exports.moduleInfo = {
    name: 'Token Login Configuration',
    desc: 'Wallet and token an account logs in with',
    author: 'NuSkooler',
};

const FormIds = { menu: 0 };
const MciViewIds = { action: 1, password: 2, status: 3 };

exports.getModule = class UserTokenLoginConfigModule extends MenuModule {
    constructor(options) {
        super(options);
        this.menuMethods = {
            changeLink: (formData, extraArgs, cb) => this.changeLink(formData, cb),
            showTerminals: (formData, extraArgs, cb) =>
                this.gotoMenu(
                    this.menuConfig.config.terminalsMenu || 'userTokenLoginTerminals',
                    {},
                    cb
                ),
        };
    }

    mciReady(mciData, cb) {
        super.mciReady(mciData, err => {
            if (err) {
                return cb(err);
            }
            async.series(
                [
                    callback =>
                        this.prepViewController(
                            'menu',
                            FormIds.menu,
                            mciData.menu,
                            prepErr => callback(prepErr)
                        ),
                    callback =>
                        this.validateMCIByViewIds(
                            'menu',
                            Object.values(MciViewIds),
                            validateErr => callback(validateErr)
                        ),
                    callback => {
                        this.getView('menu', MciViewIds.status).setText(
                            this.statusText()
                        );
                        return callback(null);
                    },
                ],
                seriesErr => cb(seriesErr)
            );
        });
    }

    statusText() {
        if (!TokenLogin.isEnabled()) {
            return 'Token login is not in use on this board.';
        }
        const { wallet, tokenId } = TokenLogin.getLink(this.client.user.userId);
        if (!wallet) {
            return 'No wallet is linked to this account.';
        }
        return `Wallet ${shortAddress(wallet)}, token ${tokenId ? `#${tokenId}` : 'none'}`;
    }

    changeLink(formData, cb) {
        if (!TokenLogin.isEnabled() || TokenLogin.getConfigProblem()) {
            return this.displayDetails('Token login is not available.', cb);
        }
        if (!this.client.user.isAuthenticated() || !this.client.session?.isSecure) {
            return this.displayDetails('A secure connection is required.', cb);
        }
        const password = _.get(formData, 'value.password', '');
        if (!password) {
            return this.displayDetails('Enter your password; nothing was changed.', cb);
        }

        const { user } = this.client;
        if (this.isAccountLocked()) {
            this.client.end();
            return cb(null);
        }
        this.passwordMatches(password, (err, matches) => {
            if (err) {
                return cb(err);
            }
            if (!matches) {
                //  a wrong password here counts as one at login does
                return user.processFailedLogin(user.userId, countErr => {
                    if (countErr) {
                        return cb(countErr);
                    }
                    if (this.isAccountLocked()) {
                        this.client.end();
                        return cb(null);
                    }
                    return this.displayDetails(
                        'Incorrect password; nothing was changed.',
                        cb
                    );
                });
            }
            TokenLogin.beginProof(this.client, 'change', null);
            return this.gotoMenu(
                TokenLogin.ProofMenu,
                { menuFlags: [MenuFlags.NoHistory] },
                cb
            );
        });
    }

    isAccountLocked() {
        const { user } = this.client;
        const fresh = User.refreshLockProperties(user.userId, user.properties);
        //  cannot tell: as if it were
        return (
            fresh instanceof Error ||
            User.LockState.InForce === User.getLockState(user.properties)
        );
    }

    passwordMatches(password, cb) {
        const props = this.client.user.properties;
        User.generatePasswordDerivedKey(
            password,
            props[UserProps.PassPbkdf2Salt],
            User.getHashParams(props),
            (err, derivedKey) => {
                if (err) {
                    return cb(err);
                }
                const actual = Buffer.from(derivedKey, 'hex');
                const expected = Buffer.from(props[UserProps.PassPbkdf2Dk], 'hex');
                return cb(
                    null,
                    actual.length === expected.length &&
                        crypto.timingSafeEqual(actual, expected)
                );
            }
        );
    }

    displayDetails(details, cb) {
        return this.gotoMenu(
            this.menuConfig.config.detailsMenu || 'userTokenLoginShowDetails',
            { extraArgs: { artData: iconv.encode(`${details}\r\n`, 'cp437') } },
            cb
        );
    }
};
