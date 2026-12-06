/* jslint node: true */
'use strict';

const crypto = require('crypto');
const async = require('async');
const _ = require('lodash');
const iconv = require('iconv-lite');

const { MenuModule } = require('./menu_module');
const User = require('./user');
const UserProps = require('./user_property');
const UserExternalIdentity = require('./user_external_identity');
const { getWorldIdClient } = require('./world_id');
const WorldIdVerification = require('./world_id_verification');

exports.moduleInfo = {
    name: 'World ID Configuration',
    desc: 'Module for World ID verification configuration',
    author: 'NuSkooler',
};

const FormIds = { menu: 0 };
const MciViewIds = { action: 1, password: 2, status: 3 };

exports.getModule = class UserWorldIdConfigModule extends MenuModule {
    constructor(options) {
        super(options);
        this.setConfigWithExtraArgs(options);
        this.worldIdClient = options.extraArgs?.worldIdClient || getWorldIdClient();
        Object.defineProperty(this, 'worldIdConfig', {
            get: () => this.worldIdClient.config,
        });
        this.menuMethods = {
            startVerification: (formData, extraArgs, cb) => this.startVerification(cb),
            removeVerification: (formData, extraArgs, cb) =>
                this.removeVerification(formData, cb),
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
                            callback
                        ),
                    callback =>
                        this.validateMCIByViewIds(
                            'menu',
                            [MciViewIds.action, MciViewIds.password, MciViewIds.status],
                            callback
                        ),
                    callback => this.updateStatus(callback),
                ],
                err => cb(err)
            );
        });
    }

    updateStatus(cb) {
        if (!this.worldIdClient.isEnabled()) {
            this.getView('menu', MciViewIds.status).setText(
                'World ID verification is not available.'
            );
            return cb(null);
        }
        this.getIdentityForUser((err, identity) => {
            if (err) {
                return cb(err);
            }
            const status = identity
                ? `Verified with World ID (${identity.assurance || 'class unknown'}).`
                : 'World ID is not verified for this account.';
            this.getView('menu', MciViewIds.status).setText(status);
            return cb(null);
        });
    }

    getIdentityForUser(cb) {
        return UserExternalIdentity.getIdentityForUser(
            this.client.user.userId,
            this.worldIdConfig.issuer.replace(/\/+$/, ''),
            cb
        );
    }

    startVerification(cb) {
        if (!this.worldIdClient.isEnabled()) {
            return this.displayDetails('World ID verification is not available.', cb);
        }
        if (!this.client.user.authenticated || !this.client.session?.isSecure) {
            return this.displayDetails('A secure connection is required.', cb);
        }

        this.worldIdClient.start(this.client.user.userId, (err, flow) => {
            if (err) {
                return this.displayDetails(err.message, cb);
            }
            return this.gotoMenu(
                this.menuConfig.config.waitMenu || 'userWorldIdWait',
                {
                    extraArgs: {
                        worldIdClient: this.worldIdClient,
                        flow,
                        onComplete: (waitErr, identity) => {
                            if (waitErr) {
                                return this.displayDetails(waitErr.message, () => {});
                            }
                            this.linkVerifiedIdentity(identity, linkErr => {
                                const message = linkErr
                                    ? linkErr.message
                                    : `World ID verification complete (${identity.assurance}).`;
                                return this.displayDetails(message, () => {});
                            });
                        },
                    },
                },
                cb
            );
        });
    }

    linkVerifiedIdentity(identity, cb) {
        return WorldIdVerification.linkVerifiedIdentity(
            this.client.user,
            identity,
            this.worldIdConfig,
            cb
        );
    }

    removeVerification(formData, cb) {
        this.checkAccountLock((lockErr, locked) => {
            if (lockErr) {
                return cb(lockErr);
            }
            if (locked) {
                return this.endLockedSession(cb);
            }
            const password = _.get(formData, 'value.password', '');
            if (!password) {
                return this.displayDetails(
                    'Enter your password; verification was not removed.',
                    cb
                );
            }
            this.getIdentityForUser((identityErr, identity) => {
                if (identityErr) {
                    return cb(identityErr);
                }
                if (!identity) {
                    return this.displayDetails(
                        'There is no World ID verification to remove.',
                        cb
                    );
                }
                this.passwordMatches(password, (err, matches) => {
                    if (err) {
                        return cb(err);
                    }
                    if (!matches) {
                        return this.client.user.processFailedLogin(
                            this.client.user.userId,
                            persistErr => {
                                if (persistErr) {
                                    return cb(persistErr);
                                }
                                this.checkAccountLock((nowLockErr, nowLocked) => {
                                    if (nowLockErr) {
                                        return cb(nowLockErr);
                                    }
                                    if (nowLocked) {
                                        return this.endLockedSession(cb);
                                    }
                                    return this.displayDetails(
                                        'Incorrect password; verification was not removed.',
                                        cb
                                    );
                                });
                            }
                        );
                    }
                    this.removeVerifiedIdentity((removeErr, removed) => {
                        if (removeErr) {
                            return cb(removeErr);
                        }
                        const message = removed
                            ? 'World ID verification removed.'
                            : 'There is no World ID verification to remove.';
                        return this.displayDetails(message, cb);
                    });
                });
            });
        });
    }

    checkAccountLock(cb) {
        const fresh = User.refreshLockProperties(
            this.client.user.userId,
            this.client.user.properties
        );
        if (fresh instanceof Error) {
            return cb(fresh);
        }
        return cb(
            null,
            User.LockState.InForce === User.getLockState(this.client.user.properties)
        );
    }

    endLockedSession(cb) {
        this.client.end();
        return cb(null);
    }

    removeVerifiedIdentity(cb) {
        return WorldIdVerification.removeVerifiedIdentity(
            this.client.user,
            this.worldIdConfig,
            cb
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
            this.menuConfig.config.detailsMenu || 'userWorldIdShowDetails',
            {
                extraArgs: {
                    artData: iconv.encode(`${details}\r\n`, 'cp437'),
                },
            },
            cb
        );
    }
};
