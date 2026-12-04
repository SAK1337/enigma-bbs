/* jslint node: true */
'use strict';

const userDb = require('./database').dbs.user;
const UserExternalIdentity = require('./user_external_identity');
const UserGroup = require('./user_group');
const { Errors } = require('./enig_error');

exports.linkVerifiedIdentity = linkVerifiedIdentity;
exports.removeVerifiedIdentity = removeVerifiedIdentity;

function linkVerifiedIdentity(user, identity, config, cb) {
    if (identity.issuer !== config.issuer.replace(/\/+$/, '')) {
        return cb(
            Errors.Invalid('World ID identity issuer does not match the configuration')
        );
    }

    try {
        userDb.transaction(() => {
            let operationError;
            UserExternalIdentity.linkIdentity(
                user.userId,
                identity.issuer,
                identity.subject,
                identity.assurance,
                err => {
                    operationError = err;
                }
            );
            if (operationError) {
                throw operationError;
            }

            UserGroup.addUserToGroup(user.userId, config.verifiedGroup, err => {
                operationError = err;
            });
            if (operationError) {
                throw operationError;
            }
        })();
    } catch (err) {
        return cb(err);
    }

    user.groups = [...new Set([...(user.groups || []), config.verifiedGroup])];
    return cb(null);
}

function removeVerifiedIdentity(user, config, cb) {
    const issuer = config.issuer.replace(/\/+$/, '');
    let removed;
    try {
        userDb.transaction(() => {
            let operationError;
            UserExternalIdentity.unlinkIdentity(
                user.userId,
                issuer,
                (err, wasRemoved) => {
                    operationError = err;
                    removed = wasRemoved;
                }
            );
            if (operationError) {
                throw operationError;
            }
            if (!removed) {
                return;
            }

            UserGroup.removeUserFromGroup(user.userId, config.verifiedGroup, err => {
                operationError = err;
            });
            if (operationError) {
                throw operationError;
            }
        })();
    } catch (err) {
        return cb(err);
    }

    if (removed) {
        user.groups = (user.groups || []).filter(group => group !== config.verifiedGroup);
    }
    return cb(null, removed);
}
