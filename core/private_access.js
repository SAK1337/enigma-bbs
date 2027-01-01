'use strict';

//
//  loginServers.ssh.private: a second SSH listener, on a port of its own, for
//  the members of some groups (the sysops). They log in there and nowhere
//  else, and nobody else logs in there.
//
//  Who is private is decided by the listener a caller came in on, never by
//  their address. The owner of the board makes that port reachable from a
//  private network only (a VPN's address, a firewall). An address could be
//  trusted less: forwarding (a container's published port, a VPN's router)
//  often replaces it with its own.
//
//  With users.tokenLogin.proofFirst, a password is looked at on this listener
//  without a token: its members may have none to show.
//

const Config = require('./config.js');

//  deps
const _ = require('lodash');

exports.isEnabled = isEnabled;
exports.isPrivate = isPrivate;
exports.isMember = isMember;
exports.refusesLogin = refusesLogin;
exports.refusesApplication = refusesApplication;
exports.hasAccounts = hasAccounts;

const DefaultGroups = ['sysops'];

const settings = () => _.get(Config.get(), 'loginServers.ssh.private') || {};

//  Anything but a plain "off" is on: a typo must not let the members in
//  from everywhere
function isEnabled() {
    return !!settings().enabled;
}

//  Did |client| come in on the private listener?
function isPrivate(client) {
    return isEnabled() && true === _.get(client, 'isPrivateAccess');
}

function isMember(user) {
    const { groups } = settings();
    const names = Array.isArray(groups) && groups.length > 0 ? groups : DefaultGroups;
    return (
        names.some(group => (user.groups || []).includes(group)) ||
        //  the first account is the board's sysop, whatever its groups say
        (1 === user.userId && names.includes('sysops'))
    );
}

//
//  Is |user|, whose credentials checked out, not to log in on |client|'s
//  connection? |client| is null for a server without one (NNTP, REST): those
//  are never private.
//
function refusesLogin(client, user) {
    return isEnabled() && isMember(user) !== isPrivate(client);
}

//  The first account is the sysop's: it is made on the private listener.
//  Every later one is made elsewhere, as nobody new is a member.
function refusesApplication(client) {
    return isEnabled() && hasAccounts() === isPrivate(client);
}

function hasAccounts() {
    try {
        return !!require('./database.js')
            .dbs.user.prepare('SELECT 1 FROM user LIMIT 1;')
            .get();
    } catch (e) {
        return true;
    }
}
