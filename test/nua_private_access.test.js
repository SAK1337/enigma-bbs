'use strict';

//
//  loginServers.ssh.private: the first account of a board is the sysop's, so
//  the application form makes it for a caller on the private listener only.
//

const { strict: assert } = require('assert');
const Database = require('better-sqlite3');

const configModule = require('../core/config.js');
const dbModule = require('../core/database.js');

describe('New user application with a private SSH listener', () => {
    let previousConfig;
    let previousDb;
    let previousCreate;
    let db;
    let User;
    let created;
    let getModule;

    before(() => {
        previousConfig = configModule._pushTestConfig({
            ...configModule.get(),
            loginServers: { ssh: { private: { enabled: true, groups: ['sysops'] } } },
        });
        previousDb = dbModule.dbs.user;
        db = new Database(':memory:');
        db.exec('CREATE TABLE user (id INTEGER PRIMARY KEY, user_name VARCHAR);');
        dbModule.dbs.user = db;
        ({ getModule } = require('../core/nua.js'));
        User = require('../core/user.js');
        previousCreate = User.prototype.create;
        User.prototype.create = () => ++created;
    });

    after(() => {
        User.prototype.create = previousCreate;
        dbModule.dbs.user = previousDb;
        db.close();
        configModule._popTestConfig(previousConfig);
    });

    //  Hands in the form; says whether an account was made and where it led
    function apply(isPrivateAccess) {
        created = 0;
        const went = [];
        const client = {
            isPrivateAccess,
            session: {},
            term: {},
            user: { properties: {} },
            log: { warn: () => {}, info: () => {} },
        };
        const mod = new getModule({
            client,
            menuName: 'newUserApplication',
            menuConfig: { config: {} },
        });
        mod.gotoMenu = (name, cb) => {
            went.push(name);
            return cb(null);
        };
        try {
            mod.menuMethods.createApplicant(
                { value: { username: 'somebody', password: 'pw' } },
                { error: 'newUserError' },
                () => {}
            );
        } catch (err) {
            //  let through to the real work, which has no board under it here
            return { refused: false };
        }
        return { refused: 'newUserError' === went[0] && 0 === created };
    }

    it('an empty board: refused elsewhere, taken on the private listener', () => {
        assert.deepEqual(apply(false), { refused: true });
        assert.deepEqual(apply(true), { refused: false });
    });

    it('once there is an account: the other way round', () => {
        db.exec("INSERT INTO user (user_name) VALUES ('sysop');");
        assert.deepEqual(apply(true), { refused: true });
        assert.deepEqual(apply(false), { refused: false });
    });
});
