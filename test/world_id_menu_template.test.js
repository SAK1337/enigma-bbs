'use strict';

const { strict: assert } = require('assert');
const fs = require('fs');
const path = require('path');
const hjson = require('hjson');

const template = hjson.parse(
    fs
        .readFileSync(
            path.join(__dirname, '../misc/menu_templates/main.in.hjson'),
            'utf8'
        )
        .replace(/%INCLUDE_FILES%/g, '')
        .replace(/XXXXX/g, 'x')
);

function findCommand(value) {
    if (!value || 'object' !== typeof value) {
        return null;
    }
    if ('WORLD' === value.value?.command) {
        return value;
    }
    for (const child of Object.values(value)) {
        const found = findCommand(child);
        if (found) {
            return found;
        }
    }
    return null;
}

describe('World ID menu template', () => {
    it('gates the main-menu command by a secure connection', () => {
        const command = findCommand(template.menus);
        assert.ok(command);
        assert.equal(command.action[0].acs, 'SC');
        assert.equal(command.action[0].action, '@menu:userWorldIdConfig');
        assert.equal(command.action[1].action, '@menu:userWorldIdSecConnRequired');
    });

    it('masks and bounds the removal password like other password fields', () => {
        const password = template.menus.userWorldIdConfig.form[0].mci.ET2;
        assert.equal(password.password, true);
        assert.equal(password.maxLength, '@config:users.passwordMax');
    });

    it('resolves every new menu module', () => {
        ['userWorldIdConfig', 'userWorldIdWait', 'userWorldIdShowDetails'].forEach(
            menuName => {
                const menu = template.menus[menuName];
                assert.ok(menu, menuName);
                const module = require(`../core/${menu.module}`);
                assert.equal(typeof module.getModule, 'function', menu.module);
            }
        );
        assert.ok(template.menus.userWorldIdSecConnRequired);
    });
});
