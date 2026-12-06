'use strict';

const { strict: assert } = require('assert');
const fs = require('fs');
const path = require('path');
const hjson = require('hjson');

const themeDir = path.join(__dirname, '../art/themes/luciano_blocktronics');
const theme = hjson.parse(fs.readFileSync(path.join(themeDir, 'theme.hjson'), 'utf8'));
const menuTemplate = hjson.parse(
    fs
        .readFileSync(
            path.join(__dirname, '../misc/menu_templates/main.in.hjson'),
            'utf8'
        )
        .replace(/%INCLUDE_FILES%/g, '')
        .replace(/XXXXX/g, 'x')
);

function visibleLength(line) {
    return line.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, '').replace(/%[A-Z0-9]{2}\d?/g, '')
        .length;
}

describe('World ID default theme', () => {
    it('customizes the new menus and supplies each art file within 79 columns', () => {
        ['userWorldIdConfig', 'userWorldIdWait', 'userWorldIdSecConnRequired'].forEach(
            menuName => {
                assert.ok(theme.customization.menus[menuName], menuName);
                const artName = menuTemplate.menus[menuName].art;
                const artPath = path.join(themeDir, `${artName}.ans`);
                assert.equal(fs.existsSync(artPath), true, artPath);
                const lines = fs.readFileSync(artPath, 'utf8').split(/\r?\n/);
                lines.forEach(line => {
                    assert.ok(visibleLength(line) <= 79, `${artName}: ${line}`);
                });
            }
        );

        const items = menuTemplate.menus.userWorldIdConfig.form[0].mci.VM1.items;
        const actionView = theme.customization.menus.userWorldIdConfig.mci.VM1;
        assert.equal(actionView.height, items.length);
        assert.ok(actionView.width >= Math.max(...items.map(item => item.length)));
    });

    it('uses only the themed pause on the secure-connection notice', () => {
        const menu = menuTemplate.menus.userWorldIdSecConnRequired;
        const art = fs.readFileSync(path.join(themeDir, `${menu.art}.ans`), 'utf8');
        assert.equal(menu.config.pause, true);
        assert.equal(/press any key/i.test(art), false);
    });
});
