/* jslint node: true */
'use strict';

const MenuModule = require('./menu_module.js').MenuModule;
const TokenLogin = require('./token_login.js');

exports.moduleInfo = {
    name: 'Standard Menu Module',
    desc: 'A Menu Module capable of handing standard configurations',
    author: 'NuSkooler',
};

exports.getModule = class StandardMenuModule extends MenuModule {
    constructor(options) {
        super(options);
    }

    mciReady(mciData, cb) {
        super.mciReady(mciData, err => {
            if (err) {
                return cb(err);
            }

            //   we do this so other modules can be both customized and still perform standard tasks
            return this.standardMCIReadyHandler(mciData, cb);
        });
    }

    //
    //  users.tokenLogin.proofFirst: a login form shown after a token says
    //  whose account it is, and starts at the password. The name typed there
    //  is not what decides (see login() in core/system_menu_method.js); this
    //  only shows it.
    //
    finishedLoading() {
        super.finishedLoading();

        const identified = TokenLogin.getIdentified(this.client);
        const vc = this.viewControllers.menu;
        if (!identified || !vc || !TokenLogin.isLoginForm(this.menuConfig)) {
            return;
        }
        const viewFor = argName =>
            Object.values(vc.views || {}).find(view => argName === view.submitArgName);
        const nameView = viewFor('username');
        const passwordView = viewFor('password');
        if (!nameView || !passwordView) {
            return;
        }
        try {
            nameView.setText(identified.username);
            if (vc.getFocusedView() !== passwordView) {
                vc.switchFocus(passwordView.id);
            }
        } catch (err) {
            this.client.log.warn(
                { error: err.message },
                'Could not fill in the account of the token'
            );
        }
    }
};
